use super::{
    catalog, revision, sha256_hex,
    store::{
        audit, bump, current_revision, device_group, effective_device_template, resolve,
        PolicyStore,
    },
    valid_device_guid, PolicyError, ResolvedRules, Rules, Scope,
};
use base64::prelude::{Engine as _, BASE64_STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sodiumoxide::crypto::{auth::hmacsha256, sign};
use sqlx::{FromRow, SqliteConnection};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use url::Url;
use utils::Token;
use uuid::Uuid;

mod bootstrap;
mod branding;
mod password;
mod password_v2;
mod recovery;
mod remembered;
mod verification;
pub use bootstrap::BootstrapApproval;
pub use password::PasswordReveal;
pub use password_v2::{OwnerConfirmation, PasswordChange, PasswordRotation};
pub use recovery::RecoveryDecision;
pub use remembered::{RememberAccount, RememberSelector};
pub use verification::HostVerification;

const PREDECESSOR_CATALOG_SHA256: &str =
    "712b950634b3f917956a40e606255de739e0d81f1de60dbe3c04d556986db2ee";
const CATALOG_23_SHA256: &str = "f4cc510af5471715b9767c1bd7ab9fcd4e8d9a6f8e56824643c947d64c04e9ca";
const CATALOG_33_SHA256: &str = "95051e0567fe1b654caeb0cdc62c9e8303ccc66772e43b56c42a1de37ac4cba1";
const CATALOG_38_SHA256: &str = "9a1007764213857e4b6852d4c05305c21892318630af1b42a246eaef75de4040";
const CATALOG_50_SHA256: &str = "e33204b23a8184b5f572b1a1b95cddc12ac5e67613dd90340afd9122bb3a3d59";
const CATALOG_54_SHA256: &str = "038a88189f4293b1cb58f1e8df470044a1ea7d95552062dd50a8760df28dbaef";
const CATALOG_59_SHA256: &str = "ea70e1e952d4740f2342a49417650b8d2f833996643fbd1ba50e0634c0707b9f";
const CATALOG_72_SHA256: &str = "d4beea19472a0e19ebdce4b3582f11f1d0793418283bda3cb65c4fe98e7c4f5f";
const CATALOG_136_SHA256: &str = "0f061cdc29e87193015456d9e5066307317728ca859b1e3c8cf67e36cf12bbd8";

const SCHEMA: u32 = 1;
const CHALLENGE_PREFIX: &[u8] = b"TcDesk/policy/v1/challenge\0";
const CHALLENGE_TTL: i64 = 90;
const PROOF_PREFIX: &[u8] = b"TcDesk/policy/v1/device-proof\0";
const SNAPSHOT_PREFIX: &[u8] = b"TcDesk/policy/v1/snapshot\0";

pub struct Signer {
    pub(super) authority: String,
    pub(super) fingerprint: String,
    public: sign::PublicKey,
    secret: sign::SecretKey,
    password_key: Option<hmacsha256::Key>,
}

impl Signer {
    pub fn open(authority: &str, path: &Path, create: bool) -> io::Result<Self> {
        let authority = Url::parse(authority)
            .ok()
            .filter(|url| {
                url.scheme() == "https"
                    && url.path() == "/"
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url.query().is_none()
                    && url.fragment().is_none()
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Expected an HTTPS origin"))?
            .origin()
            .ascii_serialization();
        sodiumoxide::init().map_err(|_| io::Error::other("Cannot initialize policy signing"))?;
        let seed = match read_seed(path) {
            Ok(seed) => seed,
            Err(error) if error.kind() == io::ErrorKind::NotFound && create => {
                create_seed(path)?;
                read_seed(path)?
            }
            Err(error) => return Err(error),
        };
        let (public, secret) = sign::keypair_from_seed(&seed);
        Ok(Self {
            fingerprint: sha256_hex(public.as_ref()),
            authority,
            public,
            secret,
            password_key: None,
        })
    }

    pub fn identity(&self) -> Value {
        json!({ "authority": self.authority, "fingerprint": self.fingerprint })
    }
}

fn read_seed(path: &Path) -> io::Result<sign::Seed> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Policy key must be a regular file",
        ));
    }
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Policy key must be private (mode 0600)",
            ));
        }
    }
    if metadata.len() != sign::SEEDBYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Invalid policy key file size",
        ));
    }
    let mut seed = sign::Seed([0; sign::SEEDBYTES]);
    file.take(sign::SEEDBYTES as u64).read_exact(&mut seed.0)?;
    Ok(seed)
}

#[cfg(unix)]
fn create_seed(path: &Path) -> io::Result<()> {
    use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt};
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let temp = parent.join(format!(".policy-key-{}", Uuid::new_v4()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| {
        let mut seed = sign::Seed([0; sign::SEEDBYTES]);
        sodiumoxide::randombytes::randombytes_into(&mut seed.0);
        file.write_all(seed.as_ref())?;
        file.sync_all()?;
        match fs::hard_link(&temp, path) {
            Ok(()) => File::open(parent)?.sync_all(),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(error),
        }
    })();
    if let Err(error) = fs::remove_file(&temp) {
        log::warn!("Cannot remove temporary policy key file: {error}");
    }
    result
}

#[cfg(not(unix))]
fn create_seed(_path: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Provide a 32-byte policy key in an OS-protected data directory",
    ))
}

pub(super) fn decode_public_key(encoded: &str) -> Option<sign::PublicKey> {
    if encoded.len() != 44 {
        return None;
    }
    sign::PublicKey::from_slice(&BASE64_STANDARD.decode(encoded).ok()?)
}

pub(super) fn ticket_hash(ticket: &str) -> Vec<u8> {
    Sha256::digest(ticket.as_bytes()).to_vec()
}

#[derive(Copy, Clone, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Operation {
    Bootstrap,
    Recover,
    Enroll,
    Sync,
    Branding,
    Password,
    #[serde(rename = "password_v2")]
    PasswordV2,
}

impl Operation {
    fn valid_id(self, enrollment_id: Option<&str>) -> bool {
        match self {
            Self::Bootstrap | Self::Enroll => enrollment_id.is_none(),
            Self::Recover if enrollment_id.is_none() => true,
            Self::Sync | Self::Branding | Self::Password | Self::PasswordV2 | Self::Recover => {
                enrollment_id
                    .is_some_and(|id| Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id))
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChallengeRequest {
    operation: Operation,
    authority: String,
    device_guid: String,
    enrollment_id: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceRequest {
    payload: String,
    signature: String,
    challenge: Signed,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentRequest {
    payload: String,
    signature: String,
    challenge: Signed,
    ticket: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    schema_version: u32,
    authority: String,
    operation: Operation,
    device_guid: String,
    enrollment_id: Option<String>,
    nonce: String,
    expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    password_epoch: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    instance_tracking: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    schema_version: u32,
    operation: Operation,
    authority: String,
    device_guid: String,
    enrollment_id: Option<String>,
    nonce: String,
    public_key: String,
    catalog_sha256: String,
    applied_revision: Option<String>,
    status: String,
    ticket_sha256: Option<String>,
    platform: String,
    effective_sources: Option<BTreeMap<String, EffectiveSource>>,
    device_password: Option<password::Consent>,
    #[serde(default, deserialize_with = "present")]
    password_v2: Option<password_v2::DeliveryProof>,
    #[serde(default, deserialize_with = "present")]
    bootstrap_host: Option<bootstrap::HostProof>,
    #[serde(default, deserialize_with = "present")]
    instance_id: Option<String>,
}

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum EffectiveSource {
    Fixed,
    Enforced,
    Local,
    Default,
    PermissionCeiling,
    SessionDependent,
    Unsupported,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Signed {
    payload: String,
    signature: String,
}

#[derive(Serialize)]
struct Snapshot<'a> {
    schema_version: u32,
    authority: &'a str,
    device_guid: &'a str,
    enrollment_id: &'a str,
    revision: String,
    disposition: &'a str,
    catalog_sha256: &'a str,
    #[serde(flatten)]
    rules: ResolvedRules,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    unsupported: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    restart_nonce: Option<String>,
}

impl Snapshot<'_> {
    fn sign(self, signer: &Signer) -> Result<Signed, PolicyError> {
        Signed::sign(signer, SNAPSHOT_PREFIX, &self)
    }
}

impl Signed {
    fn sign(signer: &Signer, prefix: &[u8], value: &impl Serialize) -> Result<Self, PolicyError> {
        let bytes = serde_json::to_vec(value)?;
        let signature = sign::sign_detached(&signed_bytes(prefix, &bytes), &signer.secret);
        Ok(Self {
            payload: BASE64_STANDARD.encode(bytes),
            signature: BASE64_STANDARD.encode(signature.to_bytes()),
        })
    }

    fn decode(&self, max_length: usize) -> Result<(Vec<u8>, sign::Signature), PolicyError> {
        if self.payload.len() > max_length || self.signature.len() != 88 {
            return Err(PolicyError::Forbidden);
        }
        let bytes = BASE64_STANDARD
            .decode(&self.payload)
            .map_err(|_| PolicyError::Forbidden)?;
        let signature = BASE64_STANDARD
            .decode(&self.signature)
            .ok()
            .and_then(|signature| sign::Signature::from_bytes(&signature).ok())
            .ok_or(PolicyError::Forbidden)?;
        Ok((bytes, signature))
    }
}

fn signed_bytes(prefix: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(prefix.len() + payload.len());
    bytes.extend_from_slice(prefix);
    bytes.extend_from_slice(payload);
    bytes
}

fn verify_proof(request: Signed) -> Result<(Proof, sign::PublicKey), PolicyError> {
    let (bytes, signature) = request.decode(32768)?;
    let proof: Proof = serde_json::from_slice(&bytes).map_err(|_| PolicyError::Forbidden)?;
    let key = decode_public_key(&proof.public_key).ok_or(PolicyError::Forbidden)?;
    if !sign::verify_detached(&signature, &signed_bytes(PROOF_PREFIX, &bytes), &key) {
        return Err(PolicyError::Forbidden);
    }
    Ok((proof, key))
}

fn now() -> Result<i64, PolicyError> {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| PolicyError::Unavailable)?;
    i64::try_from(time.as_secs()).map_err(|_| PolicyError::Unavailable)
}

impl Challenge {
    fn verify(envelope: Signed, signer: &Signer, proof: &Proof) -> Result<Self, PolicyError> {
        let (bytes, signature) = envelope.decode(2048)?;
        if !sign::verify_detached(
            &signature,
            &signed_bytes(CHALLENGE_PREFIX, &bytes),
            &signer.public,
        ) {
            return Err(PolicyError::Forbidden);
        }
        let challenge: Self = serde_json::from_slice(&bytes).map_err(|_| PolicyError::Forbidden)?;
        let current_time = now()?;
        if challenge.schema_version != SCHEMA
            || challenge.authority != proof.authority
            || challenge.operation != proof.operation
            || challenge.device_guid != proof.device_guid
            || challenge.enrollment_id != proof.enrollment_id
            || challenge.nonce != proof.nonce
            || challenge.expires_at <= current_time
            || challenge.expires_at > current_time + CHALLENGE_TTL
        {
            return Err(PolicyError::Forbidden);
        }
        Ok(challenge)
    }

    async fn consume(self, conn: &mut SqliteConnection) -> Result<(), PolicyError> {
        sqlx::query("DELETE FROM policy_spent_challenge WHERE expires_at <= unixepoch()")
            .execute(&mut *conn)
            .await?;
        let changed = sqlx::query(
            "INSERT INTO policy_spent_challenge (nonce, expires_at)
                SELECT ?, ? WHERE ? > unixepoch() ON CONFLICT(nonce) DO NOTHING",
        )
        .bind(self.nonce)
        .bind(self.expires_at)
        .bind(self.expires_at)
        .execute(conn)
        .await?
        .rows_affected();
        (changed == 1).then_some(()).ok_or(PolicyError::Forbidden)
    }
}

impl Signer {
    pub fn challenge(&self, request: ChallengeRequest) -> Result<Value, PolicyError> {
        self.sign_challenge(request, None)
    }

    fn sign_challenge(
        &self,
        request: ChallengeRequest,
        password_epoch: Option<String>,
    ) -> Result<Value, PolicyError> {
        if (request.operation == Operation::Password) != password_epoch.is_some()
            || request.authority != self.authority
            || !valid_device_guid(&request.device_guid)
            || !request.operation.valid_id(request.enrollment_id.as_deref())
        {
            return Err(PolicyError::Forbidden);
        }
        let challenge = Challenge {
            schema_version: SCHEMA,
            authority: request.authority,
            operation: request.operation,
            device_guid: request.device_guid,
            enrollment_id: request.enrollment_id,
            nonce: Token::new_random().to_base64(),
            expires_at: now()? + CHALLENGE_TTL,
            password_epoch,
            instance_tracking: (request.operation == Operation::Sync).then_some(true),
        };
        let envelope = Signed::sign(self, CHALLENGE_PREFIX, &challenge)?;
        Ok(json!({ "nonce": challenge.nonce, "challenge": envelope }))
    }
}

impl Proof {
    fn validate(&self, signer: &Signer, operation: Operation) -> Result<&str, PolicyError> {
        if self.schema_version != SCHEMA
            || self.operation != operation
            || (!matches!(operation, Operation::Bootstrap | Operation::Recover)
                && self.bootstrap_host.is_some())
            || self.instance_id.as_deref().is_some_and(|id| {
                !matches!(operation, Operation::Sync | Operation::Recover)
                    || !Uuid::parse_str(id).is_ok_and(|u| u.to_string() == id)
            })
            || (operation == Operation::Password) != self.device_password.is_some()
            || (operation == Operation::PasswordV2) != self.password_v2.is_some()
            || self.authority != signer.authority
            || !valid_device_guid(&self.device_guid)
            || !self.operation.valid_id(self.enrollment_id.as_deref())
            || Token::from_str(&self.nonce).is_err()
        {
            return Err(PolicyError::Forbidden);
        }
        matches!(self.platform.as_str(), "windows" | "macos" | "linux")
            .then_some(self.platform.as_str())
            .ok_or(PolicyError::Forbidden)
    }

    fn effective_report(
        &self,
        platform: &str,
        revision: i64,
    ) -> Result<Option<String>, PolicyError> {
        let Some(sources) = &self.effective_sources else {
            return Ok(None);
        };
        let catalog = catalog()?;
        if sources.len() > catalog.entries.len()
            || sources.keys().any(|key| {
                !catalog
                    .entry(key)
                    .is_some_and(|entry| entry.supported_on(platform))
            })
        {
            return Err(PolicyError::Forbidden);
        }
        Ok(Some(serde_json::to_string(&json!({
            "revision": revision.to_string(),
            "at": now()?,
            "sources": sources,
        }))?))
    }
}

#[derive(FromRow)]
struct Ticket {
    public_key: Vec<u8>,
    enrollment_id: Option<String>,
}

#[derive(FromRow)]
struct Enrollment {
    public_key: Vec<u8>,
    platform: String,
    catalog_sha256: String,
    revoked_revision: Option<i64>,
    delivered_revision: Option<i64>,
    applied_revision: Option<i64>,
}

impl PolicyStore<'_> {
    pub async fn requires_signer(&self) -> Result<bool, PolicyError> {
        Ok(
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM policy_enrollment)")
                .fetch_one(&self.db.pool)
                .await?,
        )
    }

    pub async fn enroll(
        &self,
        signer: &Signer,
        request: EnrollmentRequest,
    ) -> Result<Value, PolicyError> {
        if Token::from_str(&request.ticket).is_err() {
            return Err(PolicyError::Forbidden);
        }
        let (proof, key) = verify_proof(Signed {
            payload: request.payload,
            signature: request.signature,
        })?;
        let platform = proof.validate(signer, Operation::Enroll)?;
        let challenge = Challenge::verify(request.challenge, signer, &proof)?;
        let ticket_digest = sha256_hex(request.ticket.as_bytes());
        if proof.status != "enrolling"
            || proof.applied_revision.is_some()
            || proof.effective_sources.is_some()
            || proof.ticket_sha256.as_deref() != Some(&ticket_digest)
        {
            return Err(PolicyError::Forbidden);
        }

        let catalog_hash = &catalog()?.sha256;
        let digest = ticket_hash(&request.ticket);
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let ticket: Ticket = sqlx::query_as(
            "SELECT public_key, enrollment_id FROM policy_ticket WHERE token_hash = ? AND device_guid = ?
             AND authority = ? AND signer_sha256 = ? AND expires_at > unixepoch()",
        ).bind(&digest).bind(&proof.device_guid).bind(&signer.authority).bind(&signer.fingerprint)
            .fetch_optional(&mut *tx).await?.ok_or(PolicyError::Forbidden)?;
        if ticket.public_key != key.as_ref() {
            return Err(PolicyError::Forbidden);
        }
        challenge.consume(&mut tx).await?;
        if &proof.catalog_sha256 != catalog_hash {
            tx.commit().await?;
            return Err(PolicyError::CatalogMismatch);
        }
        let target = Scope::parse("device", &proof.device_guid)?;
        let (id, revision) = if let Some(id) = ticket.enrollment_id {
            let enrollment = load_enrollment(&mut tx, signer, &id, &target.id).await?;
            if enrollment.revoked_revision.is_some() || enrollment.platform != platform {
                return Err(PolicyError::Forbidden);
            }
            (id, current_revision(&mut tx).await?)
        } else {
            let id = Uuid::new_v4().to_string();
            sqlx::query("INSERT INTO policy_enrollment (id, device_guid, public_key, authority, signer_sha256, platform, catalog_sha256)
                         VALUES (?, ?, ?, ?, ?, ?, ?)")
                .bind(&id).bind(&target.id).bind(key.as_ref()).bind(&signer.authority).bind(&signer.fingerprint)
                .bind(platform).bind(catalog_hash).execute(&mut *tx).await?;
            sqlx::query("UPDATE policy_ticket SET enrollment_id = ? WHERE token_hash = ?")
                .bind(&id)
                .bind(&digest)
                .execute(&mut *tx)
                .await?;
            let revision = bump(&mut tx).await?;
            audit(
                &mut tx, "device", "enroll", &target, revision, "enrolled", None,
            )
            .await?;
            (id, revision)
        };
        let (snapshot, omitted) =
            active_snapshot(&mut tx, signer, &target, &id, revision, platform, None).await?;
        sqlx::query("UPDATE policy_enrollment
            SET delivered_revision = ?, last_sync_at = unixepoch(), catalog_sha256 = ?, unsupported = ? WHERE id = ?")
            .bind(revision).bind(catalog_hash).bind(omitted).bind(&id).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(
            json!({ "public_key": BASE64_STANDARD.encode(signer.public.as_ref()), "enrollment_id": id, "snapshot": snapshot }),
        )
    }

    pub async fn sync(
        &self,
        signer: &Signer,
        request: DeviceRequest,
    ) -> Result<Signed, PolicyError> {
        let (proof, key) = verify_proof(Signed {
            payload: request.payload,
            signature: request.signature,
        })?;
        let platform = proof.validate(signer, Operation::Sync)?;
        let challenge = Challenge::verify(request.challenge, signer, &proof)?;
        let id = proof
            .enrollment_id
            .as_deref()
            .ok_or(PolicyError::Forbidden)?;
        let applied = proof
            .applied_revision
            .as_deref()
            .and_then(|value| revision(value).ok())
            .ok_or(PolicyError::Forbidden)?;
        if proof.ticket_sha256.is_some()
            || !matches!(proof.status.as_str(), "applied" | "revoked")
            || (proof.status == "revoked" && proof.effective_sources.is_some())
        {
            return Err(PolicyError::Forbidden);
        }
        let target = Scope::parse("device", &proof.device_guid)?;
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let enrollment = load_enrollment(&mut tx, signer, id, &target.id).await?;
        if enrollment.revoked_revision.is_some() && sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM policy_recovery r JOIN policy_enrollment e ON e.id = r.replacement_id
                WHERE r.enrollment_id = ? AND r.instance_id = ? AND r.public_key = ?
                  AND r.state = 'accepted' AND r.expires_at > unixepoch() AND e.revoked_revision IS NULL)",
        ).bind(id).bind(&proof.instance_id).bind(key.as_ref()).fetch_one(&mut *tx).await? {
            return Err(PolicyError::RecoveryNeeded);
        }
        if enrollment.public_key != key.as_ref() && enrollment.revoked_revision.is_none() {
            return Err(PolicyError::RecoveryNeeded);
        }
        if enrollment.public_key != key.as_ref()
            || enrollment.platform != platform
            || enrollment
                .delivered_revision
                .is_none_or(|delivered| applied > delivered)
            || (proof.status == "revoked") != (enrollment.revoked_revision == Some(applied))
        {
            return Err(PolicyError::Forbidden);
        }
        challenge.consume(&mut tx).await?;

        let catalog_hash = &catalog()?.sha256;
        let expected = if enrollment.revoked_revision.is_some() {
            &enrollment.catalog_sha256
        } else {
            catalog_hash
        };
        let upgraded_client_awaiting_revocation = enrollment.revoked_revision.is_some()
            && matches!(
                expected.as_str(),
                PREDECESSOR_CATALOG_SHA256
                    | CATALOG_23_SHA256
                    | CATALOG_33_SHA256
                    | CATALOG_38_SHA256
                    | CATALOG_50_SHA256
                    | CATALOG_54_SHA256
                    | CATALOG_59_SHA256
                    | CATALOG_72_SHA256
                    | CATALOG_136_SHA256
            )
            && proof.catalog_sha256 == *catalog_hash;
        if proof.catalog_sha256 != *expected && !upgraded_client_awaiting_revocation {
            sqlx::query("UPDATE policy_enrollment SET status = 'catalog_mismatch', effective_report = NULL, last_sync_at = unixepoch() WHERE id = ?")
                .bind(id).execute(&mut *tx).await?;
            tx.commit().await?;
            return Err(PolicyError::CatalogMismatch);
        }
        if enrollment.revoked_revision.is_none() {
            recovery::sync_instance(&mut tx, id, proof.instance_id.as_deref(), &target).await?;
        }
        let high_water = enrollment.applied_revision.unwrap_or(applied).max(applied);
        let effective_report = if enrollment.revoked_revision.is_none() {
            proof.effective_report(platform, applied)?
        } else {
            None
        };
        if enrollment.revoked_revision.is_none() && applied == high_water {
            if let Some(instance) = proof.instance_id.as_deref() {
                if verification::signal(&mut tx, &target.id, id, instance, applied).await? {
                    // The service clears a provisional attempt on its next healthy
                    // sync, even if it could not reach the desktop for proof.
                    tx.commit().await?;
                    return Err(PolicyError::InstanceConflict);
                }
            }
        }
        let (revision, snapshot, omitted) = if let Some(revoked) = enrollment.revoked_revision {
            (
                revoked,
                Snapshot {
                    schema_version: SCHEMA,
                    authority: &signer.authority,
                    device_guid: &target.id,
                    enrollment_id: id,
                    revision: revoked.to_string(),
                    disposition: "revoked",
                    catalog_sha256: expected,
                    rules: ResolvedRules::default(),
                    unsupported: Vec::new(),
                    restart_nonce: None,
                }
                .sign(signer)?,
                "[]".to_owned(),
            )
        } else {
            let revision = current_revision(&mut tx).await?;
            let (snapshot, omitted) = active_snapshot(
                &mut tx,
                signer,
                &target,
                id,
                revision,
                platform,
                Some(high_water),
            )
            .await?;
            (revision, snapshot, omitted)
        };
        sqlx::query(
            "UPDATE policy_enrollment SET applied_revision = ?1,
            status = CASE WHEN applied_revision > ?2 THEN status ELSE ?3 END, catalog_sha256 = ?4,
            delivered_revision = ?5, unsupported = ?6,
            effective_report = CASE WHEN applied_revision > ?2 THEN effective_report ELSE ?7 END,
            last_sync_at = unixepoch() WHERE id = ?8",
        )
        .bind(high_water)
        .bind(applied)
        .bind(&proof.status)
        .bind(expected)
        .bind(revision)
        .bind(omitted)
        .bind(effective_report)
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(snapshot)
    }
}

async fn load_enrollment(
    conn: &mut SqliteConnection,
    signer: &Signer,
    id: &str,
    guid: &str,
) -> Result<Enrollment, PolicyError> {
    sqlx::query_as("SELECT public_key, platform, catalog_sha256, revoked_revision, delivered_revision, applied_revision
                    FROM policy_enrollment WHERE id = ? AND device_guid = ? AND authority = ? AND signer_sha256 = ?")
        .bind(id).bind(guid).bind(&signer.authority).bind(&signer.fingerprint)
        .fetch_optional(conn).await?.ok_or(PolicyError::Forbidden)
}

async fn active_snapshot(
    conn: &mut SqliteConnection,
    signer: &Signer,
    scope: &Scope,
    id: &str,
    revision: i64,
    platform: &str,
    applied_revision: Option<i64>,
) -> Result<(Signed, String), PolicyError> {
    let template = effective_device_template(conn, &scope.id).await?;
    let group = device_group(conn, &scope.id).await?;
    let mut rules = resolve(conn, scope, template.as_deref(), group.as_deref()).await?;
    let restart_nonce = PolicyStore::pending_restart_nonce(
        conn,
        &scope.id,
        template.as_deref(),
        group.as_deref(),
        applied_revision,
    )
    .await?
    .map(|(nonce, _)| nonce);
    let catalog = catalog()?;
    Rules {
        defaults: rules
            .defaults
            .iter()
            .map(|(key, value)| (key.clone(), value.value.clone()))
            .collect(),
        enforced: rules
            .enforced
            .iter()
            .map(|(key, value)| (key.clone(), value.value.clone()))
            .collect(),
    }
    .validate(catalog)
    .map_err(|_| PolicyError::CatalogMismatch)?;

    let mut omitted = std::collections::BTreeSet::new();
    for map in [&mut rules.defaults, &mut rules.enforced] {
        map.retain(|key, _| {
            let supported = catalog
                .entry(key)
                .is_some_and(|entry| entry.supported_on(platform));
            if !supported {
                omitted.insert(key.clone());
            }
            supported
        });
    }
    let unsupported = omitted.into_iter().collect::<Vec<_>>();
    let omitted = serde_json::to_string(&unsupported)?;
    Ok((
        Snapshot {
            schema_version: SCHEMA,
            authority: &signer.authority,
            device_guid: &scope.id,
            enrollment_id: id,
            revision: revision.to_string(),
            disposition: "active",
            catalog_sha256: &catalog.sha256,
            rules,
            unsupported,
            restart_nonce,
        }
        .sign(signer)?,
        omitted,
    ))
}

#[cfg(test)]
mod tests;
