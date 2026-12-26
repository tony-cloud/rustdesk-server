use super::{
    audit, current_revision, decode_public_key, now,
    password_v2::{live_host, LiveHost},
    sha256_hex, signed_bytes, PolicyError, PolicyStore, Scope, Signed, Signer,
};
use crate::{database::Database, AuthenticatedUserInfo};
use base64::prelude::{Engine as _, BASE64_STANDARD, BASE64_URL_SAFE_NO_PAD};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use sodiumoxide::crypto::{auth::hmacsha256, secretbox, sign};
use sqlx::{FromRow, Sqlite, SqliteConnection, Transaction};
use utils::Token;
use uuid::Uuid;

mod account;
mod admin;
mod host;
mod managed;
pub use account::RememberAccount;
pub use admin::RememberSelector;

const DAY: i64 = 86400;
const FRESH: i64 = 30;
const SIGNED_REQUEST_WINDOW: i64 = 600 + FRESH;
// A request first seen at the future limit remains valid through the past limit.
const HOST_REPLAY_RETENTION: i64 = 2 * SIGNED_REQUEST_WINDOW;
type Result<T> = std::result::Result<T, PolicyError>;

fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(PolicyError::Forbidden)
}

fn uuid(s: &str) -> Result<Vec<u8>> {
    Uuid::parse_str(s)
        .ok()
        .filter(|u| u.to_string() == s)
        .map(|u| u.as_bytes().to_vec())
        .ok_or(PolicyError::Forbidden)
}

fn guid(bytes: &[u8]) -> Result<String> {
    Uuid::from_slice(bytes)
        .map(|u| u.to_string())
        .map_err(|_| PolicyError::Forbidden)
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| PolicyError::Forbidden)
}

fn prefix(name: &str) -> Vec<u8> {
    format!("TcDesk/remember/v2/{name}\0").into_bytes()
}

fn verify<T: DeserializeOwned>(signed: &Signed, name: &str, key: &sign::PublicKey) -> Result<T> {
    let (bytes, signature) = signed.decode(65536)?;
    require(sign::verify_detached(
        &signature,
        &signed_bytes(&prefix(name), &bytes),
        key,
    ))?;
    decode(&bytes)
}

fn detached(signature: &str, name: &str, bytes: &[u8], key: &sign::PublicKey) -> Result<()> {
    let signature = BASE64_STANDARD
        .decode(signature)
        .ok()
        .and_then(|s| sign::Signature::from_bytes(&s).ok())
        .ok_or(PolicyError::Forbidden)?;
    require(sign::verify_detached(
        &signature,
        &signed_bytes(&prefix(name), bytes),
        key,
    ))
}

fn key(s: &str) -> Result<sign::PublicKey> {
    decode_public_key(s).ok_or(PolicyError::Forbidden)
}

fn nonce() -> String {
    Token::new_random().to_base64()
}

fn fields(mode: &str, scope: &str, session: &str) -> Result<()> {
    require(
        matches!(
            mode,
            "desktop" | "files" | "terminal" | "tunnel" | "camera" | "kvm"
        ) && Token::from_str(scope).is_ok()
            && session
                .parse::<u64>()
                .is_ok_and(|n| n.to_string() == session),
    )
}

async fn consume(conn: &mut SqliteConnection, digest: &str, expires: i64) -> Result<()> {
    let rows = sqlx::query("INSERT OR IGNORE INTO remember_spent VALUES (?,?)")
        .bind(digest)
        .bind(expires)
        .execute(conn)
        .await?
        .rows_affected();
    require(rows == 1)
}

async fn member(conn: &mut SqliteConnection, user: &[u8], peer: &[u8]) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM remember_membership WHERE user_guid=? AND peer_guid=?)",
    )
    .bind(user)
    .bind(peer)
    .fetch_one(conn)
    .await?)
}

impl PolicyStore<'_> {
    async fn interactive(
        &self,
        actor: &AuthenticatedUserInfo,
        admin: bool,
    ) -> Result<Transaction<'_, Sqlite>> {
        require(actor.is_interactive() && (!admin || actor.is_system_admin()))?;
        let lifetime = self.db.session_lifetime_hours().await;
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let allowed: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM user u JOIN api_session s ON s.user=u.guid
             WHERE u.guid=? AND u.status=1 AND s.token_hash=?
               AND coalesce(s.last_active_at,s.created_at)>datetime('now',printf('-%d hours',?))
               AND (?=0 OR u.role=1))",
        )
        .bind(&actor.user_id)
        .bind(Database::token_hash(&actor.access_token))
        .bind(lifetime)
        .bind(admin)
        .fetch_one(&mut *tx)
        .await?;
        require(allowed)?;
        Ok(tx)
    }
}

async fn record(
    conn: &mut SqliteConnection,
    actor: &str,
    action: &str,
    kind: &'static str,
    target: &str,
    count: usize,
) -> Result<()> {
    let revision = current_revision(conn).await?;
    audit(
        conn,
        actor,
        action,
        &Scope {
            kind,
            id: target.into(),
        },
        revision,
        &format!("success affected={count}"),
        None,
    )
    .await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Offer {
    nonce: String,
    peer_id: String,
    peer_public_key: String,
    authority: String,
    enrollment_id: String,
    peer_guid: String,
}

impl Offer {
    fn parse(challenge: &str, signer: &Signer) -> Result<Self> {
        let bytes = BASE64_URL_SAFE_NO_PAD
            .decode(
                challenge
                    .strip_prefix("TC2.")
                    .ok_or(PolicyError::Forbidden)?,
            )
            .map_err(|_| PolicyError::Forbidden)?;
        let offer: Self = decode(&bytes)?;
        require(offer.authority == signer.authority && Token::from_str(&offer.nonce).is_ok())?;
        Ok(offer)
    }

    fn matches(&self, host: &LiveHost, enrollment: &str) -> Result<()> {
        require(
            self.enrollment_id == enrollment
                && uuid(&self.peer_guid)? == host.peer_guid
                && self.peer_id == host.peer_id
                && key(&self.peer_public_key)?.as_ref() == host.peer_pk,
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerProof {
    attempt: Signed,
    registration_signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    challenge: String,
    client_id: String,
    client_public_key: String,
    proof_public_key: String,
    session_id: String,
    mode: String,
    scope: String,
    action: String,
    destination: String,
    management_id: Option<String>,
}

struct Controller {
    attempt: Attempt,
    digest: String,
    client_guid: Vec<u8>,
    proof_key: sign::PublicKey,
}

impl ControllerProof {
    fn verify_signatures(&self) -> Result<(Attempt, String)> {
        let (bytes, signature) = self.attempt.decode(16384)?;
        let a: Attempt = decode(&bytes)?;
        fields(&a.mode, &a.scope, &a.session_id)?;
        require(
            matches!(a.destination.as_str(), "account" | "client")
                && matches!(a.action.as_str(), "remember" | "use")
                && (a.destination == "client" && a.action == "use") == a.management_id.is_some(),
        )?;
        let pk = key(&a.client_public_key)?;
        let proof_key = key(&a.proof_public_key)?;
        require(
            pk != proof_key
                && sign::verify_detached(
                    &signature,
                    &signed_bytes(&prefix("controller"), &bytes),
                    &proof_key,
                ),
        )?;
        detached(&self.registration_signature, "registration", &bytes, &pk)?;
        Ok((a, sha256_hex(&bytes)))
    }

    async fn authenticate(&self, conn: &mut SqliteConnection) -> Result<Controller> {
        let (a, digest) = self.verify_signatures()?;
        let pk = key(&a.client_public_key)?;
        let proof_key = key(&a.proof_public_key)?;
        let client_guid = sqlx::query_scalar(
            "SELECT guid FROM peer WHERE id=? COLLATE BINARY AND pk=? AND status=1",
        )
        .bind(&a.client_id)
        .bind(pk.as_ref())
        .fetch_optional(conn)
        .await?
        .ok_or(PolicyError::Forbidden)?;
        Ok(Controller {
            attempt: a,
            digest,
            client_guid,
            proof_key,
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    authority: String,
    attempt_hash: String,
    user_guid: String,
    management_id: Option<String>,
    source: Option<String>,
    expires_at: i64,
    nonce: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    authority: String,
    enrollment_id: String,
    peer_guid: String,
    session_id: String,
    challenge: String,
    mode: String,
    scope: String,
    source: String,
    password_epoch: Option<i64>,
    access_generation: i64,
    reset_generation: i64,
    personal_generation: i64,
    management_id: String,
    attempt_hash: String,
    decision_nonce: String,
    user_guid: Option<String>,
    issued_at: i64,
    expires_at: i64,
}

#[derive(FromRow)]
struct Stored {
    management_id: String,
    token_type: String,
    source: String,
    enrollment_id: String,
    peer_guid: Vec<u8>,
    client_guid: Vec<u8>,
    user_guid: Option<Vec<u8>>,
    mode: String,
    scope: String,
    proof_pk: Option<Vec<u8>>,
    account_box: Option<Vec<u8>>,
    access_generation: i64,
    reset_generation: i64,
    personal_generation: i64,
    attempt_hash: String,
    decision_nonce: Option<String>,
    issued_at: Option<i64>,
    expires_at: i64,
}

impl Stored {
    async fn load(
        conn: &mut SqliteConnection,
        id: &str,
        host: &LiveHost,
        enrollment: &str,
        time: i64,
    ) -> Result<Self> {
        let row: Self = sqlx::query_as(
            "SELECT * FROM remember_token WHERE management_id=? AND peer_guid=?
            AND enrollment_id=? AND revoked_at IS NULL AND expires_at>?",
        )
        .bind(id)
        .bind(&host.peer_guid)
        .bind(enrollment)
        .bind(time)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or(PolicyError::Forbidden)?;
        if row.source == "managed" {
            require(host.managed_enabled && host.access_generation == row.access_generation)?;
        }
        if let Some(user) = &row.user_guid {
            require(member(conn, user, &host.peer_guid).await?)?;
        }
        Ok(row)
    }

    fn box_key(&self, signer: &Signer) -> Result<secretbox::Key> {
        let material = signer
            .password_key
            .as_ref()
            .ok_or(PolicyError::Unavailable)?;
        let context = serde_json::to_vec(&(
            "TcDesk/remember/v2/account",
            &signer.authority,
            &self.management_id,
            &self.user_guid,
            &self.enrollment_id,
            &self.peer_guid,
            &self.mode,
            &self.scope,
            &self.source,
            self.access_generation,
            self.reset_generation,
            self.personal_generation,
        ))?;
        Ok(secretbox::Key(
            hmacsha256::authenticate(&context, material).0,
        ))
    }

    fn usable(&self, signer: &Signer) -> Result<()> {
        require(self.issued_at.is_some())?;
        if self.token_type == "account" {
            let bytes = self
                .account_box
                .as_deref()
                .filter(|b| b.len() == secretbox::NONCEBYTES + 32 + secretbox::MACBYTES)
                .ok_or(PolicyError::Forbidden)?;
            let (nonce, encrypted) = bytes.split_at(secretbox::NONCEBYTES);
            let nonce = secretbox::Nonce::from_slice(nonce).ok_or(PolicyError::Forbidden)?;
            let mut plaintext = secretbox::open(encrypted, &nonce, &self.box_key(signer)?)
                .map_err(|_| PolicyError::Forbidden)?;
            sodiumoxide::utils::memzero(&mut plaintext);
        }
        Ok(())
    }
}

async fn issue(
    conn: &mut SqliteConnection,
    signer: &Signer,
    live: &LiveHost,
    proof: &Controller,
    receipt: &Signed,
    user: Option<&[u8]>,
    time: i64,
) -> Result<String> {
    let r: Receipt = verify(
        receipt,
        "receipt",
        &sign::PublicKey::from_slice(&live.peer_pk).ok_or(PolicyError::Forbidden)?,
    )?;
    let a = &proof.attempt;
    let offer = Offer::parse(&a.challenge, signer)?;
    offer.matches(live, &r.enrollment_id)?;
    require(
        r.authority == signer.authority
            && r.peer_guid == offer.peer_guid
            && r.challenge == a.challenge
            && r.session_id == a.session_id
            && r.mode == a.mode
            && r.scope == a.scope
            && r.issued_at >= time - FRESH
            && r.issued_at <= time + FRESH
            && r.expires_at > time
            && r.expires_at <= r.issued_at + FRESH
            && r.attempt_hash == proof.digest
            && a.action == "remember"
            && r.user_guid.as_deref().map(uuid).transpose()?.as_deref() == user,
    )?;
    let row = Stored::load(conn, &r.management_id, live, &r.enrollment_id, time).await?;
    require(
        row.issued_at.is_none()
            && row.user_guid.as_deref() == user
            && row.source == r.source
            && row.token_type == a.destination
            && row.client_guid == proof.client_guid
            && row.attempt_hash == r.attempt_hash
            && row.decision_nonce.as_ref() == Some(&r.decision_nonce)
            && row.access_generation == r.access_generation
            && row.reset_generation == r.reset_generation
            && row.personal_generation == r.personal_generation,
    )?;
    if row.source == "managed" {
        require(live.password_ready && r.password_epoch == Some(live.password_epoch))?;
    } else {
        require(r.password_epoch.is_none())?;
    }
    let ciphertext = if user.is_some() {
        let nonce = secretbox::gen_nonce();
        let token = secretbox::gen_key();
        Some(
            [
                nonce.as_ref(),
                &secretbox::seal(token.as_ref(), &nonce, &row.box_key(signer)?),
            ]
            .concat(),
        )
    } else {
        None
    };
    sqlx::query("UPDATE remember_token SET issued_at=?, expires_at=?, last_sync=?, account_box=?, decision_nonce=NULL
        WHERE management_id=?")
        .bind(time).bind(time+7*DAY).bind(time).bind(ciphertext).bind(&r.management_id)
        .execute(&mut *conn).await?;
    let actor = r.user_guid.as_deref().unwrap_or(&live.peer_id);
    record(
        conn,
        actor,
        "remember_issue",
        if user.is_some() { "account" } else { "client" },
        &r.management_id,
        1,
    )
    .await?;
    Ok(r.management_id)
}
