use super::*;
use crate::{database::Database, AuthenticatedUserInfo};
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use sodiumoxide::{
    crypto::{sealedbox, secretbox},
    randombytes::randombytes,
};

mod owner;
pub use owner::OwnerConfirmation;

const PREFIX: &[u8] = b"TcDesk/policy/v2/device-password\0";
const LEASE: i64 = 7 * 86400 - 300;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DeliveryProof {
    peer_id: String,
    peer_public_key: String,
    delivery_revision: String,
    password_epoch: i64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordChange {
    base_revision: String,
    scope_kind: String,
    scope_id: String,
    effect: String,
    interval_seconds: Option<i64>,
    activate: bool,
    #[serde(skip_serializing)]
    preview: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordRotation {
    peer_guid: String,
    base_revision: String,
    expected_epoch: i64,
    revoke_access: bool,
}

fn guid(blob: &[u8]) -> Result<String, PolicyError> {
    Uuid::from_slice(blob)
        .map(|id| id.to_string())
        .map_err(|_| PolicyError::Forbidden)
}

fn parse_id(text: &str) -> Result<Uuid, PolicyError> {
    Uuid::parse_str(text)
        .ok()
        .filter(|id| id.to_string() == text)
        .ok_or(PolicyError::Forbidden)
}

#[derive(FromRow)]
struct Host {
    enrollment_id: String,
    device_guid: String,
    device_uuid: Vec<u8>,
    peer_guid: Vec<u8>,
    peer_id: String,
    peer_pk: Vec<u8>,
    peer_team: Option<Vec<u8>>,
    approved_team: Option<Vec<u8>>,
    group_id: Option<String>,
    valid: bool,
    tenant_effect: Option<String>,
    group_effect: Option<String>,
    tenant_interval: Option<i64>,
    group_interval: Option<i64>,
    activated: bool,
    local_blocked: bool,
    access_generation: i64,
    delivery_revision: i64,
    password_epoch: i64,
    ack_revision: Option<i64>,
    issued_at: i64,
    password_deadline: i64,
    lease_expires_at: i64,
    ciphertext: Option<Vec<u8>>,
    confirmed_epoch: Option<i64>,
    confirmed_ciphertext: Option<Vec<u8>>,
    offered_epoch: Option<i64>,
    sealed_password: Option<Vec<u8>>,
    legacy_expires_at: Option<i64>,
    last_contact: Option<i64>,
}

macro_rules! hosts {
    ($filter:literal) => { concat!("
SELECT e.id AS enrollment_id, e.device_guid, h.device_uuid, h.peer_guid, h.peer_id,
 h.peer_pk, h.peer_team, d.group_id,
 CASE WHEN v.activated THEN v.approved_team
      WHEN w.peer_guid = h.peer_guid AND w.peer_id = h.peer_id COLLATE BINARY AND w.peer_pk = h.peer_pk
         AND w.device_uuid = h.device_uuid AND w.peer_team IS h.peer_team AND w.approved_team = h.peer_team
      THEN w.approved_team END AS approved_team,
 coalesce(e.revoked_revision IS NULL AND p.status = 1 AND p.id = h.peer_id COLLATE BINARY
    AND p.pk = h.peer_pk AND p.uuid = h.device_uuid AND p.team_guid IS h.peer_team
    AND (d.team_guid IS NULL OR d.team_guid = p.team_guid)
    AND (d.group_id IS NULL OR (g.id IS NOT NULL AND (g.team_guid IS NULL OR g.team_guid = p.team_guid)))
    AND (v.enrollment_id IS NULL OR (v.enrollment_id = e.id AND v.peer_guid = h.peer_guid AND NOT v.invalidated))
    AND NOT EXISTS(SELECT 1 FROM peer s WHERE s.uuid = h.device_uuid AND
         (s.status != 1 OR (s.team_guid IS NOT NULL AND s.team_guid IS NOT p.team_guid)))
    AND NOT EXISTS(SELECT 1 FROM policy_recovery r WHERE r.enrollment_id = e.id AND r.state = 'conflict')
    AND NOT EXISTS(SELECT 1 FROM policy_enrollment_host x JOIN policy_enrollment y ON y.id = x.enrollment_id
        WHERE x.peer_guid = h.peer_guid AND y.id != e.id AND y.revoked_revision IS NULL), 0) AS valid,
 t.effect AS tenant_effect, s.effect AS group_effect,
 t.interval_seconds AS tenant_interval, s.interval_seconds AS group_interval,
 coalesce(v.activated,0) AS activated, coalesce(v.local_blocked,0) AS local_blocked,
 coalesce(v.access_generation,0) AS access_generation, coalesce(v.delivery_revision,0) AS delivery_revision,
 coalesce(v.password_epoch,0) AS password_epoch, v.ack_revision, coalesce(v.issued_at,0) AS issued_at,
 coalesce(v.password_deadline,0) AS password_deadline, coalesce(v.lease_expires_at,0) AS lease_expires_at,
 c.password_epoch AS confirmed_epoch, c.ciphertext AS confirmed_ciphertext,
 o.password_epoch AS offered_epoch,
 v.ciphertext, v.sealed_password, coalesce(w.expires_at,v.legacy_expires_at) AS legacy_expires_at,
 coalesce(v.last_contact,e.last_sync_at) AS last_contact
FROM policy_enrollment e
JOIN policy_enrollment_host h ON h.enrollment_id = e.id
JOIN policy_device d ON d.guid = e.device_guid
LEFT JOIN policy_group g ON g.id = d.group_id
LEFT JOIN peer p ON p.guid = h.peer_guid
LEFT JOIN policy_password_v2 v ON v.device_guid = e.device_guid
LEFT JOIN policy_password_confirmed c ON c.device_guid = v.device_guid AND c.access_generation = v.access_generation
LEFT JOIN policy_password_offered o ON o.device_guid = v.device_guid AND o.enrollment_id = e.id
    AND o.peer_guid = h.peer_guid AND o.access_generation = v.access_generation AND o.password_epoch = v.password_epoch
LEFT JOIN policy_device_password w ON w.enrollment_id = e.id
LEFT JOIN policy_password_scope t ON t.scope_kind = 'tenant' AND t.activated
    AND replace(t.scope_id,'-','') = lower(hex(p.team_guid))
LEFT JOIN policy_password_scope s ON s.scope_kind = 'group' AND s.activated AND s.scope_id = d.group_id
WHERE e.authority = ? AND e.signer_sha256 = ? AND e.revoked_revision IS NULL", $filter) };
}

pub(super) struct Authority {
    name: String,
    fingerprint: String,
    key: Option<hmacsha256::Key>,
}

impl From<&Signer> for Authority {
    fn from(signer: &Signer) -> Self {
        Self {
            name: signer.authority.clone(),
            fingerprint: signer.fingerprint.clone(),
            key: signer.password_key.clone(),
        }
    }
}

impl Authority {
    async fn host(&self, conn: &mut SqliteConnection, id: &str) -> Result<Host, PolicyError> {
        sqlx::query_as(hosts!(" AND e.id = ?"))
            .bind(&self.name)
            .bind(&self.fingerprint)
            .bind(id)
            .fetch_optional(conn)
            .await?
            .ok_or(PolicyError::Forbidden)
    }

    async fn hosts(&self, conn: &mut SqliteConnection) -> Result<Vec<Host>, PolicyError> {
        Ok(sqlx::query_as(hosts!(" ORDER BY e.id"))
            .bind(&self.name)
            .bind(&self.fingerprint)
            .fetch_all(conn)
            .await?)
    }

    fn key(&self, host: &Host, epoch: i64) -> Result<secretbox::Key, PolicyError> {
        let context = serde_json::to_vec(&(
            "TcDesk/policy/v2/at-rest",
            &self.name,
            &self.fingerprint,
            &host.device_guid,
            &host.enrollment_id,
            &host.peer_guid,
            &host.peer_pk,
            &host.peer_team,
            epoch,
            host.access_generation,
        ))?;
        let tag =
            hmacsha256::authenticate(&context, self.key.as_ref().ok_or(PolicyError::Unavailable)?);
        secretbox::Key::from_slice(tag.as_ref()).ok_or(PolicyError::Unavailable)
    }
}

impl Host {
    fn valid(&self) -> bool {
        self.valid && BASE64_STANDARD.encode(&self.device_uuid) == self.device_guid
    }

    fn decision(&self) -> (&'static str, Option<i64>) {
        if !self.valid() {
            return ("invalid", None);
        }
        if self.local_blocked {
            return ("blocked", None);
        }
        let tenant = self.tenant_effect.as_deref();
        let group = self.group_effect.as_deref();
        if tenant.is_none() && group.is_none() {
            return ("inactive", None);
        }
        let source = |effect| match (tenant == Some(effect), group == Some(effect)) {
            (true, true) => "both",
            (true, false) => "tenant",
            (false, true) => "group",
            _ => "inherit",
        };
        if tenant == Some("deny") || group == Some("deny") {
            return (source("deny"), None);
        }
        if tenant != Some("allow") && group != Some("allow") {
            return ("inherit", None);
        }
        (
            source("allow"),
            Some(
                self.tenant_interval
                    .into_iter()
                    .chain(self.group_interval)
                    .min()
                    .unwrap_or(86400),
            ),
        )
    }

    fn enabled(&self, time: i64) -> bool {
        self.activated
            && self.ciphertext.is_some()
            && self.lease_expires_at > time
            && self.decision().1.is_some()
    }

    fn ready(&self, time: i64) -> bool {
        self.enabled(time)
            && self.password_deadline > time
            && self.ack_revision == Some(self.delivery_revision)
    }

    fn confirmed_epoch(&self) -> Option<i64> {
        self.confirmed_epoch
            .filter(|_| self.activated && self.ciphertext.is_some() && self.decision().1.is_some())
    }

    fn rotation_pending(&self, time: i64) -> bool {
        self.confirmed_epoch()
            .is_some_and(|epoch| epoch != self.password_epoch || self.password_deadline <= time)
    }

    fn unconfirmed(&self) -> bool {
        self.activated
            && self.ciphertext.is_some()
            && self.sealed_password.is_some()
            && self.decision().1.is_some()
            && self.confirmed_epoch != Some(self.password_epoch)
    }

    fn offered_epoch(&self) -> Option<i64> {
        self.offered_epoch
            .filter(|&epoch| epoch == self.password_epoch && self.unconfirmed())
    }

    fn reveal(&self, authority: &Authority, offered: bool) -> Result<String, PolicyError> {
        let (Some(epoch), Some(bytes)) = (if offered {
            (self.offered_epoch(), self.ciphertext.as_deref())
        } else {
            (self.confirmed_epoch(), self.confirmed_ciphertext.as_deref())
        }) else {
            return Err(PolicyError::NotFound);
        };
        let (nonce, cipher) = bytes
            .split_at_checked(secretbox::NONCEBYTES)
            .ok_or(PolicyError::Unavailable)?;
        let nonce = secretbox::Nonce::from_slice(nonce).ok_or(PolicyError::Unavailable)?;
        let password = secretbox::open(cipher, &nonce, &authority.key(self, epoch)?)
            .map_err(|_| PolicyError::Unavailable)?;
        String::from_utf8(password).map_err(|_| PolicyError::Unavailable)
    }

    fn issue(
        &mut self,
        authority: &Authority,
        time: i64,
        interval: i64,
    ) -> Result<(), PolicyError> {
        let peer = sign::PublicKey::from_slice(&self.peer_pk).ok_or(PolicyError::Forbidden)?;
        let curve = sign::to_curve25519_pk(&peer).map_err(|_| PolicyError::Forbidden)?;
        let password = BASE64_URL_SAFE_NO_PAD.encode(randombytes(18));
        self.password_epoch += 1;
        let nonce = secretbox::gen_nonce();
        let mut encrypted = nonce.as_ref().to_vec();
        encrypted.extend(secretbox::seal(
            password.as_bytes(),
            &nonce,
            &authority.key(self, self.password_epoch)?,
        ));
        self.ciphertext = Some(encrypted);
        self.sealed_password = Some(sealedbox::seal(password.as_bytes(), &curve));
        self.issued_at = time;
        self.password_deadline = time + interval;
        if self.lease_expires_at == 0 {
            self.lease_expires_at = time + LEASE;
        }
        Ok(())
    }

    fn status(&self, time: i64) -> Result<Value, PolicyError> {
        let (source, interval) = self.decision();
        let status = if !self.activated {
            "legacy"
        } else if self.ciphertext.is_none() {
            "disabled"
        } else if self.ack_revision == Some(self.delivery_revision) {
            "acknowledged"
        } else {
            "pending"
        };

        Ok(json!({
            "peer_guid": guid(&self.peer_guid)?, "peer_id":self.peer_id,
            "enrollment_id":self.enrollment_id, "device_guid":self.device_guid,
            "tenant_guid": self.peer_team.as_deref().map(guid).transpose()?, "group_id": self.group_id,
            "enabled": interval.is_some(), "source": source, "interval_seconds": interval,
            "password_epoch":self.password_epoch, "delivery_revision":self.delivery_revision.to_string(),
            "password_deadline": (self.password_deadline > 0).then_some(self.password_deadline),
            "delivery_status":status, "last_contact":self.last_contact, "local_blocked":self.local_blocked,
            "lease_expires_at": (self.lease_expires_at > 0).then_some(self.lease_expires_at),
            "legacy_expires_at":self.legacy_expires_at, "can_reveal": self.confirmed_epoch().is_some(),
            "confirmed_epoch":self.confirmed_epoch(), "rotation_pending":self.rotation_pending(time),
            "offered_epoch":self.offered_epoch()
        }))
    }

    async fn save(&self, conn: &mut SqliteConnection) -> Result<(), PolicyError> {
        sqlx::query("INSERT INTO policy_password_v2(device_guid, enrollment_id, peer_guid, approved_team,
             activated, local_blocked, delivery_revision, access_generation, password_epoch, ack_revision,
             issued_at, password_deadline, lease_expires_at, ciphertext, sealed_password, legacy_expires_at, last_contact)
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
             ON CONFLICT(device_guid) DO UPDATE SET
              approved_team=excluded.approved_team, activated=excluded.activated, local_blocked=excluded.local_blocked,
              delivery_revision=excluded.delivery_revision, access_generation=excluded.access_generation,
              password_epoch=excluded.password_epoch, ack_revision=excluded.ack_revision, issued_at=excluded.issued_at,
              password_deadline=excluded.password_deadline, lease_expires_at=excluded.lease_expires_at,
              ciphertext=excluded.ciphertext, sealed_password=excluded.sealed_password,
              legacy_expires_at=excluded.legacy_expires_at, last_contact=excluded.last_contact")
            .bind(&self.device_guid).bind(&self.enrollment_id).bind(&self.peer_guid).bind(&self.approved_team)
            .bind(self.activated).bind(self.local_blocked).bind(self.delivery_revision).bind(self.access_generation)
            .bind(self.password_epoch).bind(self.ack_revision).bind(self.issued_at).bind(self.password_deadline)
            .bind(self.lease_expires_at).bind(&self.ciphertext).bind(&self.sealed_password)
            .bind(self.legacy_expires_at).bind(self.last_contact)
            .execute(&mut *conn).await?;

        if self.activated {
            sqlx::query("DELETE FROM policy_device_password WHERE enrollment_id = ?")
                .bind(&self.enrollment_id)
                .execute(conn)
                .await?;
        }
        Ok(())
    }

    async fn reconcile(
        &mut self,
        conn: &mut SqliteConnection,
        authority: &Authority,
        action: Action,
        actor: &str,
        time: i64,
    ) -> Result<(), PolicyError> {
        let old = (
            self.activated,
            self.local_blocked,
            self.password_epoch,
            self.password_deadline,
            self.lease_expires_at,
        );
        if let Action::Block(value) = action {
            self.local_blocked = value;
        }
        self.activated |=
            self.tenant_effect.is_some() || self.group_effect.is_some() || self.local_blocked;
        let mut event = None;
        if let Some(interval) = self.decision().1 {
            self.password_deadline = self.password_deadline.min(self.issued_at + interval);
            if matches!(action, Action::Rotate(true)) {
                self.access_generation += 1;
                self.confirmed_epoch = None;
            }
            if self.ciphertext.is_none()
                || matches!(action, Action::Rotate(true))
                || (self.confirmed_epoch == Some(self.password_epoch)
                    && (self.password_deadline <= time || matches!(action, Action::Rotate(false))))
            {
                event = Some(match action {
                    Action::Rotate(true) => "rotate_and_revoke",
                    Action::Rotate(false) => "rotate_password",
                    _ if self.ciphertext.is_none() => "issue_password",
                    _ => "scheduled_rotation",
                });
                self.issue(authority, time, interval)?;
            }
            if matches!(action, Action::Sync) {
                // A delayed retry must deliver the same unconfirmed secret, even after its deadline.
                if self.password_deadline <= time {
                    self.issued_at = time;
                    self.password_deadline = time + interval;
                }
                if self.lease_expires_at <= time + 86400 {
                    self.lease_expires_at = time + LEASE;
                }
            }
        } else if self.ciphertext.is_some() || (!old.1 && self.local_blocked) {
            self.access_generation += 1;
            self.issued_at = 0;
            self.password_deadline = 0;
            self.lease_expires_at = 0;
            self.ciphertext = None;
            self.sealed_password = None;
            event = Some("disable_password");
        }
        if old
            != (
                self.activated,
                self.local_blocked,
                self.password_epoch,
                self.password_deadline,
                self.lease_expires_at,
            )
        {
            self.delivery_revision += 1;
            self.ack_revision = None;
        }
        if let Some(event) = event {
            let revision = current_revision(conn).await?;
            audit(
                conn,
                actor,
                event,
                &Scope::parse("device", &self.device_guid)?,
                revision,
                "applied",
                None,
            )
            .await?;
        }
        self.save(conn).await
    }
}

#[derive(Clone, Copy)]
enum Action {
    Sync,
    Block(bool),
    Rotate(bool),
    Refresh,
}

// A ticket approves the policy key, but only explicit v1 consent binds a host.
pub(super) async fn legacy_peer(
    conn: &mut SqliteConnection,
    id: &str,
    device: &str,
    peer_id: &str,
    peer_pk: &[u8],
) -> Result<Vec<u8>, PolicyError> {
    let uuid = BASE64_STANDARD
        .decode(device)
        .map_err(|_| PolicyError::Forbidden)?;
    sqlx::query_scalar(
        "SELECT p.guid FROM peer p JOIN policy_device d ON d.guid = ?1
         LEFT JOIN policy_group g ON g.id = d.group_id
         WHERE p.id = ?2 COLLATE BINARY AND p.pk = ?3 AND p.uuid = ?4 AND p.status = 1
           AND (d.team_guid IS NULL OR d.team_guid = p.team_guid)
           AND (d.group_id IS NULL OR (g.id IS NOT NULL AND (g.team_guid IS NULL OR g.team_guid = p.team_guid)))
           AND NOT EXISTS (SELECT 1 FROM peer s WHERE s.uuid = p.uuid
                 AND (s.status != 1 OR (s.team_guid IS NOT NULL AND s.team_guid IS NOT p.team_guid)))
           AND NOT EXISTS (SELECT 1 FROM policy_recovery WHERE enrollment_id = ?5 AND state = 'conflict')
           AND NOT EXISTS (SELECT 1 FROM policy_password_pins WHERE enrollment_id = ?5)
           AND NOT EXISTS (SELECT 1 FROM policy_password_scope s WHERE s.activated
                 AND s.scope_kind = 'tenant' AND replace(s.scope_id,'-','') = lower(hex(p.team_guid)))
           AND NOT EXISTS (SELECT 1 FROM policy_password_v2 v WHERE (v.device_guid = ?1 OR v.peer_guid = p.guid)
                 AND (v.activated OR v.local_blocked OR v.invalidated))
           AND NOT EXISTS (SELECT 1 FROM policy_device_password w WHERE w.enrollment_id = ?5
                 AND w.peer_guid IS NOT NULL AND w.peer_guid != p.guid)
           AND NOT EXISTS (SELECT 1 FROM policy_enrollment_host h JOIN policy_enrollment e ON e.id = h.enrollment_id
                 WHERE (e.id = ?5 AND (h.peer_guid != p.guid OR h.peer_id != p.id COLLATE BINARY
                    OR h.peer_pk != p.pk OR h.device_uuid != p.uuid OR h.peer_team IS NOT p.team_guid))
                    OR (e.id != ?5 AND e.revoked_revision IS NULL AND h.peer_guid = p.guid))",
    )
    .bind(device).bind(peer_id).bind(peer_pk).bind(uuid).bind(id)
    .fetch_optional(conn).await?.ok_or(PolicyError::Forbidden)
}

pub(super) struct LiveHost {
    pub(super) peer_guid: Vec<u8>,
    pub(super) peer_id: String,
    pub(super) peer_pk: Vec<u8>,
    pub(super) access_generation: i64,
    pub(super) password_epoch: i64,
    pub(super) confirmed_epoch: Option<i64>,
    pub(super) offered_epoch: Option<i64>,
    pub(super) lease_expires_at: i64,
    pub(super) password_deadline: i64,
    pub(super) managed_enabled: bool,
    pub(super) password_ready: bool,
}

pub(super) async fn valid_binding(
    conn: &mut SqliteConnection,
    authority: &str,
    fingerprint: &str,
    id: &str,
) -> Result<bool, PolicyError> {
    Ok(sqlx::query_as::<_, Host>(hosts!(" AND e.id = ?"))
        .bind(authority)
        .bind(fingerprint)
        .bind(id)
        .fetch_optional(conn)
        .await?
        .is_some_and(|host| host.valid()))
}

pub(super) async fn live_host(
    conn: &mut SqliteConnection,
    signer: &Signer,
    enrollment_id: &str,
) -> Result<LiveHost, PolicyError> {
    let host = Authority::from(signer).host(conn, enrollment_id).await?;
    if !host.valid() {
        return Err(PolicyError::Forbidden);
    }
    let time = now()?;
    Ok(LiveHost {
        managed_enabled: host.enabled(time),
        password_ready: host.ready(time),
        confirmed_epoch: host.confirmed_epoch(),
        offered_epoch: host.offered_epoch(),
        peer_guid: host.peer_guid,
        peer_id: host.peer_id,
        peer_pk: host.peer_pk,
        access_generation: host.access_generation,
        password_epoch: host.password_epoch,
        lease_expires_at: host.lease_expires_at,
        password_deadline: host.password_deadline,
    })
}

impl PolicyStore<'_> {
    pub async fn device_password_v2(
        &self,
        signer: &Signer,
        request: DeviceRequest,
    ) -> Result<Signed, PolicyError> {
        let (proof, key) = verify_proof(Signed {
            payload: request.payload,
            signature: request.signature,
        })?;
        let platform = proof.validate(signer, Operation::PasswordV2)?;
        let challenge = Challenge::verify(request.challenge, signer, &proof)?;
        let id = proof
            .enrollment_id
            .as_deref()
            .ok_or(PolicyError::Forbidden)?;
        let report = proof.password_v2.as_ref().ok_or(PolicyError::Forbidden)?;
        let reported = revision(&report.delivery_revision)?;
        if proof.ticket_sha256.is_some()
            || proof.effective_sources.is_some()
            || !matches!(proof.status.as_str(), "ack" | "sync" | "block" | "unblock")
            || report.password_epoch < 0
        {
            return Err(PolicyError::Forbidden);
        }
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let enrollment = load_enrollment(&mut tx, signer, id, &proof.device_guid).await?;

        if enrollment.public_key != key.as_ref()
            || enrollment.platform != platform
            || enrollment.revoked_revision.is_some()
            || enrollment.catalog_sha256 != proof.catalog_sha256
            || proof.applied_revision.is_none()
            || proof.applied_revision != enrollment.delivered_revision.map(|v| v.to_string())
        {
            return Err(PolicyError::Forbidden);
        }
        challenge.consume(&mut tx).await?;
        let bound: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM policy_enrollment_host WHERE enrollment_id = ?)",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        if !bound {
            if proof.status != "sync" || reported != 0 || report.password_epoch != 0 {
                return Err(PolicyError::Forbidden);
            }
            let peer_key =
                decode_public_key(&report.peer_public_key).ok_or(PolicyError::Forbidden)?;
            let peer = legacy_peer(
                &mut tx,
                id,
                &proof.device_guid,
                &report.peer_id,
                peer_key.as_ref(),
            )
            .await?;
            let reply = Signed::sign(
                signer,
                PREFIX,
                &json!({
                    "schema_version":2, "authority":signer.authority, "device_guid":proof.device_guid,
                    "enrollment_id":id, "nonce":proof.nonce, "peer_guid":guid(&peer)?,
                    "peer_id":report.peer_id, "peer_public_key":report.peer_public_key,
                    "activated":false,"enabled":false,"local_blocked":false,
                    "delivery_revision":"0","password_epoch":0,"access_generation":0,
                    "issued_at":0,"password_deadline":0,"lease_expires_at":0,"sealed_password":null,
                }),
            )?;
            tx.commit().await?;
            return Ok(reply);
        }
        // Only a subsequently approved enrollment can replace an invalidated identity.
        sqlx::query(
            "UPDATE policy_password_v2 SET enrollment_id = ?1, peer_guid =
                (SELECT peer_guid FROM policy_enrollment_host WHERE enrollment_id = ?1),
                invalidated = 0, approved_team = NULL, last_contact = NULL
            WHERE device_guid = ?2 AND enrollment_id != ?1
                AND EXISTS(SELECT 1 FROM policy_enrollment_host WHERE enrollment_id = ?1)",
        )
        .bind(id)
        .bind(&proof.device_guid)
        .execute(&mut *tx)
        .await?;
        let authority = Authority::from(signer);
        let mut host = authority.host(&mut tx, id).await?;
        if report.peer_id != host.peer_id
            || report.peer_public_key != BASE64_STANDARD.encode(&host.peer_pk)
            || reported > host.delivery_revision
            || report.password_epoch > host.password_epoch
        {
            return Err(PolicyError::Forbidden);
        }
        let current =
            reported == host.delivery_revision && report.password_epoch == host.password_epoch;
        let time = now()?;
        let action = match proof.status.as_str() {
            "sync" => Action::Sync,
            "block" => Action::Block(true),
            "unblock" if current => Action::Block(false),
            _ => Action::Refresh,
        };
        host.last_contact = Some(time);
        let confirmable = host.ciphertext.is_some()
            && host.decision().1.is_some()
            && host.lease_expires_at > host.issued_at;
        if proof.status == "ack" && host.ciphertext.is_some() && !confirmable {
            return Err(PolicyError::Forbidden);
        }
        // A sync reports the last persisted signed delivery. Save it before a due rotation
        // so that losing the ACK cannot lose the installed password.
        if proof.status == "ack"
            || (matches!(action, Action::Sync)
                && current
                && confirmable
                && host.ack_revision != Some(reported))
        {
            if current {
                host.ack_revision = Some(reported);
                host.confirmed_epoch = Some(host.password_epoch);
            }
            host.save(&mut tx).await?;
        }
        if proof.status != "ack" {
            host.reconcile(&mut tx, &authority, action, "device", time)
                .await?;
        }
        let reply = Signed::sign(
            signer,
            PREFIX,
            &json!({
                "schema_version":2, "authority":signer.authority, "device_guid":host.device_guid,
                "enrollment_id":id, "nonce":proof.nonce, "peer_guid":guid(&host.peer_guid)?,
                "peer_id":host.peer_id,"peer_public_key":report.peer_public_key, "activated":host.activated,
                "enabled":host.ciphertext.is_some(), "local_blocked":host.local_blocked,
                "delivery_revision":host.delivery_revision.to_string(),"password_epoch":host.password_epoch,
                "access_generation":host.access_generation,"issued_at":host.issued_at,
                "password_deadline":host.password_deadline,"lease_expires_at":host.lease_expires_at,
                "sealed_password":host.sealed_password.as_deref().map(|s| BASE64_STANDARD.encode(s)),
            }),
        )?;
        if host.unconfirmed() && host.offered_epoch != Some(host.password_epoch) {
            sqlx::query("INSERT OR REPLACE INTO policy_password_offered VALUES (?,?,?,?,?)")
                .bind(&host.device_guid)
                .bind(&host.enrollment_id)
                .bind(&host.peer_guid)
                .bind(host.access_generation)
                .bind(host.password_epoch)
                .execute(&mut *tx)
                .await?;
        }
        tx.commit().await?;
        Ok(reply)
    }

    async fn password_admin(
        &self,
        actor: &AuthenticatedUserInfo,
        system_only: bool,
    ) -> Result<(sqlx::Transaction<'_, sqlx::Sqlite>, String), PolicyError> {
        if !actor.is_interactive()
            || !actor.is_admin_or_tenant_admin()
            || (system_only && !actor.is_system_admin())
        {
            return Err(PolicyError::Forbidden);
        }
        let lifetime = self.db.session_lifetime_hours().await;
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let name = sqlx::query_scalar(
            "SELECT u.name FROM user u JOIN api_session s ON s.user = u.guid
            WHERE u.guid = ? AND u.status = 1 AND s.token_hash = ?
            AND coalesce(s.last_active_at, s.created_at) > datetime('now', printf('-%d hours', ?))
            AND u.role = ? AND (u.role = 1 OR u.team = ?)",
        )
        .bind(&actor.user_id)
        .bind(Database::token_hash(&actor.access_token))
        .bind(lifetime)
        .bind(if actor.is_system_admin() { 1 } else { 2 })
        .bind(&actor.team_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(PolicyError::Forbidden)?;
        Ok((tx, name))
    }

    pub async fn password_inventory(
        &self,
        signer: &Signer,
        actor: &AuthenticatedUserInfo,
    ) -> Result<Value, PolicyError> {
        let (mut tx, _) = self.password_admin(actor, false).await?;
        let revision = current_revision(&mut tx).await?;
        let mut scopes = Vec::new();
        if actor.is_system_admin() {
            let rows: Vec<(String,String,String,String,Option<i64>,bool)> = sqlx::query_as("
              WITH candidates(kind,id,name) AS (
                SELECT 'tenant', substr(h,1,8)||'-'||substr(h,9,4)||'-'||substr(h,13,4)||'-'||
                    substr(h,17,4)||'-'||substr(h,21),name FROM (SELECT lower(hex(guid)) AS h,name FROM team)
                UNION ALL SELECT 'group',id,name FROM policy_group)
              SELECT kind,id,name,coalesce(effect,'inherit'),interval_seconds,coalesce(activated,0)
              FROM candidates LEFT JOIN policy_password_scope ON scope_kind = kind AND scope_id = id
              ORDER BY kind,name,id").fetch_all(&mut *tx).await?;

            for (kind, id, name, effect, interval, active) in rows {
                scopes.push(json!({"scope_kind":kind,"scope_id":id,"name":name,
                    "effect":effect,"interval_seconds":interval,"activated":active}));
            }
        }
        let time = now()?;
        let mut hosts = Vec::new();
        for host in Authority::from(signer).hosts(&mut tx).await? {
            if actor.is_system_admin()
                || (host.valid()
                    && host.approved_team.as_ref() == Some(&actor.team_id)
                    && host.peer_team == host.approved_team)
            {
                let mut status = host.status(time)?;
                if actor.is_system_admin() {
                    status["owner"] = owner::owner(&mut tx, &host).await?;
                }
                hosts.push(status);
            }
        }
        tx.commit().await?;
        Ok(json!({"revision":revision.to_string(),"hosts":hosts,"scopes":scopes}))
    }

    pub async fn change_password_policy(
        &self,
        signer: &Signer,
        actor: &AuthenticatedUserInfo,
        change: PasswordChange,
        apply: bool,
    ) -> Result<Value, PolicyError> {
        let (mut tx, name) = self.password_admin(actor, true).await?;
        let current = current_revision(&mut tx).await?;
        if current != revision(&change.base_revision)? {
            return Err(PolicyError::Conflict(current));
        }
        if !matches!(change.effect.as_str(), "inherit" | "allow" | "deny")
            || change
                .interval_seconds
                .is_some_and(|v| change.effect != "allow" || !(3600..=2592000).contains(&v))
        {
            return Err(PolicyError::Invalid(
                "Invalid password policy or interval".into(),
            ));
        }
        let id = parse_id(&change.scope_id)?;
        let (kind, exists) = match change.scope_kind.as_str() {
            "tenant" => (
                "tenant",
                sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM team WHERE guid = ?)")
                    .bind(id.as_bytes().as_slice())
                    .fetch_one(&mut *tx)
                    .await?,
            ),
            "group" => (
                "group",
                sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM policy_group WHERE id = ?)",
                )
                .bind(&change.scope_id)
                .fetch_one(&mut *tx)
                .await?,
            ),
            _ => return Err(PolicyError::NotFound),
        };
        if !exists {
            return Err(PolicyError::NotFound);
        }

        sqlx::query("INSERT INTO policy_password_scope(scope_kind,scope_id,effect,interval_seconds,activated)
            VALUES (?,?,?,?,?) ON CONFLICT(scope_kind,scope_id) DO UPDATE SET effect=excluded.effect,
            interval_seconds=excluded.interval_seconds, activated=excluded.activated")
            .bind(kind).bind(&change.scope_id).bind(&change.effect).bind(change.interval_seconds)
            .bind(change.activate).execute(&mut *tx).await?;
        let authority = Authority::from(signer);
        let time = now()?;
        let mut affected = Vec::new();
        let mut preview_hosts = Vec::new();
        let mut targets = Vec::new();
        let mut revocations = 0i64;
        for host in authority.hosts(&mut tx).await? {
            let matches = if kind == "tenant" {
                host.peer_team.as_deref() == Some(id.as_bytes().as_slice())
            } else {
                host.group_id.as_ref() == Some(&change.scope_id)
            };
            if !matches {
                continue;
            }
            let mut status = host.status(time)?;
            let (_, interval) = host.decision();
            let revoke = interval.is_none() && host.ciphertext.is_some();
            let mut tokens: Vec<Vec<u8>> = Vec::new();
            if revoke {
                tokens = sqlx::query_scalar("SELECT CAST(management_id AS BLOB) FROM remember_token WHERE
                    peer_guid = ? AND source = 'managed' AND revoked_at IS NULL AND expires_at > unixepoch()
                    ORDER BY management_id").bind(&host.peer_guid).fetch_all(&mut *tx).await?;
                revocations += tokens.len() as i64;
            }
            targets.push(json!([
                host.enrollment_id,
                host.peer_guid,
                host.peer_team,
                host.group_id,
                host.valid(),
                host.delivery_revision,
                host.password_epoch,
                host.legacy_expires_at,
                tokens
            ]));
            status["revoke"] = json!(revoke);
            let deadline = interval.map(|duration| {
                let due = host.password_deadline.min(host.issued_at + duration);
                if due <= time {
                    time + duration
                } else {
                    due
                }
            });
            status["password_deadline"] = json!(deadline);
            preview_hosts.push(status);
            affected.push(host);
        }

        let checksum = sha256_hex(&serde_json::to_vec(&(&change, targets))?);
        if !apply {
            tx.rollback().await?;
            return Ok(json!({"revision":current.to_string(),"hosts":preview_hosts,
                    "revocations":revocations, "preview":checksum}));
        }
        if change.preview.as_ref() != Some(&checksum) {
            return Err(PolicyError::Conflict(current));
        }
        let next = bump(&mut tx).await?;
        let count = affected.len();
        for mut host in affected {
            host.reconcile(&mut tx, &authority, Action::Refresh, &name, time)
                .await?;
        }
        audit(
            &mut tx,
            &name,
            "password_policy",
            &Scope {
                kind,
                id: change.scope_id,
            },
            next,
            &format!(
                "{} active={} hosts={count} revoked={revocations}",
                change.effect, change.activate
            ),
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({"revision":next.to_string()}))
    }

    pub async fn rotate_password(
        &self,
        signer: &Signer,
        actor: &AuthenticatedUserInfo,
        request: PasswordRotation,
    ) -> Result<Value, PolicyError> {
        let (mut tx, name) = self.password_admin(actor, true).await?;
        let peer = parse_id(&request.peer_guid)?;
        let authority = Authority::from(signer);
        let mut host = authority.by_peer(&mut tx, peer).await?;
        if host.delivery_revision != revision(&request.base_revision)?
            || host.password_epoch != request.expected_epoch
        {
            return Err(PolicyError::Conflict(host.delivery_revision));
        }
        if host.decision().1.is_none() {
            return Err(PolicyError::Forbidden);
        }
        let time = now()?;
        host.reconcile(
            &mut tx,
            &authority,
            Action::Rotate(request.revoke_access),
            &name,
            time,
        )
        .await?;
        tx.commit().await?;
        host.status(time)
    }

    pub async fn reveal_password_v2(
        &self,
        signer: &Signer,
        actor: &AuthenticatedUserInfo,
        request: &PasswordReveal,
    ) -> Result<Value, PolicyError> {
        self.reveal_password(signer, actor, request, false).await
    }

    pub async fn reveal_offered_password_v2(
        &self,
        signer: &Signer,
        actor: &AuthenticatedUserInfo,
        request: &PasswordReveal,
    ) -> Result<Value, PolicyError> {
        self.reveal_password(signer, actor, request, true).await
    }

    async fn reveal_password(
        &self,
        signer: &Signer,
        actor: &AuthenticatedUserInfo,
        request: &PasswordReveal,
        offered: bool,
    ) -> Result<Value, PolicyError> {
        let (mut tx, name) = self.password_admin(actor, false).await?;
        let peer = parse_id(&request.peer_guid)?;
        let authority = Authority::from(signer);
        let host = authority.by_peer(&mut tx, peer).await?;
        if !actor.is_system_admin()
            && (host.approved_team.as_ref() != Some(&actor.team_id)
                || host.peer_team != host.approved_team)
        {
            return Err(PolicyError::NotFound);
        }

        let password = host.reveal(&authority, offered)?;
        let rotation_pending = offered || host.rotation_pending(now()?);
        let revision = current_revision(&mut tx).await?;
        audit(
            &mut tx,
            &name,
            if offered {
                "reveal_offered_device_password"
            } else {
                "reveal_device_password"
            },
            &Scope::parse("device", &host.device_guid)?,
            revision,
            "revealed",
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({"peer_id":host.peer_id,"password":password,
            "expires_at":null, "confirmed_epoch":host.confirmed_epoch(),
            "offered_epoch":host.offered_epoch(), "rotation_pending":rotation_pending}))
    }

    pub fn password_rotation_task(
        &self,
        signer: &Signer,
    ) -> impl std::future::Future<Output = ()> + Send + 'static {
        let pool = self.db.pool.clone();
        let authority = Authority::from(signer);
        async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                interval.tick().await;
                if let Err(error) = authority.rotate_due(&pool).await {
                    log::error!("Managed password rotation unavailable: {error:?}");
                }
            }
        }
    }
}

impl Authority {
    async fn by_peer(&self, conn: &mut SqliteConnection, peer: Uuid) -> Result<Host, PolicyError> {
        let host: Host = sqlx::query_as(hosts!(" AND h.peer_guid = ?"))
            .bind(&self.name)
            .bind(&self.fingerprint)
            .bind(peer.as_bytes().as_slice())
            .fetch_optional(conn)
            .await?
            .ok_or(PolicyError::NotFound)?;
        if !host.valid() {
            return Err(PolicyError::NotFound);
        }
        Ok(host)
    }

    pub(super) async fn rotate_due(&self, pool: &sqlx::SqlitePool) -> Result<(), PolicyError> {
        let ids: Vec<String> = sqlx::query_scalar(
            "SELECT v.enrollment_id FROM policy_password_v2 v
            JOIN policy_enrollment e ON e.id = v.enrollment_id
            JOIN policy_password_confirmed c ON c.device_guid = v.device_guid
                AND c.access_generation = v.access_generation AND c.password_epoch = v.password_epoch
            WHERE v.ciphertext IS NOT NULL AND v.password_deadline <= unixepoch()
            AND v.lease_expires_at > unixepoch()
            AND e.revoked_revision IS NULL AND e.authority = ? AND e.signer_sha256 = ?",
        )
        .bind(&self.name)
        .bind(&self.fingerprint)
        .fetch_all(pool)
        .await?;

        for id in ids {
            let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
            let mut host = self.host(&mut tx, &id).await?;
            let time = now()?;
            if host.ciphertext.is_some() && host.password_deadline <= time {
                host.reconcile(&mut tx, self, Action::Refresh, "scheduler", time)
                    .await?;
                tx.commit().await?;
            }
        }
        Ok(())
    }
}
