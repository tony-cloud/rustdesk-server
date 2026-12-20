use super::*;
use crate::{policy::store::remember_device, AuthenticatedUserInfo};

const REQUEST_TTL: i64 = 24 * 60 * 60;
const MAX_REQUESTS_PER_DEVICE: i64 = 4;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapApproval {
    base_revision: String,
    request_id: String,
    fingerprint: String,
    platform: String,
    peer_id: Option<String>,
    peer_fingerprint: Option<String>,
}

#[derive(FromRow, Serialize)]
struct Registration {
    id: String,
    enabled: bool,
    #[sqlx(default)]
    selectable: bool,
    #[serde(skip)]
    guid: Vec<u8>,
    #[serde(skip)]
    team_guid: Option<Vec<u8>>,
    #[serde(skip)]
    policy_team: Option<Vec<u8>>,
}

#[derive(Serialize)]
struct Registrations {
    peers: Vec<Registration>,
    same_team: bool,
    reason: &'static str,
    #[serde(skip)]
    uuid: Vec<u8>,
    #[serde(skip)]
    team: Option<Vec<u8>>,
}

impl Registrations {
    async fn load(conn: &mut SqliteConnection, guid: &str) -> Result<Self, PolicyError> {
        let uuid = BASE64_STANDARD
            .decode(guid)
            .map_err(|_| PolicyError::Forbidden)?;
        let mut peers: Vec<Registration> = sqlx::query_as(
            "SELECT p.id, p.guid, p.status = 1 AS enabled, p.team_guid,
                    d.team_guid AS policy_team
             FROM peer p LEFT JOIN policy_device d ON d.guid = ?
             WHERE p.uuid = ? ORDER BY p.id",
        )
        .bind(guid)
        .bind(&uuid)
        .fetch_all(conn)
        .await?;
        let same_team = peers
            .windows(2)
            .all(|pair| pair[0].team_guid == pair[1].team_guid);
        // An unassigned alias can coexist with one assigned team, but cannot
        // provide the host identity or satisfy a policy team restriction.
        let team = peers.iter().find_map(|p| p.team_guid.clone());
        let team_mismatch = peers.iter().any(|p| {
            (p.team_guid.is_some() && p.team_guid != team)
                || (p.policy_team.is_some() && p.policy_team != team)
        });
        let reason = if peers.is_empty() {
            "missing"
        } else if team_mismatch {
            "team_mismatch"
        } else if peers.iter().any(|p| !p.enabled) {
            "disabled"
        } else if peers.len() == 1 {
            "unique"
        } else {
            "duplicate"
        };
        for peer in &mut peers {
            peer.selectable = matches!(reason, "unique" | "duplicate") && peer.team_guid == team;
        }
        Ok(Self {
            peers,
            same_team,
            reason,
            uuid,
            team,
        })
    }

    fn unique_peer(&self) -> Result<Option<&[u8]>, PolicyError> {
        match self.reason {
            "unique" => Ok(Some(&self.peers[0].guid)),
            "duplicate" => Ok(None),
            _ => Err(PolicyError::Forbidden),
        }
    }
}

async fn expire_requests(conn: &mut SqliteConnection) -> Result<(), PolicyError> {
    sqlx::query(
        "DELETE FROM policy_bootstrap WHERE enrollment_id IS NULL AND expires_at <= unixepoch()",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM policy_bootstrap_candidate WHERE expires_at <= unixepoch()
         AND NOT EXISTS (SELECT 1 FROM policy_bootstrap b WHERE b.request_id = policy_bootstrap_candidate.request_id)",
    )
    .execute(conn)
    .await?;
    Ok(())
}

async fn available(conn: &mut SqliteConnection, guid: &str) -> Result<bool, PolicyError> {
    Ok(sqlx::query_scalar(
        "SELECT NOT EXISTS(SELECT 1 FROM policy_enrollment WHERE device_guid = ? AND revoked_revision IS NULL)
            AND NOT EXISTS(SELECT 1 FROM policy_ticket WHERE device_guid = ? AND expires_at > unixepoch())
            AND NOT EXISTS(SELECT 1 FROM policy_bootstrap WHERE device_guid = ? AND approved = 1
                           AND expires_at > unixepoch())",
    )
    .bind(guid)
    .bind(guid)
    .bind(guid)
    .fetch_one(conn)
    .await?)
}

impl PolicyStore<'_> {
    pub(in crate::policy) async fn registration_status(
        conn: &mut SqliteConnection,
        guid: &str,
    ) -> Result<Value, PolicyError> {
        Ok(json!(Registrations::load(conn, guid).await?))
    }

    pub async fn approve_bootstrap(
        &self,
        admin: &AuthenticatedUserInfo,
        signer: &Signer,
        guid: &str,
        request: BootstrapApproval,
    ) -> Result<Value, PolicyError> {
        if !admin.is_system_admin() {
            return Err(PolicyError::Forbidden);
        }
        let target = Scope::parse("device", guid)?;
        let (mut tx, _) = self
            .edit(admin, &request.base_revision, "bootstrap", &target)
            .await?;
        let registrations = Registrations::load(&mut tx, guid).await?;
        let peer = registrations.unique_peer()?;
        if !available(&mut tx, guid).await? {
            return Err(PolicyError::Invalid(
                "Revoke the existing enrollment, ticket or approval first".into(),
            ));
        }
        expire_requests(&mut tx).await?;
        let approved = if let Some(peer) = peer {
            if request.peer_id.is_some() || request.peer_fingerprint.is_some() {
                return Err(PolicyError::NotFound);
            }
            sqlx::query(
                "UPDATE policy_bootstrap SET approved = 1, expires_at = unixepoch() + ?
                 WHERE device_guid = ? AND peer_guid = ? AND request_id = ? AND fingerprint = ? AND platform = ?
                   AND authority = ? AND signer_sha256 = ? AND approved = 0 AND expires_at > unixepoch()",
            )
            .bind(REQUEST_TTL)
            .bind(guid)
            .bind(peer)
            .bind(&request.request_id)
            .bind(&request.fingerprint)
            .bind(&request.platform)
            .bind(&signer.authority)
            .bind(&signer.fingerprint)
            .execute(&mut *tx)
            .await?
        } else {
            if !admin.is_interactive()
                || !sqlx::query_scalar::<_, bool>(
                    "SELECT EXISTS(SELECT 1 FROM user WHERE guid = ? AND role = 1 AND status = 1)",
                )
                .bind(&admin.user_id)
                .fetch_one(&mut *tx)
                .await?
            {
                return Err(PolicyError::Forbidden);
            }
            let (Some(id), Some(host_key)) = (&request.peer_id, &request.peer_fingerprint) else {
                return Err(PolicyError::NotFound);
            };
            // About displays the raw host public key in space-separated hex groups.
            let host_key = host_key.replace(' ', "");
            if id.is_empty()
                || host_key.len() != 64
                || !host_key.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(PolicyError::NotFound);
            }
            sqlx::query(
                "INSERT INTO policy_bootstrap (request_id, device_guid, peer_guid, fingerprint, platform,
                    public_key, authority, signer_sha256, approved, expires_at)
                 SELECT c.request_id, c.device_guid, p.guid, c.fingerprint, c.platform,
                    c.public_key, c.authority, c.signer_sha256, 1, unixepoch() + ?
                 FROM policy_bootstrap_candidate c JOIN peer p ON p.uuid = c.uuid
                 WHERE c.device_guid = ? AND c.uuid = ? AND c.request_id = ? AND c.fingerprint = ?
                   AND c.platform = ? AND c.authority = ? AND c.signer_sha256 = ? AND c.expires_at > unixepoch()
                   AND p.id = ? COLLATE BINARY AND length(p.pk) = 32 AND hex(p.pk) = ?
                   AND p.team_guid IS ?",
            )
            .bind(REQUEST_TTL)
            .bind(guid)
            .bind(&registrations.uuid)
            .bind(&request.request_id)
            .bind(&request.fingerprint)
            .bind(&request.platform)
            .bind(&signer.authority)
            .bind(&signer.fingerprint)
            .bind(id)
            .bind(host_key.to_ascii_uppercase())
            .bind(registrations.team.as_deref())
            .execute(&mut *tx)
            .await?
        };
        if approved.rows_affected() != 1 {
            return Err(PolicyError::NotFound);
        }
        sqlx::query("DELETE FROM policy_bootstrap WHERE device_guid = ? AND approved = 0")
            .bind(guid)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM policy_bootstrap_candidate WHERE device_guid = ? AND request_id != ?",
        )
        .bind(guid)
        .bind(&request.request_id)
        .execute(&mut *tx)
        .await?;
        remember_device(&mut tx, guid).await?;
        let revision = bump(&mut tx).await?;
        audit(
            &mut tx,
            &admin.username,
            "bootstrap",
            &target,
            revision,
            "approved",
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({ "revision": revision.to_string() }))
    }

    pub async fn bootstrap(
        &self,
        signer: &Signer,
        request: DeviceRequest,
    ) -> Result<Value, PolicyError> {
        let (proof, key) = verify_proof(Signed {
            payload: request.payload,
            signature: request.signature,
        })?;
        let platform = proof.validate(signer, Operation::Bootstrap)?;
        let challenge = Challenge::verify(request.challenge, signer, &proof)?;
        if proof.status != "enrolling"
            || proof.applied_revision.is_some()
            || proof.effective_sources.is_some()
            || proof.ticket_sha256.is_some()
        {
            return Err(PolicyError::Forbidden);
        }
        let target = Scope::parse("device", &proof.device_guid)?;
        let guid = &target.id;
        let catalog_hash = &catalog()?.sha256;
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let registrations = Registrations::load(&mut tx, guid).await?;
        let peer = registrations.unique_peer()?;
        challenge.consume(&mut tx).await?;
        if &proof.catalog_sha256 != catalog_hash {
            tx.commit().await?;
            return Err(PolicyError::CatalogMismatch);
        }
        expire_requests(&mut tx).await?;
        // A singleton approval cannot authorize a duplicate, even on an upgraded database.
        let approval: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT b.enrollment_id FROM policy_bootstrap b JOIN peer p ON p.guid = b.peer_guid
             LEFT JOIN policy_bootstrap_candidate c ON c.request_id = b.request_id
             WHERE b.device_guid = ? AND p.uuid = ? AND b.public_key = ? AND b.platform = ?
               AND b.authority = ? AND b.signer_sha256 = ? AND b.approved = 1
               AND (b.enrollment_id IS NOT NULL OR b.expires_at > unixepoch())
               AND ((?7 AND c.uuid = p.uuid AND c.device_guid = b.device_guid AND c.public_key = b.public_key
                     AND c.platform = b.platform AND c.authority = b.authority AND c.signer_sha256 = b.signer_sha256)
                    OR (NOT ?7 AND c.request_id IS NULL))
               AND p.team_guid IS ?8",
        )
        .bind(guid)
        .bind(&registrations.uuid)
        .bind(key.as_ref())
        .bind(platform)
        .bind(&signer.authority)
        .bind(&signer.fingerprint)
        .bind(peer.is_none())
        .bind(registrations.team.as_deref())
        .fetch_optional(&mut *tx)
        .await?;
        let Some((enrollment_id,)) = approval else {
            if !available(&mut tx, guid).await? {
                return Err(PolicyError::Forbidden);
            }
            let fingerprint = sha256_hex(key.as_ref());
            let others: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM (
                    SELECT request_id FROM policy_bootstrap WHERE device_guid = ?1 AND (fingerprint != ?2 OR platform != ?3)
                    UNION
                    SELECT request_id FROM policy_bootstrap_candidate WHERE device_guid = ?1 AND (fingerprint != ?2 OR platform != ?3)
                 )",
            )
            .bind(guid)
            .bind(&fingerprint)
            .bind(platform)
            .fetch_one(&mut *tx)
            .await?;
            if others >= MAX_REQUESTS_PER_DEVICE {
                return Err(PolicyError::Forbidden);
            }
            let insert = if peer.is_some() {
                "INSERT INTO policy_bootstrap (device_guid, peer_guid, fingerprint, public_key, platform,
                    authority, signer_sha256, expires_at, request_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, unixepoch() + ?8, ?9)
                 ON CONFLICT(device_guid, fingerprint, platform) DO UPDATE SET expires_at = excluded.expires_at
                 WHERE approved = 0 AND peer_guid = ?2 AND public_key = ?4 AND authority = ?6 AND signer_sha256 = ?7"
            } else {
                "INSERT INTO policy_bootstrap_candidate (device_guid, uuid, fingerprint, public_key, platform,
                    authority, signer_sha256, expires_at, request_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, unixepoch() + ?8, ?9)
                 ON CONFLICT(device_guid, fingerprint, platform) DO UPDATE SET expires_at = excluded.expires_at
                 WHERE uuid = ?2 AND public_key = ?4 AND authority = ?6 AND signer_sha256 = ?7"
            };
            let changed = sqlx::query(insert)
                .bind(guid)
                .bind(peer.unwrap_or(&registrations.uuid))
                .bind(fingerprint)
                .bind(key.as_ref())
                .bind(platform)
                .bind(&signer.authority)
                .bind(&signer.fingerprint)
                .bind(REQUEST_TTL)
                .bind(Uuid::new_v4().to_string())
                .execute(&mut *tx)
                .await?;
            if changed.rows_affected() != 1 {
                return Err(PolicyError::Forbidden);
            }
            tx.commit().await?;
            return Ok(json!({ "state": "pending" }));
        };

        let (id, revision) = if let Some(id) = enrollment_id {
            let enrollment = load_enrollment(&mut tx, signer, &id, guid).await?;
            if enrollment.public_key != key.as_ref()
                || enrollment.platform != platform
                || enrollment.revoked_revision.is_some()
                || enrollment.applied_revision.is_some()
            {
                return Err(PolicyError::Forbidden);
            }
            (id, current_revision(&mut tx).await?)
        } else {
            let id = Uuid::new_v4().to_string();
            sqlx::query(
                "INSERT INTO policy_enrollment (id, device_guid, public_key, authority, signer_sha256, platform, catalog_sha256)
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(&id)
            .bind(guid)
            .bind(key.as_ref())
            .bind(&signer.authority)
            .bind(&signer.fingerprint)
            .bind(platform)
            .bind(catalog_hash)
            .execute(&mut *tx)
            .await?;
            sqlx::query("UPDATE policy_bootstrap SET enrollment_id = ? WHERE device_guid = ? AND approved = 1")
                .bind(&id)
                .bind(guid)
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
        sqlx::query(
            "UPDATE policy_enrollment SET delivered_revision = ?, last_sync_at = unixepoch(),
                     catalog_sha256 = ?, unsupported = ? WHERE id = ?",
        )
        .bind(revision)
        .bind(catalog_hash)
        .bind(omitted)
        .bind(&id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(json!({
            "public_key": BASE64_STANDARD.encode(signer.public.as_ref()),
            "enrollment_id": id,
            "snapshot": snapshot,
        }))
    }
}
