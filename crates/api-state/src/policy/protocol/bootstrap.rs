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
}

// Registration identifies the target, not the policy key. Duplicate machine IDs
// cannot safely identify a single peer, even if one of the peers is disabled.
async fn live_peer(conn: &mut SqliteConnection, guid: &str) -> Result<Vec<u8>, PolicyError> {
    let uuid = BASE64_STANDARD
        .decode(guid)
        .map_err(|_| PolicyError::Forbidden)?;
    sqlx::query_scalar(
        "SELECT p.guid FROM peer p LEFT JOIN policy_device d ON d.guid = ?
         WHERE p.uuid = ? AND p.status = 1 AND (d.team_guid IS NULL OR d.team_guid = p.team_guid)
           AND NOT EXISTS (SELECT 1 FROM peer other WHERE other.uuid = p.uuid AND other.guid != p.guid)",
    )
    .bind(guid)
    .bind(uuid)
    .fetch_optional(conn)
    .await?
    .ok_or(PolicyError::Forbidden)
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
        let peer = live_peer(&mut tx, guid).await?;
        if !available(&mut tx, guid).await? {
            return Err(PolicyError::Invalid(
                "Revoke the existing enrollment, ticket or approval first".into(),
            ));
        }
        sqlx::query(
            "DELETE FROM policy_bootstrap WHERE device_guid = ? AND expires_at <= unixepoch()",
        )
        .bind(guid)
        .execute(&mut *tx)
        .await?;
        let approved = sqlx::query(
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
        .await?;
        if approved.rows_affected() != 1 {
            return Err(PolicyError::NotFound);
        }
        sqlx::query("DELETE FROM policy_bootstrap WHERE device_guid = ? AND approved = 0")
            .bind(guid)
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
        let peer = live_peer(&mut tx, guid).await?;
        challenge.consume(&mut tx).await?;
        if &proof.catalog_sha256 != catalog_hash {
            tx.commit().await?;
            return Err(PolicyError::CatalogMismatch);
        }
        sqlx::query("DELETE FROM policy_bootstrap WHERE enrollment_id IS NULL AND expires_at <= unixepoch()")
            .execute(&mut *tx)
            .await?;
        let approval: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT enrollment_id FROM policy_bootstrap WHERE device_guid = ? AND peer_guid = ?
             AND public_key = ? AND platform = ? AND authority = ? AND signer_sha256 = ?
             AND approved = 1 AND (enrollment_id IS NOT NULL OR expires_at > unixepoch())",
        )
        .bind(guid)
        .bind(&peer)
        .bind(key.as_ref())
        .bind(platform)
        .bind(&signer.authority)
        .bind(&signer.fingerprint)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((enrollment_id,)) = approval else {
            if !available(&mut tx, guid).await? {
                return Err(PolicyError::Forbidden);
            }
            let fingerprint = sha256_hex(key.as_ref());
            let changed = sqlx::query(
                "INSERT INTO policy_bootstrap (device_guid, peer_guid, fingerprint, public_key, platform,
                    authority, signer_sha256, expires_at, request_id)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, unixepoch() + ?8, ?9
                 WHERE (SELECT count(*) FROM policy_bootstrap WHERE device_guid = ?1) < ?10
                    OR EXISTS(SELECT 1 FROM policy_bootstrap WHERE device_guid = ?1 AND fingerprint = ?3 AND platform = ?5)
                 ON CONFLICT(device_guid, fingerprint, platform) DO UPDATE SET expires_at = excluded.expires_at
                 WHERE approved = 0 AND peer_guid = ?2 AND public_key = ?4 AND authority = ?6 AND signer_sha256 = ?7",
            )
            .bind(guid)
            .bind(peer)
            .bind(fingerprint)
            .bind(key.as_ref())
            .bind(platform)
            .bind(&signer.authority)
            .bind(&signer.fingerprint)
            .bind(REQUEST_TTL)
            .bind(Uuid::new_v4().to_string())
            .bind(MAX_REQUESTS_PER_DEVICE)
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
