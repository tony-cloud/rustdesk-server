use super::*;
use crate::branding::{get, DEFAULT_COLOR, DEFAULT_TITLE, MAX_LOGO_BYTES};

const PREFIX: &[u8] = b"TcDesk/policy/v1/branding\0";

async fn branding_team(
    conn: &mut SqliteConnection,
    guid: &str,
    id: &str,
) -> Result<Option<Uuid>, PolicyError> {
    let Some(team) = bootstrap::registered_team(conn, guid).await? else {
        return Ok(None);
    };
    // A ticket can predate host binding. A bound enrollment must still match
    // the approved registration even if another alias belongs to the same team.
    let eligible: bool = sqlx::query_scalar(
        "SELECT EXISTS(
            SELECT 1 FROM policy_device d JOIN team t ON t.guid = ?
            LEFT JOIN policy_group g ON g.id = d.group_id
            LEFT JOIN policy_enrollment_host h ON h.enrollment_id = ?
            LEFT JOIN peer p ON p.guid = h.peer_guid
            WHERE d.guid = ?
              AND (d.group_id IS NULL OR (g.id IS NOT NULL AND (g.team_guid IS NULL OR g.team_guid = t.guid)))
              AND (h.enrollment_id IS NULL OR
                   (h.device_uuid = ? AND p.uuid = h.device_uuid AND p.id = h.peer_id COLLATE BINARY
                    AND p.pk = h.peer_pk AND p.team_guid = t.guid AND h.peer_team = t.guid)))",
    )
    .bind(&team)
    .bind(id)
    .bind(guid)
    .bind(
        BASE64_STANDARD
            .decode(guid)
            .map_err(|_| PolicyError::Forbidden)?,
    )
    .fetch_one(conn)
    .await?;
    Ok(Uuid::from_slice(&team).ok().filter(|_| eligible))
}

impl PolicyStore<'_> {
    pub async fn branding(
        &self,
        signer: &Signer,
        request: DeviceRequest,
        logo_sha256: Option<&str>,
    ) -> Result<Value, PolicyError> {
        let (proof, key) = verify_proof(Signed {
            payload: request.payload,
            signature: request.signature,
        })?;
        let platform = proof.validate(signer, Operation::Branding)?;
        let challenge = Challenge::verify(request.challenge, signer, &proof)?;
        let id = proof
            .enrollment_id
            .as_deref()
            .ok_or(PolicyError::Forbidden)?;
        if proof.status != "applied"
            || proof.ticket_sha256.is_some()
            || proof.effective_sources.is_some()
            || proof.applied_revision.is_none()
        {
            return Err(PolicyError::Forbidden);
        }
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let enrollment = load_enrollment(&mut tx, signer, id, &proof.device_guid).await?;
        if enrollment.public_key != key.as_ref()
            || enrollment.platform != platform
            || enrollment.revoked_revision.is_some()
            || proof.catalog_sha256 != enrollment.catalog_sha256
            || proof.applied_revision != enrollment.delivered_revision.map(|v| v.to_string())
        {
            return Err(PolicyError::Forbidden);
        }
        challenge.consume(&mut tx).await?;
        let team = branding_team(&mut tx, &proof.device_guid, id).await?;
        let settings = match team {
            Some(team) => get(&mut tx, team.as_bytes()).await?,
            None => None,
        };
        tx.commit().await?;

        let (title, color, logo) = match settings {
            Some(brand) => (brand.client_title, brand.accent_color, brand.logo_png),
            None => (DEFAULT_TITLE.into(), DEFAULT_COLOR.into(), None),
        };
        if logo
            .as_ref()
            .is_some_and(|bytes| bytes.len() > MAX_LOGO_BYTES)
        {
            return Err(PolicyError::Unavailable);
        }
        let digest = logo.as_deref().map(sha256_hex);
        let branding = Signed::sign(
            signer,
            PREFIX,
            &json!({
                "schema_version": SCHEMA, "authority": signer.authority,
                "device_guid": proof.device_guid, "enrollment_id": id, "nonce": proof.nonce,
                "tenant_guid": team.map(|id| id.to_string()), "client_title": title,
                "accent_color": color, "logo_sha256": digest,
            }),
        )?;
        // The PNG adds at most 400 KiB after base64 encoding.
        if branding.payload.len() > 64 * 1024 {
            return Err(PolicyError::Unavailable);
        }
        let image = logo
            .filter(|_| digest.as_deref() != logo_sha256)
            .map(|bytes| BASE64_STANDARD.encode(bytes));
        Ok(json!({ "branding": branding, "logo_png": image }))
    }
}
