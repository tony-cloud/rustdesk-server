use super::*;
use crate::{database::Database, AuthenticatedUserInfo};
use base64::prelude::BASE64_URL_SAFE_NO_PAD;
use sodiumoxide::crypto::sealedbox;

const PASSWORD_PREFIX: &[u8] = b"TcDesk/policy/v1/device-password\0";
// Leave five minutes for clients whose clocks lag behind the authority.
const TTL: i64 = 7 * 24 * 60 * 60 - 300;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Consent {
    peer_id: String,
    peer_public_key: String,
    consent_id: String,
    tenant_guid: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordReveal {
    pub peer_guid: String,
}

fn canonical_uuid(text: &str) -> Result<Uuid, PolicyError> {
    Uuid::parse_str(text)
        .ok()
        .filter(|id| id.to_string() == text)
        .ok_or(PolicyError::Forbidden)
}

#[derive(FromRow)]
struct Binding {
    enrollment_id: String,
    device_guid: String,
    peer_guid: Vec<u8>,
    peer_id: String,
    peer_pk: Vec<u8>,
    peer_team: Option<Vec<u8>>,
    approved_team: Option<Vec<u8>>,
    consent_id: String,
    epoch: String,
    expires_at: i64,
}

impl Binding {
    fn password(&self, signer: &Signer) -> Result<String, PolicyError> {
        let key = signer
            .password_key
            .as_ref()
            .ok_or(PolicyError::Unavailable)?;
        let input = serde_json::to_vec(&(
            "TcDesk/policy/v1/derive-device-password",
            &signer.authority,
            &signer.fingerprint,
            &self.enrollment_id,
            &self.device_guid,
            &self.peer_guid,
            &self.peer_id,
            &self.peer_pk,
            &self.peer_team,
            &self.approved_team,
            &self.consent_id,
            &self.epoch,
        ))?;
        let tag = hmacsha256::authenticate(&input, key);
        Ok(BASE64_URL_SAFE_NO_PAD.encode(&tag.as_ref()[..18]))
    }
}

// Renewal and reveal must agree on the exact same live, unexpired peer.
async fn active_binding(
    conn: &mut SqliteConnection,
    signer: &Signer,
    peer_guid: &[u8],
) -> Result<Option<Binding>, PolicyError> {
    Ok(sqlx::query_as(
        "SELECT w.enrollment_id, e.device_guid, w.peer_guid, w.peer_id, w.peer_pk,
                w.peer_team, w.approved_team, w.consent_id, w.epoch, w.expires_at
         FROM policy_device_password w
         JOIN policy_enrollment e ON e.id = w.enrollment_id
         JOIN policy_device d ON d.guid = e.device_guid
         JOIN peer p ON p.guid = w.peer_guid
         WHERE p.guid = ? AND p.status = 1 AND p.id = w.peer_id AND p.pk = w.peer_pk
           AND p.uuid = w.device_uuid AND p.team_guid IS w.peer_team
           AND (w.approved_team IS NULL OR w.approved_team = p.team_guid)
           AND (d.team_guid IS NULL OR d.team_guid = p.team_guid)
           AND e.authority = ? AND e.signer_sha256 = ? AND e.revoked_revision IS NULL
           AND NOT EXISTS(SELECT 1 FROM policy_password_pins WHERE enrollment_id = e.id)
           AND w.expires_at > unixepoch()",
    )
    .bind(peer_guid)
    .bind(&signer.authority)
    .bind(&signer.fingerprint)
    .fetch_optional(conn)
    .await?)
}

impl PolicyStore<'_> {
    pub(in crate::policy) async fn managed_password_status(
        conn: &mut SqliteConnection,
        guid: &str,
    ) -> Result<Value, PolicyError> {
        let v2: Option<(String, String, Option<i64>, bool)> = sqlx::query_as(
            "SELECT state, peer_id, expires_at, approved_team IS NOT NULL
             FROM policy_password_status_v2 WHERE device_guid = ?",
        )
        .bind(guid)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some((state, peer_id, expires_at, tenant_access)) = v2 {
            return Ok(json!({
                "state": state, "peer_id": peer_id, "expires_at": expires_at,
                "tenant_access": tenant_access,
            }));
        }
        let row: Option<(Option<String>, Option<i64>, bool, bool, bool)> = sqlx::query_as(
            "SELECT w.peer_id, w.expires_at, w.approved_team IS NOT NULL,
                    (p.guid IS NOT NULL AND p.status = 1 AND p.id = w.peer_id AND p.pk = w.peer_pk
                        AND p.uuid = w.device_uuid AND p.team_guid IS w.peer_team
                        AND (w.approved_team IS NULL OR w.approved_team = p.team_guid)
                        AND (d.team_guid IS NULL OR d.team_guid = p.team_guid)),
                    (w.expires_at IS NOT NULL AND w.expires_at > unixepoch())
             FROM policy_enrollment e
             JOIN policy_device d ON d.guid = e.device_guid
             LEFT JOIN policy_device_password w ON w.enrollment_id = e.id
             LEFT JOIN peer p ON p.guid = w.peer_guid
             WHERE e.device_guid = ? AND e.revoked_revision IS NULL
               AND NOT EXISTS (SELECT 1 FROM policy_password_pins WHERE enrollment_id = e.id)
             LIMIT 1",
        )
        .bind(guid)
        .fetch_optional(&mut *conn)
        .await?;
        let Some((peer_id, expires_at, tenant_access, peer_valid, unexpired)) = row else {
            return Ok(json!({ "state": "inactive" }));
        };
        if peer_valid && unexpired {
            Ok(json!({
                "state": "active",
                "peer_id": peer_id,
                "expires_at": expires_at,
                "tenant_access": tenant_access,
            }))
        } else if expires_at.is_some() && !unexpired {
            Ok(json!({
                "state": "expired",
                "peer_id": peer_id,
                "expires_at": expires_at,
            }))
        } else {
            let host: Option<crate::tenant::UnissuedPassword> =
                sqlx::query_as(crate::tenant::UNISSUED_PASSWORDS)
                    .bind(guid)
                    .fetch_optional(conn)
                    .await?;
            let state = match host {
                Some((_, Some(_), _)) => "not_issued",
                Some((_, None, _)) => "unbound",
                None => "inactive",
            };
            Ok(json!({ "state": state }))
        }
    }

    pub async fn configure_password_key(
        &self,
        signer: &mut Signer,
        path: &Path,
    ) -> Result<(), PolicyError> {
        signer.password_key = None;
        let expected: Option<String> =
            sqlx::query_scalar("SELECT password_key_sha256 FROM policy_authority WHERE id = 1")
                .fetch_one(&self.db.pool)
                .await?;
        let path = path.to_owned();
        let create = expected.is_none();
        let seed = tokio::task::spawn_blocking(move || match read_seed(&path) {
            Err(error) if create && error.kind() == io::ErrorKind::NotFound => {
                create_seed(&path)?;
                read_seed(&path)
            }
            result => result,
        })
        .await
        .map_err(|_| PolicyError::Unavailable)?
        .map_err(|error| {
            log::error!("Cannot open managed device password key: {error}");
            PolicyError::Unavailable
        })?;
        let fingerprint = sha256_hex(seed.as_ref());
        if sign::keypair_from_seed(&seed).0 == signer.public {
            return Err(PolicyError::Unavailable);
        }
        let registered: String = sqlx::query_scalar(
            "UPDATE policy_authority SET password_key_sha256 = coalesce(password_key_sha256, ?)
             WHERE id = 1 RETURNING password_key_sha256",
        )
        .bind(&fingerprint)
        .fetch_one(&self.db.pool)
        .await?;
        if registered != fingerprint {
            return Err(PolicyError::Unavailable);
        }
        signer.password_key = hmacsha256::Key::from_slice(seed.as_ref());
        Ok(())
    }

    pub async fn challenge(
        &self,
        signer: &Signer,
        request: ChallengeRequest,
    ) -> Result<Value, PolicyError> {
        if request.operation != Operation::Password {
            return signer.challenge(request);
        }
        if request.authority != signer.authority || !valid_device_guid(&request.device_guid) {
            return Err(PolicyError::Forbidden);
        }
        let id = request
            .enrollment_id
            .as_deref()
            .ok_or(PolicyError::Forbidden)?;
        let uuid = BASE64_STANDARD
            .decode(&request.device_guid)
            .map_err(|_| PolicyError::Forbidden)?;
        let epoch = sqlx::query_scalar(
            "INSERT INTO policy_device_password (enrollment_id, device_uuid)
             SELECT id, ? FROM policy_enrollment WHERE id = ? AND device_guid = ?
               AND authority = ? AND signer_sha256 = ? AND revoked_revision IS NULL
             ON CONFLICT(enrollment_id) DO UPDATE SET device_uuid = excluded.device_uuid
             RETURNING epoch",
        )
        .bind(uuid)
        .bind(id)
        .bind(&request.device_guid)
        .bind(&signer.authority)
        .bind(&signer.fingerprint)
        .fetch_optional(&self.db.pool)
        .await?
        .ok_or(PolicyError::Forbidden)?;
        signer.sign_challenge(request, Some(epoch))
    }

    pub async fn device_password(
        &self,
        signer: &Signer,
        request: DeviceRequest,
    ) -> Result<Signed, PolicyError> {
        let (proof, key) = verify_proof(Signed {
            payload: request.payload,
            signature: request.signature,
        })?;
        let platform = proof.validate(signer, Operation::Password)?;
        let challenge = Challenge::verify(request.challenge, signer, &proof)?;
        let id = proof
            .enrollment_id
            .as_deref()
            .ok_or(PolicyError::Forbidden)?;
        let consent = proof
            .device_password
            .as_ref()
            .ok_or(PolicyError::Forbidden)?;
        let consent_id = canonical_uuid(&consent.consent_id)?;
        let tenant = consent
            .tenant_guid
            .as_deref()
            .map(canonical_uuid)
            .transpose()?;
        let tenant = tenant.as_ref().map(|id| id.as_bytes().as_slice());
        let peer_key = decode_public_key(&consent.peer_public_key).ok_or(PolicyError::Forbidden)?;
        let curve_key = sign::to_curve25519_pk(&peer_key).map_err(|_| PolicyError::Forbidden)?;
        if consent_id.get_version_num() != 4
            || consent_id.get_variant() != uuid::Variant::RFC4122
            || consent.peer_id.is_empty()
            || consent.peer_id.len() > 256
            || consent.peer_id.contains('\0')
            || proof.ticket_sha256.is_some()
            || proof.effective_sources.is_some()
            || !matches!(
                proof.status.as_str(),
                "enable" | "sync" | "disable" | "provision"
            )
            || (proof.status == "provision" && tenant.is_some())
        {
            return Err(PolicyError::Forbidden);
        }
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let enrollment = load_enrollment(&mut tx, signer, id, &proof.device_guid).await?;
        if enrollment.public_key != key.as_ref()
            || enrollment.platform != platform
            || enrollment.revoked_revision.is_some()
            || proof.catalog_sha256 != enrollment.catalog_sha256
            || proof.applied_revision.is_none()
            || proof.applied_revision
                != enrollment.delivered_revision.map(|value| value.to_string())
        {
            return Err(PolicyError::Forbidden);
        }
        let epoch: Option<String> = sqlx::query_scalar(
            "SELECT epoch FROM policy_device_password WHERE enrollment_id = ?1
                 AND NOT EXISTS(SELECT 1 FROM policy_password_pins WHERE enrollment_id = ?1)",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        if epoch.is_none() || epoch != challenge.password_epoch {
            return Err(PolicyError::Forbidden);
        }
        challenge.consume(&mut tx).await?;
        let peer: Option<(Vec<u8>, Option<Vec<u8>>)> = sqlx::query_as(
            "SELECT p.guid, p.team_guid FROM peer p
             JOIN policy_device_password w ON w.device_uuid = p.uuid
             JOIN policy_device d ON d.guid = ?
             WHERE w.enrollment_id = ? AND p.id = ? AND p.pk = ? AND p.status = 1
               AND (d.team_guid IS NULL OR d.team_guid = p.team_guid)
               AND (? IS NULL OR p.team_guid = ?)",
        )
        .bind(&proof.device_guid)
        .bind(id)
        .bind(&consent.peer_id)
        .bind(peer_key.as_ref())
        .bind(tenant)
        .bind(tenant)
        .fetch_optional(&mut *tx)
        .await?;
        let mut sealed_password = None;
        let mut expires_at = 0;
        if proof.status == "disable" {
            sqlx::query(
                "DELETE FROM policy_device_password WHERE enrollment_id = ?
                         AND (consent_id IS NULL OR (consent_id = ? AND approved_team IS ?
                              AND peer_id = ? AND peer_pk = ?))",
            )
            .bind(id)
            .bind(&consent.consent_id)
            .bind(tenant)
            .bind(&consent.peer_id)
            .bind(peer_key.as_ref())
            .execute(&mut *tx)
            .await?;
        } else if let Some((guid, team)) = peer {
            if proof.status == "enable" {
                let verified = password_v2::legacy_peer(
                    &mut tx,
                    id,
                    &proof.device_guid,
                    &consent.peer_id,
                    peer_key.as_ref(),
                )
                .await?;
                if verified != guid {
                    return Err(PolicyError::Forbidden);
                }
                let bound: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM policy_enrollment_host WHERE enrollment_id = ?)",
                )
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
                if !bound {
                    recovery::bind_host(&mut tx, id, &guid).await?;
                }
                sqlx::query(
                    "UPDATE policy_device_password SET epoch = hex(randomblob(32)), peer_guid = ?,
                     peer_id = ?, peer_pk = ?, peer_team = ?, approved_team = ?, consent_id = ?,
                     expires_at = unixepoch() + ? WHERE enrollment_id = ?",
                )
                .bind(&guid)
                .bind(&consent.peer_id)
                .bind(peer_key.as_ref())
                .bind(team)
                .bind(tenant)
                .bind(&consent.consent_id)
                .bind(TTL)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            } else if proof.status == "provision" {
                // Only a fresh fleet enrollment seeds this identity. A retry
                // with an active consent falls through to the normal renewal.
                sqlx::query(
                    "UPDATE policy_device_password SET epoch = hex(randomblob(32)),
                         consent_id = ?, expires_at = unixepoch() + ?
                     WHERE enrollment_id = ? AND peer_guid = ? AND peer_id = ? AND peer_pk = ?
                       AND peer_team IS ? AND approved_team IS NULL
                       AND consent_id IS NULL AND expires_at IS NULL",
                )
                .bind(&consent.consent_id)
                .bind(TTL)
                .bind(id)
                .bind(&guid)
                .bind(&consent.peer_id)
                .bind(peer_key.as_ref())
                .bind(team)
                .execute(&mut *tx)
                .await?;
            }
            if let Some(binding) = active_binding(&mut tx, signer, &guid)
                .await?
                .filter(|binding| {
                    binding.enrollment_id == id
                        && binding.consent_id == consent.consent_id
                        && binding.approved_team.as_deref() == tenant
                })
            {
                let password = binding.password(signer)?;
                sealed_password =
                    Some(BASE64_STANDARD.encode(sealedbox::seal(password.as_bytes(), &curve_key)));
                expires_at = sqlx::query_scalar(
                    "UPDATE policy_device_password SET expires_at = unixepoch() + ?
                     WHERE enrollment_id = ? AND expires_at > unixepoch() RETURNING expires_at",
                )
                .bind(TTL)
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
            }
        } else if proof.status == "enable" {
            // A new local approval supersedes the old one even if the new peer is ineligible.
            sqlx::query("DELETE FROM policy_device_password WHERE enrollment_id = ?")
                .bind(id)
                .execute(&mut *tx)
                .await?;
        }
        if proof.status != "sync" {
            let revision = current_revision(&mut tx).await?;
            audit(
                &mut tx,
                "device",
                "device_password",
                &Scope::parse("device", &proof.device_guid)?,
                revision,
                if sealed_password.is_some() {
                    "enabled"
                } else {
                    "inactive"
                },
                None,
            )
            .await?;
        }
        let response = Signed::sign(
            signer,
            PASSWORD_PREFIX,
            &json!({
                "schema_version": SCHEMA, "authority": signer.authority, "device_guid": proof.device_guid,
                "enrollment_id": id, "nonce": proof.nonce, "peer_id": consent.peer_id,
                "peer_public_key": consent.peer_public_key, "consent_id": consent.consent_id,
                "tenant_guid": consent.tenant_guid, "expires_at": expires_at, "sealed_password": sealed_password,
            }),
        )?;
        tx.commit().await?;
        Ok(response)
    }

    pub async fn reveal_device_password(
        &self,
        signer: &Signer,
        actor: &AuthenticatedUserInfo,
        request: PasswordReveal,
    ) -> Result<Value, PolicyError> {
        if !actor.is_interactive() || !actor.is_admin_or_tenant_admin() {
            return Err(PolicyError::Forbidden);
        }
        let peer = canonical_uuid(&request.peer_guid)?;
        let pinned: bool = sqlx::query_scalar(
            "SELECT EXISTS(
            SELECT 1 FROM policy_password_v2 WHERE peer_guid = ? AND activated)",
        )
        .bind(peer.as_bytes().as_slice())
        .fetch_one(&self.db.pool)
        .await?;
        if pinned {
            return self.reveal_password_v2(signer, actor, &request).await;
        }
        let lifetime = self.db.session_lifetime_hours().await;
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let binding = active_binding(&mut tx, signer, peer.as_bytes())
            .await?
            .ok_or(PolicyError::NotFound)?;
        let username: String = sqlx::query_scalar(
            "SELECT u.name FROM user u JOIN api_session s ON s.user = u.guid
             WHERE u.guid = ? AND u.status = 1 AND s.token_hash = ?
               AND coalesce(s.last_active_at, s.created_at) > datetime('now', printf('-%d hours', ?))
               AND (u.role = 1 OR (u.role = 2 AND u.team = ?))",
        )
        .bind(&actor.user_id).bind(Database::token_hash(&actor.access_token)).bind(lifetime)
        .bind(&binding.approved_team).fetch_optional(&mut *tx).await?.ok_or(PolicyError::NotFound)?;
        let password = binding.password(signer)?;
        let revision = current_revision(&mut tx).await?;
        audit(
            &mut tx,
            &username,
            "reveal_device_password",
            &Scope::parse("device", &binding.device_guid)?,
            revision,
            "revealed",
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(
            json!({"peer_id": binding.peer_id, "password": password, "expires_at": binding.expires_at}),
        )
    }
}
