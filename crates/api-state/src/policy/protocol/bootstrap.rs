use super::*;
use crate::{policy::store::remember_device, AuthenticatedUserInfo};

const REQUEST_TTL: i64 = 24 * 60 * 60;
const MAX_REQUESTS_PER_DEVICE: i64 = 4;

const HOST_PREFIX: &[u8] = b"TcDesk/policy/v1/bootstrap-host\0";
const FLEET_PREFIX: &[u8] = b"TcDesk/policy/v1/bootstrap-host-fleet\0";
const HOST_REQUEST: &str = "host-v1:";
const FLEET_REQUEST: &str = "host-v1:fleet:";

// Older servers compare this column with the ordinary signing key fingerprint.
// They must never approve or redeem a host-bound request as a legacy singleton.
fn host_signer(signer: &Signer, fleet: bool) -> String {
    sha256_hex(&signed_bytes(
        if fleet {
            b"TcDesk/policy/v1/bootstrap-host-fleet-signer\0"
        } else {
            b"TcDesk/policy/v1/bootstrap-host-signer\0"
        },
        signer.public.as_ref(),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HostProof {
    pub(super) peer_id: String,
    peer_public_key: String,
    signature: String,
}

impl HostProof {
    pub(super) fn verify(
        &self,
        proof: &Proof,
        fingerprint: &str,
    ) -> Result<sign::PublicKey, PolicyError> {
        let key = decode_public_key(&self.peer_public_key).ok_or(PolicyError::Forbidden)?;
        let signature = BASE64_STANDARD
            .decode(&self.signature)
            .ok()
            .and_then(|bytes| sign::Signature::from_bytes(&bytes).ok())
            .ok_or(PolicyError::Forbidden)?;
        let (prefix, payload): (&[u8], _) = if proof.operation == Operation::Recover {
            (
                b"TcDesk/policy/v1/recover-host\0",
                serde_json::to_vec(&(
                    &proof.authority,
                    &proof.device_guid,
                    &proof.platform,
                    &proof.catalog_sha256,
                    &proof.nonce,
                    fingerprint,
                    &self.peer_id,
                    &self.peer_public_key,
                    &proof.enrollment_id,
                    &proof.instance_id,
                    false,
                ))?,
            )
        } else {
            let prefix = if proof.status == "enrolling-host-fleet" {
                FLEET_PREFIX
            } else {
                HOST_PREFIX
            };
            (
                prefix,
                serde_json::to_vec(&(
                    &proof.authority,
                    &proof.device_guid,
                    &proof.platform,
                    &proof.catalog_sha256,
                    &proof.nonce,
                    fingerprint,
                    &self.peer_id,
                    &self.peer_public_key,
                ))?,
            )
        };
        if !sign::verify_detached(&signature, &signed_bytes(prefix, &payload), &key) {
            return Err(PolicyError::Forbidden);
        }
        Ok(key)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, untagged)]
pub enum BootstrapApproval {
    Host {
        base_revision: String,
        request_id: String,
        platform: String,
        peer_id: String,
        managed_password: Option<bool>,
    },
    Legacy {
        base_revision: String,
        request_id: String,
        platform: String,
        peer_id: String,
        confirm_legacy: bool,
    },
    Manual {
        base_revision: String,
        request_id: String,
        platform: String,
        fingerprint: String,
        peer_id: Option<String>,
        peer_fingerprint: Option<String>,
    },
}

#[derive(FromRow, Serialize)]
struct Registration {
    id: String,
    enabled: bool,
    #[sqlx(default)]
    selectable: bool,
    #[sqlx(default)]
    #[serde(skip_serializing_if = "Option::is_none")]
    host_check: Option<String>,
    #[serde(skip)]
    guid: Vec<u8>,
    #[serde(skip)]
    pk: Vec<u8>,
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
            "SELECT p.id, p.guid, p.pk, p.status = 1 AS enabled, p.team_guid,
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

    fn select(&self, id: &str) -> Result<&Registration, PolicyError> {
        self.peers
            .iter()
            .find(|peer| peer.selectable && !id.is_empty() && peer.id == id && peer.pk.len() == 32)
            .ok_or(PolicyError::Forbidden)
    }

    fn unique_peer(&self) -> Result<Option<&[u8]>, PolicyError> {
        match self.reason {
            "unique" => Ok(Some(&self.peers[0].guid)),
            "duplicate" => Ok(None),
            _ => Err(PolicyError::Forbidden),
        }
    }
}

pub(super) async fn registered_team(
    conn: &mut SqliteConnection,
    guid: &str,
) -> Result<Option<Vec<u8>>, PolicyError> {
    let registrations = Registrations::load(conn, guid).await?;
    Ok(registrations.team.filter(|_| {
        registrations
            .peers
            .iter()
            .any(|p| p.selectable && !p.id.is_empty() && p.pk.len() == 32)
    }))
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
        let mut registrations = Registrations::load(conn, guid).await?;
        for peer in &mut registrations.peers {
            if peer.selectable && !peer.id.is_empty() && peer.pk.len() == 32 {
                let key = sodiumoxide::hex::encode(&peer.pk);
                peer.host_check = Some(format!(
                    "{} {} … {} {}",
                    &key[..4],
                    &key[4..8],
                    &key[56..60],
                    &key[60..]
                ));
            }
        }
        Ok(json!(registrations))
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
        let host = matches!(request, BootstrapApproval::Host { .. });
        let (base, request_id, platform, peer_id, manual) = match request {
            BootstrapApproval::Host {
                base_revision,
                request_id,
                platform,
                peer_id,
                managed_password,
            } => {
                if managed_password != request_id.starts_with(FLEET_REQUEST).then_some(true) {
                    return Err(PolicyError::Forbidden);
                }
                (base_revision, request_id, platform, Some(peer_id), None)
            }
            BootstrapApproval::Legacy {
                base_revision,
                request_id,
                platform,
                peer_id,
                confirm_legacy,
            } => {
                if !confirm_legacy {
                    return Err(PolicyError::Forbidden);
                }
                (base_revision, request_id, platform, Some(peer_id), None)
            }
            BootstrapApproval::Manual {
                base_revision,
                request_id,
                platform,
                peer_id,
                fingerprint,
                peer_fingerprint,
            } => (
                base_revision,
                request_id,
                platform,
                peer_id,
                Some((fingerprint, peer_fingerprint)),
            ),
        };
        if request_id.starts_with(HOST_REQUEST) != host {
            return Err(PolicyError::NotFound);
        }
        let target = Scope::parse("device", guid)?;
        let (mut tx, _) = self.edit(admin, &base, "bootstrap", &target).await?;
        let registrations = Registrations::load(&mut tx, guid).await?;
        let peer = registrations.unique_peer()?;
        if !available(&mut tx, guid).await? {
            return Err(PolicyError::Invalid(
                "Revoke the existing enrollment, ticket or approval first".into(),
            ));
        }
        expire_requests(&mut tx).await?;
        if manual.is_none() || peer.is_none() {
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
        }
        let approved = if host || peer.is_some() {
            let host_hash;
            let (peer, fingerprint, signer_hash) = if let Some((fingerprint, peer_fingerprint)) =
                manual
            {
                if peer_id.is_some() || peer_fingerprint.is_some() {
                    return Err(PolicyError::NotFound);
                }
                (
                    peer.ok_or(PolicyError::NotFound)?,
                    fingerprint,
                    &signer.fingerprint,
                )
            } else {
                let selected =
                    registrations.select(peer_id.as_deref().ok_or(PolicyError::NotFound)?)?;
                let public_key: Vec<u8> = sqlx::query_scalar(
                    "SELECT public_key FROM policy_bootstrap WHERE request_id = ? AND device_guid = ?",
                )
                .bind(&request_id)
                .bind(guid)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(PolicyError::NotFound)?;
                let signer_hash = if host {
                    host_hash = host_signer(signer, request_id.starts_with(FLEET_REQUEST));
                    &host_hash
                } else {
                    &signer.fingerprint
                };
                (
                    selected.guid.as_slice(),
                    sha256_hex(&public_key),
                    signer_hash,
                )
            };
            sqlx::query(
                "UPDATE policy_bootstrap SET approved = 1, expires_at = unixepoch() + ?
                 WHERE device_guid = ? AND peer_guid = ? AND request_id = ? AND fingerprint = ? AND platform = ?
                   AND authority = ? AND signer_sha256 = ? AND approved = 0 AND expires_at > unixepoch()",
            )
            .bind(REQUEST_TTL)
            .bind(guid)
            .bind(peer)
            .bind(&request_id)
            .bind(&fingerprint)
            .bind(&platform)
            .bind(&signer.authority)
            .bind(signer_hash)
            .execute(&mut *tx)
            .await?
        } else {
            let id = peer_id.ok_or(PolicyError::NotFound)?;
            let (fingerprint, host_key) = if let Some((fingerprint, host_key)) = manual {
                (fingerprint, host_key.ok_or(PolicyError::NotFound)?)
            } else {
                // The operator attests to the pairing. A legacy policy key cannot prove host identity.
                let selected = registrations.select(&id)?;
                let public_key: Vec<u8> = sqlx::query_scalar(
                    "SELECT public_key FROM policy_bootstrap_candidate WHERE request_id = ? AND device_guid = ?",
                )
                .bind(&request_id)
                .bind(guid)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or(PolicyError::NotFound)?;
                (
                    sha256_hex(&public_key),
                    sodiumoxide::hex::encode(&selected.pk),
                )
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
            .bind(&request_id)
            .bind(&fingerprint)
            .bind(&platform)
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
        sqlx::query(
            "DELETE FROM policy_bootstrap WHERE device_guid = ? AND approved = 0
                     AND (? OR request_id NOT GLOB 'host-v1:*')",
        )
        .bind(guid)
        .bind(request_id.starts_with(HOST_REQUEST))
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM policy_bootstrap_candidate WHERE device_guid = ? AND request_id != ?",
        )
        .bind(guid)
        .bind(&request_id)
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
            if request_id.starts_with(FLEET_REQUEST) {
                "approved_with_managed_password"
            } else {
                "approved"
            },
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
        let fingerprint = sha256_hex(key.as_ref());
        let fleet = proof.status == "enrolling-host-fleet";
        let host = match (&proof.bootstrap_host, proof.status.as_str()) {
            (Some(host), "enrolling-host" | "enrolling-host-fleet") => {
                Some((&host.peer_id, host.verify(&proof, &fingerprint)?))
            }
            (None, "enrolling") => None,
            _ => return Err(PolicyError::Forbidden),
        };
        if proof.applied_revision.is_some()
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
        let unique = registrations.unique_peer()?;
        let selected = if let Some((id, public_key)) = host {
            let peer = registrations.select(id)?;
            if peer.pk != public_key.as_ref() {
                if recovery::enrolled(&mut tx, guid).await? {
                    return Err(PolicyError::RecoveryNeeded);
                }
                return Err(PolicyError::Forbidden);
            }
            Some(peer.guid.as_slice())
        } else {
            None
        };
        challenge.consume(&mut tx).await?;
        if &proof.catalog_sha256 != catalog_hash {
            tx.commit().await?;
            return Err(PolicyError::CatalogMismatch);
        }
        expire_requests(&mut tx).await?;
        // A client presenting both proofs can also finish an older approval for the same host.
        let host_hash = selected.map(|_| host_signer(signer, fleet));
        let approval: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT b.enrollment_id FROM policy_bootstrap b JOIN peer p ON p.guid = b.peer_guid
             LEFT JOIN policy_bootstrap_candidate c ON c.request_id = b.request_id
             WHERE b.device_guid = ? AND p.uuid = ? AND b.public_key = ? AND b.platform = ?
               AND b.authority = ?5 AND b.approved = 1
               AND (b.enrollment_id IS NOT NULL OR b.expires_at > unixepoch())
               AND p.team_guid IS ?8 AND (?9 IS NULL OR b.peer_guid = ?9)
               AND (b.request_id GLOB 'host-v1:fleet:*') = ?11
               AND ((b.signer_sha256 = ?10 AND b.request_id GLOB 'host-v1:*')
                    OR (b.signer_sha256 = ?6 AND b.request_id NOT GLOB 'host-v1:*'
                        AND ((?7 AND c.uuid = p.uuid AND c.device_guid = b.device_guid AND c.public_key = b.public_key
                              AND c.platform = b.platform AND c.authority = b.authority AND c.signer_sha256 = b.signer_sha256)
                             OR (NOT ?7 AND c.request_id IS NULL))))",
        )
        .bind(guid)
        .bind(&registrations.uuid)
        .bind(key.as_ref())
        .bind(platform)
        .bind(&signer.authority)
        .bind(&signer.fingerprint)
        .bind(unique.is_none())
        .bind(registrations.team.as_deref())
        .bind(selected)
        .bind(host_hash.as_deref())
        .bind(fleet)
        .fetch_optional(&mut *tx)
        .await?;
        let enrollment_id = if let Some((id,)) = approval {
            id
        } else {
            if selected.is_some() && recovery::enrolled(&mut tx, guid).await? {
                tx.commit().await?;
                return Err(PolicyError::RecoveryNeeded);
            }
            if !available(&mut tx, guid).await? {
                return Err(PolicyError::Forbidden);
            }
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
            let mut request_id = Uuid::new_v4().to_string();
            if selected.is_some() {
                // Supersede a pending manual request without reusing its approval token.
                for sql in [
                    "DELETE FROM policy_bootstrap WHERE device_guid = ? AND fingerprint = ? AND platform = ?
                     AND approved = 0 AND authority = ? AND signer_sha256 = ? AND request_id NOT GLOB 'host-v1:*'",
                    "DELETE FROM policy_bootstrap_candidate WHERE device_guid = ? AND fingerprint = ? AND platform = ?
                     AND authority = ? AND signer_sha256 = ?",
                ] {
                    sqlx::query(sql)
                        .bind(guid)
                        .bind(&fingerprint)
                        .bind(platform)
                        .bind(&signer.authority)
                        .bind(&signer.fingerprint)
                        .execute(&mut *tx)
                        .await?;
                }
                if !fleet {
                    // A fresh ordinary proof can withdraw a pending fleet request.
                    sqlx::query(
                        "DELETE FROM policy_bootstrap WHERE device_guid = ? AND fingerprint = ?
                         AND platform = ? AND approved = 0 AND authority = ? AND signer_sha256 = ?
                         AND peer_guid = ? AND request_id GLOB 'host-v1:fleet:*'",
                    )
                    .bind(guid)
                    .bind(&fingerprint)
                    .bind(platform)
                    .bind(&signer.authority)
                    .bind(host_signer(signer, true))
                    .bind(selected)
                    .execute(&mut *tx)
                    .await?;
                }
                request_id.insert_str(0, if fleet { FLEET_REQUEST } else { HOST_REQUEST });
            }
            let peer = selected.or(unique);
            let insert = if peer.is_some() {
                "INSERT INTO policy_bootstrap (device_guid, peer_guid, fingerprint, public_key, platform,
                    authority, signer_sha256, expires_at, request_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, unixepoch() + ?8, ?9)
                 ON CONFLICT(device_guid, fingerprint, platform) DO UPDATE SET expires_at = excluded.expires_at
                 WHERE approved = 0 AND peer_guid = ?2 AND public_key = ?4 AND authority = ?6 AND signer_sha256 = ?7"
            } else {
                "INSERT INTO policy_bootstrap_candidate (device_guid, uuid, fingerprint, public_key, platform,
                    authority, signer_sha256, expires_at, request_id)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, unixepoch() + ?8, ?9
                 WHERE NOT EXISTS (SELECT 1 FROM policy_bootstrap WHERE device_guid = ?1 AND fingerprint = ?3
                                   AND platform = ?5 AND request_id GLOB 'host-v1:*')
                 ON CONFLICT(device_guid, fingerprint, platform) DO UPDATE SET expires_at = excluded.expires_at
                 WHERE uuid = ?2 AND public_key = ?4 AND authority = ?6 AND signer_sha256 = ?7"
            };
            let changed = sqlx::query(insert)
                .bind(guid)
                .bind(peer.unwrap_or(&registrations.uuid))
                .bind(&fingerprint)
                .bind(key.as_ref())
                .bind(platform)
                .bind(&signer.authority)
                .bind(host_hash.as_ref().unwrap_or(&signer.fingerprint))
                .bind(REQUEST_TTL)
                .bind(request_id)
                .execute(&mut *tx)
                .await?;
            if changed.rows_affected() != 1 {
                return Err(PolicyError::Forbidden);
            }
            let eligible = selected.is_some_and(|id| id.len() == 16)
                && crate::policy::settings::auto_approve_verified(&mut tx).await?;
            // Refreshing a pending request preserves its ID. Match the signed
            // identity from the upsert and leave any prior enrollment for review.
            let auto_approved = if eligible {
                let result = sqlx::query(
                    "UPDATE policy_bootstrap SET approved = 1
                     WHERE device_guid = ?1 AND peer_guid = ?2 AND fingerprint = ?3 AND public_key = ?4
                       AND platform = ?5 AND authority = ?6 AND signer_sha256 = ?7
                       AND request_id GLOB 'host-v1:*' AND (request_id GLOB 'host-v1:fleet:*') = ?8
                       AND approved = 0 AND enrollment_id IS NULL AND expires_at > unixepoch()
                       AND NOT EXISTS (SELECT 1 FROM policy_enrollment WHERE device_guid = ?1)
                       AND NOT EXISTS (SELECT 1 FROM policy_bootstrap WHERE device_guid = ?1
                                       AND request_id GLOB 'host-v1:*'
                                       AND (fingerprint != ?3 OR platform != ?5))
                       AND NOT EXISTS (
                           SELECT 1 FROM policy_device d LEFT JOIN policy_group g ON g.id = d.group_id
                           WHERE d.guid = ?1 AND d.group_id IS NOT NULL
                             AND (g.id IS NULL OR (g.team_guid IS NOT NULL AND g.team_guid IS NOT ?9)))",
                )
                .bind(guid)
                .bind(selected)
                .bind(fingerprint)
                .bind(key.as_ref())
                .bind(platform)
                .bind(&signer.authority)
                .bind(host_hash.as_deref())
                .bind(fleet)
                .bind(registrations.team.as_deref())
                .execute(&mut *tx)
                .await?;
                result.rows_affected() == 1
            } else {
                false
            };
            if !auto_approved {
                if others >= MAX_REQUESTS_PER_DEVICE {
                    return Err(PolicyError::Forbidden);
                }
                tx.commit().await?;
                return Ok(json!({ "state": "pending" }));
            }
            // A legacy policy key cannot claim the identity proven by this host.
            sqlx::query("DELETE FROM policy_bootstrap WHERE device_guid = ? AND approved = 0")
                .bind(guid)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM policy_bootstrap_candidate WHERE device_guid = ?")
                .bind(guid)
                .execute(&mut *tx)
                .await?;
            remember_device(&mut tx, guid).await?;
            let revision = bump(&mut tx).await?;
            audit(
                &mut tx,
                "system",
                "bootstrap",
                &target,
                revision,
                if fleet {
                    "auto_approved_with_managed_password"
                } else {
                    "auto_approved"
                },
                None,
            )
            .await?;
            None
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
            if let Some(peer_guid) = selected {
                recovery::bind_host(&mut tx, &id, peer_guid).await?;
            }
            if fleet {
                // First sync consumes the approval. Preserve only the verified host,
                // without a consent ID or lease, until its signed provision request.
                sqlx::query(
                    "INSERT INTO policy_device_password
                         (enrollment_id, device_uuid, peer_guid, peer_id, peer_pk, peer_team)
                     SELECT ?, uuid, guid, id, pk, team_guid FROM peer WHERE guid = ?",
                )
                .bind(&id)
                .bind(selected)
                .execute(&mut *tx)
                .await?;
            }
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
