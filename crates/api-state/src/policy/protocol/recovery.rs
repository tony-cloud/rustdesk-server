use super::*;
use crate::AuthenticatedUserInfo;
use sqlx::Row;

const LEASE: i64 = 90;
const REQUEST_TTL: i64 = 24 * 60 * 60;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryDecision {
    base_revision: String,
    request_id: String,
    action: Action,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Action {
    Replace,
    Independent,
    Reject,
}

#[derive(FromRow)]
struct Candidate {
    request_id: String,
    enrollment_id: String,
    instance_id: String,
    public_key: Vec<u8>,
    peer_guid: Vec<u8>,
    peer_id: String,
    peer_pk: Vec<u8>,
    registered_pk: Vec<u8>,
    peer_team: Option<Vec<u8>>,
    state: String,
}

pub(super) async fn enrolled(conn: &mut SqliteConnection, guid: &str) -> Result<bool, PolicyError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM policy_enrollment WHERE device_guid = ? AND revoked_revision IS NULL)",
    ).bind(guid).fetch_one(conn).await?)
}

pub(super) async fn bind_host(
    conn: &mut SqliteConnection,
    id: &str,
    peer: &[u8],
) -> Result<(), PolicyError> {
    let result = sqlx::query(
        "INSERT INTO policy_enrollment_host
         (enrollment_id, peer_guid, peer_id, device_uuid, peer_pk, peer_team)
         SELECT ?, guid, id, uuid, pk, team_guid FROM peer WHERE guid = ? AND status = 1",
    )
    .bind(id)
    .bind(peer)
    .execute(conn)
    .await?;
    (result.rows_affected() == 1)
        .then_some(())
        .ok_or(PolicyError::Forbidden)
}

async fn other_live(
    conn: &mut SqliteConnection,
    id: &str,
    instance: &str,
) -> Result<bool, PolicyError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM policy_instance WHERE enrollment_id = ?
            AND instance_id != ? AND expires_at > unixepoch())",
    )
    .bind(id)
    .bind(instance)
    .fetch_one(conn)
    .await?)
}

async fn claim(conn: &mut SqliteConnection, id: &str, instance: &str) -> Result<(), PolicyError> {
    // Only the owner that saw a contender can confirm an overlap. A second
    // restart can leave more than one provisional request behind.
    sqlx::query(
        "DELETE FROM policy_recovery WHERE enrollment_id = ?1 AND state = 'waiting'
            AND EXISTS (SELECT 1 FROM policy_instance WHERE enrollment_id = ?1
                AND (instance_id != ?2 OR expires_at <= unixepoch()))",
    )
    .bind(id)
    .bind(instance)
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO policy_instance (enrollment_id, instance_id, expires_at)
         VALUES (?, ?, unixepoch() + ?) ON CONFLICT(enrollment_id) DO UPDATE SET
         instance_id = excluded.instance_id, expires_at = excluded.expires_at",
    )
    .bind(id)
    .bind(instance)
    .bind(LEASE)
    .execute(conn)
    .await?;
    Ok(())
}

pub(super) async fn sync_instance(
    conn: &mut SqliteConnection,
    id: &str,
    instance: Option<&str>,
    target: &Scope,
) -> Result<(), PolicyError> {
    // A restart also changes the instance. Only a subsequent check-in
    // from the original owner establishes that both copies are running.
    let incumbent: Option<String> =
        sqlx::query_scalar("SELECT instance_id FROM policy_instance WHERE enrollment_id = ?")
            .bind(id)
            .fetch_optional(&mut *conn)
            .await?;
    if instance != incumbent.as_deref() || instance.is_none() {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM policy_recovery WHERE enrollment_id = ?
               AND (state = 'conflict' OR (instance_id = ? AND state IN ('rejected','independent')
                    AND expires_at > unixepoch())))",
        )
        .bind(id)
        .bind(instance)
        .fetch_one(&mut *conn)
        .await?;
        if blocked {
            return Err(PolicyError::InstanceConflict);
        }
    }
    let Some(instance) = instance else {
        // A manual sync or legacy client has no ownership claim.
        return Ok(());
    };
    if other_live(conn, id, instance).await? {
        return Err(PolicyError::InstanceConflict);
    }
    if incumbent.as_deref() == Some(instance) {
        let promoted = sqlx::query(
            "UPDATE policy_recovery SET state = 'conflict' WHERE enrollment_id = ?1
             AND instance_id != ?2 AND state = 'waiting' AND expires_at > unixepoch()
             AND EXISTS(SELECT 1 FROM policy_instance WHERE enrollment_id = ?1 AND expires_at > unixepoch())",
        )
        .bind(id)
        .bind(instance)
        .execute(&mut *conn)
        .await?;
        if promoted.rows_affected() > 0 {
            let revision = current_revision(conn).await?;
            audit(
                conn,
                "device",
                "recover",
                target,
                revision,
                "instance_conflict",
                None,
            )
            .await?;
        }
    }
    sqlx::query("UPDATE policy_recovery SET state = 'completed' WHERE replacement_id = ? AND state = 'accepted'")
        .bind(id).execute(&mut *conn).await?;
    claim(conn, id, instance).await
}

#[derive(FromRow)]
struct Registered {
    guid: Vec<u8>,
    pk: Vec<u8>,
    team_guid: Option<Vec<u8>>,
    bound: bool,
    trusted: bool,
}

async fn registration(
    conn: &mut SqliteConnection,
    id: &str,
    guid: &str,
    peer_id: &str,
) -> Result<Registered, PolicyError> {
    let uuid = BASE64_STANDARD
        .decode(guid)
        .map_err(|_| PolicyError::Forbidden)?;
    sqlx::query_as(
        "SELECT p.guid, p.pk, p.team_guid, h.enrollment_id IS NOT NULL AS bound,
                COALESCE(h.peer_guid = p.guid AND h.peer_id = p.id COLLATE BINARY
                    AND h.peer_pk = p.pk AND h.device_uuid = p.uuid, 0) AS trusted
         FROM peer p JOIN policy_device d ON d.guid = ?
         LEFT JOIN policy_enrollment_host h ON h.enrollment_id = ?
         WHERE p.id = ? COLLATE BINARY AND p.uuid = ? AND p.status = 1 AND length(p.pk) = 32
           AND (d.team_guid IS NULL OR d.team_guid = p.team_guid)
           AND (h.enrollment_id IS NULL OR (h.peer_team IS p.team_guid AND h.device_uuid = p.uuid))
           AND NOT EXISTS (SELECT 1 FROM peer s WHERE s.uuid = p.uuid
              AND (s.status != 1 OR (s.team_guid IS NOT NULL AND s.team_guid IS NOT p.team_guid)))",
    )
    .bind(guid)
    .bind(id)
    .bind(peer_id)
    .bind(uuid)
    .fetch_optional(conn)
    .await?
    .ok_or(PolicyError::Forbidden)
}

impl Candidate {
    async fn replace(
        &self,
        conn: &mut SqliteConnection,
        target: &Scope,
        revision: i64,
    ) -> Result<String, PolicyError> {
        if other_live(conn, &self.enrollment_id, &self.instance_id).await? {
            return Err(PolicyError::InstanceConflict);
        }
        let peer = registration(conn, &self.enrollment_id, &target.id, &self.peer_id).await?;
        if peer.guid != self.peer_guid
            || peer.team_guid != self.peer_team
            || peer.pk != self.registered_pk
        {
            return Err(PolicyError::Forbidden);
        }
        if self.peer_pk != peer.pk {
            let result = sqlx::query("UPDATE peer SET pk = ? WHERE guid = ? AND pk = ?")
                .bind(&self.peer_pk)
                .bind(&peer.guid)
                .bind(&peer.pk)
                .execute(&mut *conn)
                .await?;
            if result.rows_affected() != 1 {
                return Err(PolicyError::Forbidden);
            }
        }
        let result = sqlx::query(
            "UPDATE policy_enrollment SET revoked_revision = ?, status = 'pending', effective_report = NULL
             WHERE id = ? AND device_guid = ? AND revoked_revision IS NULL",
        ).bind(revision).bind(&self.enrollment_id).bind(&target.id).execute(&mut *conn).await?;
        if result.rows_affected() != 1 {
            return Err(PolicyError::Forbidden);
        }
        for sql in [
            "DELETE FROM policy_ticket WHERE device_guid = ?",
            "DELETE FROM policy_bootstrap WHERE device_guid = ?",
            "DELETE FROM policy_bootstrap_candidate WHERE device_guid = ?",
        ] {
            sqlx::query(sql)
                .bind(&target.id)
                .execute(&mut *conn)
                .await?;
        }
        let id = Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO policy_enrollment (id, device_guid, public_key, authority, signer_sha256, platform, catalog_sha256)
             SELECT ?, device_guid, ?, authority, signer_sha256, platform, ? FROM policy_enrollment WHERE id = ?",
        ).bind(&id).bind(&self.public_key).bind(&catalog()?.sha256).bind(&self.enrollment_id).execute(&mut *conn).await?;
        bind_host(conn, &id, &peer.guid).await?;
        claim(conn, &id, &self.instance_id).await?;
        sqlx::query(
            "UPDATE policy_recovery SET state = 'accepted', replacement_id = ?, expires_at = unixepoch() + ?
             WHERE request_id = ?",
        ).bind(&id).bind(REQUEST_TTL).bind(&self.request_id).execute(conn).await?;
        Ok(id)
    }
}

impl PolicyStore<'_> {
    pub(in crate::policy) async fn recovery_status(
        conn: &mut SqliteConnection,
        guid: &str,
    ) -> Result<Vec<Value>, PolicyError> {
        let rows = sqlx::query(
            "SELECT r.*, e.platform, COALESCE(h.peer_id,r.peer_id) AS current_peer_id,
                COALESCE(h.peer_pk,r.registered_pk) AS current_pk, NOT EXISTS(SELECT 1 FROM policy_instance i
                WHERE i.enrollment_id = e.id AND i.instance_id != r.instance_id
                  AND i.expires_at > unixepoch()) AS available
             FROM policy_recovery r JOIN policy_enrollment e ON e.id = r.enrollment_id
             LEFT JOIN policy_enrollment_host h ON h.enrollment_id = e.id
             WHERE e.device_guid = ? AND e.revoked_revision IS NULL
               AND (r.state = 'conflict' OR r.expires_at > unixepoch())
             ORDER BY r.request_id",
        )
        .bind(guid)
        .fetch_all(conn)
        .await?;
        Ok(rows.into_iter().map(|row| {
            let state: &str = row.get("state");
            json!({
                "request_id": row.get::<&str,_>("request_id"),
                "state": if state == "waiting" { "pending" } else { state },
                "platform": row.get::<&str,_>("platform"),
                "reason": row.get::<&str,_>("reason"),
                "peer_id": row.get::<&str,_>("peer_id"),
                "fingerprint": sha256_hex(row.get("public_key")),
                "peer_fingerprint": sha256_hex(row.get("peer_pk")),
                "registered_fingerprint": sha256_hex(row.get("current_pk")),
                "current_peer_id": row.get::<&str,_>("current_peer_id"),
                "expires_at": row.get::<i64,_>("expires_at"),
                "can_replace": row.get::<bool,_>("available") && matches!(state, "pending" | "waiting" | "conflict"),
            })
        }).collect())
    }

    pub async fn decide_recovery(
        &self,
        admin: &AuthenticatedUserInfo,
        signer: &Signer,
        guid: &str,
        decision: RecoveryDecision,
    ) -> Result<Value, PolicyError> {
        if !admin.is_system_admin() || !admin.is_interactive() {
            return Err(PolicyError::Forbidden);
        }
        let target = Scope::parse("device", guid)?;
        let (mut tx, _) = self
            .edit(admin, &decision.base_revision, "recover", &target)
            .await?;
        if !sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM user WHERE guid = ? AND role = 1 AND status = 1)",
        )
        .bind(&admin.user_id)
        .fetch_one(&mut *tx)
        .await?
        {
            return Err(PolicyError::Forbidden);
        }
        let candidate: Candidate = sqlx::query_as(
            "SELECT r.* FROM policy_recovery r JOIN policy_enrollment e ON e.id = r.enrollment_id
             WHERE r.request_id = ? AND e.device_guid = ? AND e.authority = ? AND e.signer_sha256 = ?
               AND e.revoked_revision IS NULL AND (r.state = 'conflict' OR
                 (r.state IN ('pending','waiting') AND r.expires_at > unixepoch()))",
        ).bind(&decision.request_id).bind(guid).bind(&signer.authority).bind(&signer.fingerprint)
            .fetch_optional(&mut *tx).await?.ok_or(PolicyError::NotFound)?;
        let revision = bump(&mut tx).await?;
        let outcome = match decision.action {
            Action::Replace => {
                candidate.replace(&mut tx, &target, revision).await?;
                "replaced"
            }
            action => {
                let state = if matches!(action, Action::Independent) {
                    "independent"
                } else {
                    "rejected"
                };
                sqlx::query(
                    "UPDATE policy_recovery SET state = ?, expires_at = unixepoch() + ? WHERE request_id = ?",
                ).bind(state).bind(REQUEST_TTL).bind(&candidate.request_id).execute(&mut *tx).await?;
                state
            }
        };
        audit(
            &mut tx,
            &admin.username,
            "recover",
            &target,
            revision,
            outcome,
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({"revision": revision.to_string()}))
    }

    pub async fn recover(
        &self,
        signer: &Signer,
        request: DeviceRequest,
    ) -> Result<Value, PolicyError> {
        let (proof, key) = verify_proof(Signed {
            payload: request.payload,
            signature: request.signature,
        })?;
        let platform = proof.validate(signer, Operation::Recover)?;
        let challenge = Challenge::verify(request.challenge, signer, &proof)?;
        let instance = proof.instance_id.as_deref().ok_or(PolicyError::Forbidden)?;
        let host = proof
            .bootstrap_host
            .as_ref()
            .ok_or(PolicyError::Forbidden)?;
        if proof.status != "recover-host"
            || proof.effective_sources.is_some()
            || proof.ticket_sha256.is_some()
            || host.peer_id.is_empty()
        {
            return Err(PolicyError::Forbidden);
        }
        let peer_pk = host.verify(&proof, &sha256_hex(key.as_ref()))?;
        let target = Scope::parse("device", &proof.device_guid)?;
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let mut id: String = sqlx::query_scalar(
            "SELECT id FROM policy_enrollment WHERE device_guid = ? AND revoked_revision IS NULL",
        )
        .bind(&target.id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(PolicyError::Forbidden)?;
        let current = load_enrollment(&mut tx, signer, &id, &target.id).await?;
        if current.platform != platform
            || proof
                .applied_revision
                .as_deref()
                .is_some_and(|value| revision(value).is_err() || proof.enrollment_id.is_none())
        {
            return Err(PolicyError::Forbidden);
        }
        let peer = registration(&mut tx, &id, &target.id, &host.peer_id).await?;
        let same_key = current.public_key == key.as_ref();
        // An identical clone can discard its old enrollment ID. Once an operator
        // has chosen between such copies, the retired keys alone cannot undo it.
        let ambiguous = proof.enrollment_id.is_none()
            && sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM policy_recovery r
             JOIN policy_enrollment old ON old.id = r.enrollment_id
             WHERE r.replacement_id = ? AND r.instance_id != ? AND old.public_key = r.public_key
             AND r.registered_pk = r.peer_pk)",
            )
            .bind(&id)
            .bind(instance)
            .fetch_one(&mut *tx)
            .await?;
        let trusted = peer.trusted && peer.pk == peer_pk.as_ref() && !ambiguous;
        let challenge_at = challenge.expires_at - CHALLENGE_TTL;
        challenge.consume(&mut tx).await?;
        if proof.catalog_sha256 != catalog()?.sha256 {
            tx.commit().await?;
            return Err(PolicyError::CatalogMismatch);
        }
        sqlx::query(
            "DELETE FROM policy_recovery WHERE replacement_id IS NULL AND state != 'conflict' AND expires_at <= unixepoch()",
        )
        .execute(&mut *tx)
        .await?;

        if let Some(previous) = proof.enrollment_id.as_deref().filter(|old| *old != id) {
            // Only a lost replacement receipt permits a proof naming a retired grant.
            let retry: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM policy_recovery WHERE enrollment_id = ?
                  AND replacement_id = ? AND instance_id = ? AND state = 'accepted' AND expires_at > unixepoch())",
            )
            .bind(previous)
            .bind(&id)
            .bind(instance)
            .fetch_one(&mut *tx)
            .await?;
            if !retry || !trusted || !same_key {
                return Err(PolicyError::Forbidden);
            }
        }
        if !same_key
            && sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS(SELECT 1 FROM policy_enrollment WHERE device_guid = ?
               AND public_key = ? AND revoked_revision IS NOT NULL)",
            )
            .bind(&target.id)
            .bind(key.as_ref())
            .fetch_one(&mut *tx)
            .await?
        {
            return Err(PolicyError::Forbidden);
        }
        let busy = other_live(&mut tx, &id, instance).await?;
        let contested: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM policy_recovery WHERE enrollment_id = ? AND state = 'conflict')",
        ).bind(&id).fetch_one(&mut *tx).await?;
        let mut verified = false;
        if !peer.bound && same_key && proof.enrollment_id.as_deref() == Some(id.as_str()) {
            if let Some(selection) =
                verification::take_signal(&mut tx, &id, instance, challenge_at).await?
            {
                let applied = proof
                    .applied_revision
                    .as_deref()
                    .and_then(|r| revision(r).ok());
                if let Some(applied) = applied.filter(|r| {
                    current.delivered_revision.is_some_and(|last| *r <= last)
                        && current.applied_revision.is_none_or(|last| *r >= last)
                }) {
                    verified = !busy
                        && !contested
                        && peer.pk == peer_pk.as_ref()
                        && verification::matches(
                            &mut tx, &target.id, &selection, &peer.guid, applied,
                        )
                        .await?;
                }
                if !verified {
                    tx.commit().await?;
                    return Err(PolicyError::Forbidden);
                }
                bind_host(&mut tx, &id, &peer.guid).await?;
            }
        }
        let waiting = busy && (trusted || same_key);
        let reason = if waiting {
            "instance_overlap"
        } else if peer.bound {
            "identity_changed"
        } else {
            "unverified_host"
        };
        let existing: Option<Candidate> = sqlx::query_as(
            "SELECT * FROM policy_recovery WHERE enrollment_id = ? AND instance_id = ?",
        )
        .bind(&id)
        .bind(instance)
        .fetch_optional(&mut *tx)
        .await?;
        let candidate = if let Some(prior) = existing {
            if prior.peer_guid != peer.guid
                || prior.peer_id != host.peer_id
                || prior.peer_pk != peer_pk.as_ref()
                || prior.registered_pk != peer.pk
                || prior.public_key != key.as_ref()
                || prior.peer_team != peer.team_guid
            {
                return Err(PolicyError::Forbidden);
            }
            prior
        } else {
            let request_id = Uuid::new_v4().to_string();
            sqlx::query_as::<_, Candidate>(
                "INSERT INTO policy_recovery (request_id, enrollment_id, instance_id, public_key,
                 peer_guid, peer_id, peer_pk, registered_pk, peer_team, reason, state, expires_at)
                 SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, unixepoch() + ?12
                 WHERE (SELECT count(*) FROM policy_recovery WHERE enrollment_id = ?2) < 8
                 RETURNING *",
            )
            .bind(request_id)
            .bind(&id)
            .bind(instance)
            .bind(key.as_ref())
            .bind(&peer.guid)
            .bind(&host.peer_id)
            .bind(peer_pk.as_ref())
            .bind(&peer.pk)
            .bind(&peer.team_guid)
            .bind(reason)
            .bind(if waiting { "waiting" } else { "pending" })
            .bind(REQUEST_TTL)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(PolicyError::Forbidden)?
        };
        if busy
            || contested
            || !(trusted || verified)
            || !matches!(candidate.state.as_str(), "pending" | "waiting")
        {
            tx.commit().await?;
            let state = match candidate.state.as_str() {
                "rejected" | "independent" => candidate.state.as_str(),
                _ if contested => "conflict",
                _ => "pending",
            };
            return Ok(json!({"state":state,"request_id":candidate.request_id}));
        }
        let (revision, outcome) = if same_key {
            sqlx::query("DELETE FROM policy_recovery WHERE request_id = ?")
                .bind(&candidate.request_id)
                .execute(&mut *tx)
                .await?;
            claim(&mut tx, &id, instance).await?;
            if verified {
                (bump(&mut tx).await?, "host_verified")
            } else {
                (current_revision(&mut tx).await?, "restored")
            }
        } else {
            let revision = bump(&mut tx).await?;
            id = candidate.replace(&mut tx, &target, revision).await?;
            (revision, "rotated")
        };
        audit(
            &mut tx, "device", "recover", &target, revision, outcome, None,
        )
        .await?;
        let (snapshot, omitted) =
            active_snapshot(&mut tx, signer, &target, &id, revision, platform, None).await?;
        sqlx::query(
            "UPDATE policy_enrollment SET delivered_revision = ?, catalog_sha256 = ?, unsupported = ?,
                 last_sync_at = unixepoch() WHERE id = ?",
        ).bind(revision).bind(&catalog()?.sha256).bind(omitted).bind(&id).execute(&mut *tx).await?;
        let confirmation = Signed::sign(
            signer,
            b"TcDesk/policy/v1/recover-confirmation\0",
            &json!({
                "nonce": proof.nonce,
                "public_key": proof.public_key,
                "instance_id": instance,
                "enrollment_id": id,
                "snapshot_sha256": sha256_hex(&snapshot.decode(usize::MAX)?.0),
            }),
        )?;
        tx.commit().await?;
        Ok(json!({
            "confirmation": confirmation,
            "public_key": BASE64_STANDARD.encode(signer.public.as_ref()),
            "enrollment_id": id, "snapshot": snapshot,
        }))
    }
}
