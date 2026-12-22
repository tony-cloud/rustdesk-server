use super::*;
use crate::AuthenticatedUserInfo;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostVerification {
    base_revision: String,
    peer_id: String,
    selection: String,
}

// Include the whole identity in the confirmation, even when two registrations
// share a device UUID or a previously displayed ID has been reused.
#[derive(FromRow, Serialize)]
struct Choice {
    enrollment_id: String,
    public_key: Vec<u8>,
    authority: String,
    signer_sha256: String,
    platform: String,
    instance_id: String,
    peer_guid: Vec<u8>,
    peer_id: String,
    pk: Vec<u8>,
    uuid: Vec<u8>,
    team_guid: Option<Vec<u8>>,
    policy_team: Option<Vec<u8>>,
}

impl Choice {
    fn selection(&self) -> Result<String, PolicyError> {
        Ok(sha256_hex(&serde_json::to_vec(self)?))
    }
}

async fn choices(conn: &mut SqliteConnection, guid: &str) -> Result<Vec<Choice>, PolicyError> {
    let uuid = BASE64_STANDARD
        .decode(guid)
        .map_err(|_| PolicyError::Forbidden)?;
    // An activated scope is allowed here. It still needs a separate password
    // sync, and verification must never move or reset an existing password pin.
    Ok(sqlx::query_as(
        "SELECT e.id AS enrollment_id, e.public_key, e.authority, e.signer_sha256, e.platform,
            i.instance_id, p.guid AS peer_guid, p.id AS peer_id, p.pk, p.uuid, p.team_guid,
            d.team_guid AS policy_team
         FROM policy_enrollment e JOIN policy_device d ON d.guid = e.device_guid
         JOIN policy_instance i ON i.enrollment_id = e.id AND i.expires_at > unixepoch()
         JOIN peer p ON p.uuid = ?2
         LEFT JOIN policy_group g ON g.id = d.group_id
         WHERE e.device_guid = ?1 AND e.revoked_revision IS NULL
           AND p.status = 1 AND p.id != '' AND length(p.pk) = 32 AND length(p.guid) = 16
           AND (d.team_guid IS NULL OR d.team_guid = p.team_guid)
           AND (d.group_id IS NULL OR (g.id IS NOT NULL AND (g.team_guid IS NULL OR g.team_guid = p.team_guid)))
           AND NOT EXISTS (SELECT 1 FROM peer s WHERE s.uuid = p.uuid
               AND (s.status != 1 OR (s.team_guid IS NOT NULL AND s.team_guid IS NOT p.team_guid)))
           AND NOT EXISTS (SELECT 1 FROM policy_enrollment_host h JOIN policy_enrollment x ON x.id = h.enrollment_id
               WHERE x.revoked_revision IS NULL AND (x.id = e.id OR h.peer_guid = p.guid))
           AND NOT EXISTS (SELECT 1 FROM policy_password_v2 v WHERE (v.device_guid = e.device_guid OR v.peer_guid = p.guid)
               AND (v.invalidated OR v.enrollment_id != e.id OR v.peer_guid != p.guid OR v.device_guid != e.device_guid))
           AND NOT EXISTS (SELECT 1 FROM policy_device_password w WHERE w.enrollment_id = e.id AND w.peer_guid IS NOT NULL)
           AND NOT EXISTS (SELECT 1 FROM policy_recovery r WHERE r.enrollment_id = e.id
               AND (r.state = 'conflict' OR r.expires_at > unixepoch())
               AND NOT (r.state = 'pending' AND r.reason = 'unverified_host' AND r.instance_id = i.instance_id
                   AND r.public_key = e.public_key AND r.peer_guid = p.guid AND r.peer_id = p.id COLLATE BINARY
                   AND r.peer_pk = p.pk AND r.registered_pk = p.pk AND r.peer_team IS p.team_guid))
         ORDER BY p.id",
    )
    .bind(guid)
    .bind(uuid)
    .fetch_all(conn)
    .await?)
}

#[derive(FromRow)]
struct Intent {
    selection: String,
    signaled_at: Option<i64>,
    expires_at: i64,
}

async fn intent(conn: &mut SqliteConnection, id: &str) -> Result<Option<Intent>, PolicyError> {
    Ok(sqlx::query_as(
        "SELECT v.* FROM policy_host_verification v JOIN user u ON u.guid = v.admin_guid
         WHERE v.enrollment_id = ? AND v.expires_at > unixepoch() AND u.role = 1 AND u.status = 1",
    )
    .bind(id)
    .fetch_optional(conn)
    .await?)
}

impl PolicyStore<'_> {
    pub(in crate::policy) async fn verification_status(
        conn: &mut SqliteConnection,
        guid: &str,
    ) -> Result<Value, PolicyError> {
        let enrollment: Option<(String, String, String, bool)> = sqlx::query_as(
            "SELECT e.id, e.authority, e.signer_sha256, h.enrollment_id IS NOT NULL
             FROM policy_enrollment e LEFT JOIN policy_enrollment_host h ON h.enrollment_id = e.id
             WHERE e.device_guid = ? AND e.revoked_revision IS NULL",
        )
        .bind(guid)
        .fetch_optional(&mut *conn)
        .await?;
        let Some((id, authority, fingerprint, bound)) = enrollment else {
            return Ok(Value::Null);
        };
        if bound {
            return Ok(
                if password_v2::valid_binding(conn, &authority, &fingerprint, &id).await? {
                    Value::Null
                } else {
                    json!({"choices":[], "pending":null, "invalid":true})
                },
            );
        }
        let intent = intent(conn, &id).await?;
        let mut pending = Value::Null;
        let mut available = Vec::new();
        for choice in choices(conn, guid).await? {
            let selection = choice.selection()?;
            if let Some(active) = intent.as_ref().filter(|v| v.selection == selection) {
                pending = json!({"peer_id":choice.peer_id,"expires_at":active.expires_at});
            }
            available.push(json!({
                "peer_id": choice.peer_id, "peer_fingerprint": sha256_hex(&choice.pk),
                "selection": selection,
            }));
        }
        Ok(json!({"choices":available, "pending":pending}))
    }

    pub async fn verify_host(
        &self,
        admin: &AuthenticatedUserInfo,
        signer: &Signer,
        guid: &str,
        request: HostVerification,
    ) -> Result<Value, PolicyError> {
        if !admin.is_interactive() || !admin.is_system_admin() {
            return Err(PolicyError::Forbidden);
        }
        let scope = Scope::parse("device", guid)?;
        let (mut tx, _) = self
            .edit(admin, &request.base_revision, "verify_host", &scope)
            .await?;
        let choice = choices(&mut tx, guid)
            .await?
            .into_iter()
            .find(|p| p.peer_id == request.peer_id)
            .ok_or(PolicyError::Forbidden)?;
        if choice.authority != signer.authority
            || choice.signer_sha256 != signer.fingerprint
            || choice.selection()? != request.selection
        {
            return Err(PolicyError::Forbidden);
        }
        let changed = sqlx::query(
            "INSERT OR REPLACE INTO policy_host_verification
                 (enrollment_id, admin_guid, peer_guid, selection, expires_at)
             SELECT ?, guid, ?, ?, unixepoch() + 300 FROM user WHERE guid = ? AND role = 1 AND status = 1",
        ).bind(&choice.enrollment_id).bind(&choice.peer_guid).bind(request.selection)
            .bind(&admin.user_id).execute(&mut *tx).await?;
        if changed.rows_affected() != 1 {
            return Err(PolicyError::Forbidden);
        }
        let revision = bump(&mut tx).await?;
        audit(
            &mut tx,
            &admin.username,
            "verify_host",
            &scope,
            revision,
            "requested",
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({"revision": revision.to_string()}))
    }
}

pub(super) async fn signal(
    conn: &mut SqliteConnection,
    guid: &str,
    id: &str,
    instance: &str,
    applied: i64,
) -> Result<bool, PolicyError> {
    let Some(active) = intent(conn, id).await?.filter(|v| v.signaled_at.is_none()) else {
        return Ok(false);
    };
    if pending_restart(conn, guid, applied).await? {
        return Ok(false);
    }
    for choice in choices(conn, guid).await? {
        if choice.instance_id == instance && choice.selection()? == active.selection {
            let changed = sqlx::query(
                "UPDATE policy_host_verification SET signaled_at = unixepoch()
                 WHERE enrollment_id = ? AND signaled_at IS NULL AND expires_at > unixepoch()",
            )
            .bind(id)
            .execute(conn)
            .await?;
            return Ok(changed.rows_affected() == 1);
        }
    }
    Ok(false)
}

async fn pending_restart(
    conn: &mut SqliteConnection,
    guid: &str,
    applied: i64,
) -> Result<bool, PolicyError> {
    let template = effective_device_template(conn, guid).await?;
    let group = device_group(conn, guid).await?;
    Ok(PolicyStore::pending_restart_nonce(
        conn,
        guid,
        template.as_deref(),
        group.as_deref(),
        Some(applied),
    )
    .await?
    .is_some())
}

pub(super) async fn take_signal(
    conn: &mut SqliteConnection,
    id: &str,
    instance: &str,
    challenge_at: i64,
) -> Result<Option<String>, PolicyError> {
    // Consume a provisional response even on mismatch. It must never become
    // a request to replace the enrollment or change the registered peer key.
    Ok(sqlx::query_scalar(
        "DELETE FROM policy_host_verification WHERE enrollment_id = ?1 AND signaled_at IS NOT NULL
           AND signaled_at + 300 >= ?3
           AND EXISTS (SELECT 1 FROM policy_instance WHERE enrollment_id = ?1 AND instance_id = ?2)
         RETURNING CASE WHEN expires_at > unixepoch() AND signaled_at <= ?3
             AND EXISTS (SELECT 1 FROM user WHERE guid = admin_guid AND role = 1 AND status = 1)
             THEN selection ELSE '' END",
    )
    .bind(id)
    .bind(instance)
    .bind(challenge_at)
    .fetch_optional(conn)
    .await?)
}

pub(super) async fn matches(
    conn: &mut SqliteConnection,
    guid: &str,
    selection: &str,
    peer: &[u8],
    applied: i64,
) -> Result<bool, PolicyError> {
    if selection.is_empty() || pending_restart(conn, guid, applied).await? {
        return Ok(false);
    }
    for choice in choices(conn, guid).await? {
        if choice.peer_guid == peer && choice.selection()? == selection {
            return Ok(true);
        }
    }
    Ok(false)
}
