use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerConfirmation {
    base_revision: String,
    peer_guid: String,
    enrollment_id: String,
    user_guid: String,
    verified: bool,
}

#[derive(FromRow)]
struct Candidate {
    user_guid: Vec<u8>,
    username: String,
    verified: bool,
}

async fn candidate(
    conn: &mut SqliteConnection,
    host: &Host,
) -> Result<Option<Candidate>, PolicyError> {
    Ok(sqlx::query_as(
        "SELECT u.guid AS user_guid, u.name AS username, o.peer_guid IS NOT NULL AS verified
         FROM peer p JOIN user u ON u.guid = p.user AND u.team = p.team_guid AND u.status = 1
         LEFT JOIN policy_verified_owner o ON o.peer_guid = p.guid
           AND o.user_guid = u.guid AND o.enrollment_id = ?
         WHERE p.guid = ? AND p.team_guid = ? AND p.status = 1 AND length(u.guid) = 16",
    )
    .bind(&host.enrollment_id)
    .bind(&host.peer_guid)
    .bind(&host.peer_team)
    .fetch_optional(conn)
    .await?)
}

pub(super) async fn owner(conn: &mut SqliteConnection, host: &Host) -> Result<Value, PolicyError> {
    let Some(user) = candidate(conn, host).await? else {
        return Ok(Value::Null);
    };
    Ok(json!({
        "user_guid": guid(&user.user_guid)?, "username": user.username, "verified": user.verified
    }))
}

impl PolicyStore<'_> {
    pub async fn confirm_password_owner(
        &self,
        signer: &Signer,
        actor: &AuthenticatedUserInfo,
        request: OwnerConfirmation,
    ) -> Result<Value, PolicyError> {
        let (mut tx, name) = self.password_admin(actor, true).await?;
        let current = current_revision(&mut tx).await?;
        if revision(&request.base_revision)? != current {
            return Err(PolicyError::Conflict(current));
        }
        let peer = parse_id(&request.peer_guid)?;
        let user = parse_id(&request.user_guid)?;
        let host = Authority::from(signer)
            .host(&mut tx, &request.enrollment_id)
            .await?;
        if host.peer_guid.as_slice() != peer.as_bytes() {
            return Err(PolicyError::NotFound);
        }
        let (action, query) = if request.verified {
            if !host.valid() || host.confirmed_epoch().is_none() {
                return Err(PolicyError::NotFound);
            }
            if !candidate(&mut tx, &host)
                .await?
                .is_some_and(|c| c.user_guid.as_slice() == user.as_bytes() && !c.verified)
            {
                return Err(PolicyError::Conflict(current));
            }
            (
                "verify_password_owner",
                "INSERT INTO policy_verified_owner(peer_guid, user_guid, enrollment_id)
                 VALUES (?, ?, ?) ON CONFLICT(peer_guid) DO NOTHING",
            )
        } else {
            (
                "revoke_password_owner",
                "DELETE FROM policy_verified_owner
                 WHERE peer_guid = ? AND user_guid = ? AND enrollment_id = ?",
            )
        };
        let changed = sqlx::query(query)
            .bind(&host.peer_guid)
            .bind(user.as_bytes().as_slice())
            .bind(&host.enrollment_id)
            .execute(&mut *tx)
            .await?;
        if changed.rows_affected() != 1 {
            return Err(PolicyError::Conflict(current));
        }
        let next = bump(&mut tx).await?;
        audit(
            &mut tx,
            &name,
            action,
            &Scope::parse("device", &host.device_guid)?,
            next,
            &format!("user={user}"),
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({"revision": next.to_string()}))
    }
}
