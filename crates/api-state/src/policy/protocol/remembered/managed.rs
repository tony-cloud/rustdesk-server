use super::*;

async fn entitled(
    conn: &mut SqliteConnection,
    host: &LiveHost,
    enrollment: &str,
    user: &[u8],
) -> Result<bool> {
    if !host.managed_enabled || host.confirmed_epoch.is_none() {
        return Ok(false);
    }
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(
          SELECT 1 FROM user u JOIN peer p ON p.guid=?
          JOIN policy_password_v2 v ON v.peer_guid=p.guid AND v.enrollment_id=?
          WHERE u.guid=? AND u.status=1 AND (
            u.role=1 OR (u.team=p.team_guid AND (
              (u.role=2 AND v.approved_team=p.team_guid) OR
              (p.user=u.guid AND EXISTS (
                 SELECT 1 FROM policy_verified_owner o WHERE o.peer_guid=p.guid
                 AND o.user_guid=u.guid AND o.enrollment_id=v.enrollment_id
              ))
            ))
          ))",
    )
    .bind(&host.peer_guid)
    .bind(enrollment)
    .bind(user)
    .fetch_one(conn)
    .await?)
}

pub(super) fn attempt(proof: &ControllerProof) -> Result<(Attempt, String)> {
    let (a, digest) = proof.verify_signatures()?;
    require(
        a.action == "use"
            && a.destination == "account"
            && a.management_id.is_none()
            && !a.client_id.is_empty()
            && a.client_id.len() <= 256,
    )?;
    Ok((a, digest))
}

pub(super) async fn issue(
    conn: &mut SqliteConnection,
    signer: &Signer,
    actor: &AuthenticatedUserInfo,
    proof: &ControllerProof,
    time: i64,
) -> Result<Option<Signed>> {
    let (a, digest) = attempt(proof)?;
    let offer = Offer::parse(&a.challenge, signer)?;
    let host = match live_host(conn, signer, &offer.enrollment_id).await {
        Ok(host) => host,
        Err(PolicyError::Forbidden | PolicyError::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    offer.matches(&host, &offer.enrollment_id)?;
    if !entitled(conn, &host, &offer.enrollment_id, &actor.user_id).await? {
        return Ok(None);
    }
    sqlx::query("DELETE FROM remember_managed WHERE expires_at<=?")
        .bind(time)
        .execute(&mut *conn)
        .await?;
    let id = Uuid::new_v4().to_string();
    let expires_at = (time + FRESH).min(host.lease_expires_at);
    let inserted = sqlx::query(
        "INSERT OR IGNORE INTO remember_managed
         (management_id,attempt_hash,user_guid,token_hash,enrollment_id,peer_guid,
          access_generation,reset_generation,expires_at) VALUES (?,?,?,?,?,?,?,
          coalesce((SELECT reset_generation FROM remember_reset WHERE peer_guid=?),0),?)",
    )
    .bind(&id)
    .bind(&digest)
    .bind(&actor.user_id)
    .bind(Database::token_hash(&actor.access_token))
    .bind(&offer.enrollment_id)
    .bind(&host.peer_guid)
    .bind(host.access_generation)
    .bind(&host.peer_guid)
    .bind(expires_at)
    .execute(&mut *conn)
    .await?;
    require(inserted.rows_affected() == 1)?;
    let user = guid(&actor.user_id)?;
    record(conn, &user, "managed_grant", "host", &offer.peer_guid, 1).await?;
    let grant = Grant {
        authority: signer.authority.clone(),
        attempt_hash: digest,
        user_guid: user,
        management_id: Some(id),
        source: Some("managed".into()),
        expires_at,
        nonce: nonce(),
    };
    Ok(Some(Signed::sign(signer, &prefix("grant"), &grant)?))
}

#[derive(FromRow)]
pub(super) struct ManagedGrant {
    pub(super) user_guid: Vec<u8>,
    pub(super) attempt_hash: String,
}

impl ManagedGrant {
    pub(super) async fn load(
        conn: &mut SqliteConnection,
        host: &LiveHost,
        enrollment: &str,
        id: &str,
        reset: i64,
        lifetime: i64,
        time: i64,
    ) -> Result<Option<Self>> {
        let row: Option<Self> = sqlx::query_as(
            "SELECT g.user_guid,g.attempt_hash FROM remember_managed g
             JOIN api_session s ON s.token_hash=g.token_hash AND s.user=g.user_guid
             WHERE g.management_id=? AND g.peer_guid=? AND g.enrollment_id=?
               AND g.access_generation=? AND g.reset_generation=? AND g.expires_at>?
               AND coalesce(s.last_active_at,s.created_at)>datetime('now',printf('-%d hours',?))",
        )
        .bind(id)
        .bind(&host.peer_guid)
        .bind(enrollment)
        .bind(host.access_generation)
        .bind(reset)
        .bind(time)
        .bind(lifetime)
        .fetch_optional(&mut *conn)
        .await?;
        if let Some(g) = &row {
            require(entitled(conn, host, enrollment, &g.user_guid).await?)?;
        }
        Ok(row)
    }
}
