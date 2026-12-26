use super::*;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "lowercase", deny_unknown_fields)]
pub enum RememberAccount {
    Eligible {
        peer_guid: String,
        peer_id: String,
        peer_public_key: String,
        mode: String,
        scope: String,
    },
    Managed {
        proof: ControllerProof,
    },
    Grant {
        proof: ControllerProof,
    },
    Issue {
        receipt: Signed,
        proof: ControllerProof,
        signature: String,
    },
    Forget {
        management_id: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Forget {
    authority: String,
    peer_guid: String,
    management_id: String,
    nonce: String,
    issued_at: i64,
}

async fn saved(
    conn: &mut SqliteConnection,
    signer: &Signer,
    host: &LiveHost,
    enrollment: &str,
    user: &[u8],
    mode: &str,
    scope: &str,
    time: i64,
) -> Result<Option<Stored>> {
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT management_id FROM remember_token WHERE user_guid=? AND peer_guid=?
         AND enrollment_id=? AND mode=? AND scope=? AND token_type='account'
         AND revoked_at IS NULL AND issued_at IS NOT NULL AND expires_at>?
         ORDER BY issued_at DESC,management_id",
    )
    .bind(user)
    .bind(&host.peer_guid)
    .bind(enrollment)
    .bind(mode)
    .bind(scope)
    .bind(time)
    .fetch_all(&mut *conn)
    .await?;
    for id in ids {
        let row = match Stored::load(conn, &id, host, enrollment, time).await {
            Ok(row) => row,
            Err(PolicyError::Forbidden) => continue,
            Err(e) => return Err(e),
        };
        row.usable(signer)?;
        return Ok(Some(row));
    }
    Ok(None)
}

async fn forget(
    conn: &mut SqliteConnection,
    actor: &str,
    id: &str,
    kind: &'static str,
) -> Result<Value> {
    let n = sqlx::query(
        "UPDATE remember_token SET revoked_at=unixepoch(),account_box=NULL
        WHERE management_id=? AND token_type=? AND revoked_at IS NULL",
    )
    .bind(id)
    .bind(kind)
    .execute(&mut *conn)
    .await?
    .rows_affected();
    record(conn, actor, "remember_forget", kind, id, n as usize).await?;
    Ok(json!({"revoked":true}))
}

impl PolicyStore<'_> {
    pub async fn remember_account(
        &self,
        signer: &Signer,
        actor: &AuthenticatedUserInfo,
        request: RememberAccount,
    ) -> Result<Value> {
        let mut tx = self.interactive(actor, false).await?;
        let time = now()?;
        let user = &actor.user_id;
        let response = match request {
            RememberAccount::Eligible {
                peer_guid,
                peer_id,
                peer_public_key,
                mode,
                scope,
            } => {
                fields(&mode, &scope, "0")?;
                let peer = uuid(&peer_guid)?;
                let enrollment: Option<String> = sqlx::query_scalar(
                    "SELECT enrollment_id FROM policy_password_v2 WHERE peer_guid=? AND invalidated=0")
                    .bind(&peer).fetch_optional(&mut *tx).await?;
                let unavailable = json!({"eligible":false,"saved":false});
                let Some(enrollment) = enrollment else {
                    return Ok(unavailable);
                };
                if !member(&mut tx, user, &peer).await? || signer.password_key.is_none() {
                    return Ok(unavailable);
                }
                let live = match live_host(&mut tx, signer, &enrollment).await {
                    Ok(host) => host,
                    Err(PolicyError::NotFound | PolicyError::Forbidden) => return Ok(unavailable),
                    Err(e) => return Err(e),
                };
                if live.peer_id != peer_id
                    || live.peer_guid != peer
                    || live.peer_pk != key(&peer_public_key)?.as_ref()
                {
                    return Ok(unavailable);
                }
                let saved_id = saved(
                    &mut tx,
                    signer,
                    &live,
                    &enrollment,
                    user,
                    &mode,
                    &scope,
                    time,
                )
                .await?
                .map(|row| row.management_id);
                json!({"eligible":true,"saved":saved_id.is_some(),"management_id":saved_id})
            }
            RememberAccount::Managed { proof } => {
                let grant = managed::issue(&mut tx, signer, actor, &proof, time).await?;
                json!({"grant":grant})
            }
            RememberAccount::Grant { proof } => {
                let controller = proof.authenticate(&mut tx).await?;
                let a = &controller.attempt;
                require(a.destination == "account" && signer.password_key.is_some())?;
                let offer = Offer::parse(&a.challenge, signer)?;
                let live = live_host(&mut tx, signer, &offer.enrollment_id).await?;
                offer.matches(&live, &offer.enrollment_id)?;
                require(member(&mut tx, user, &live.peer_guid).await?)?;
                let mut expires_at = time + FRESH;
                let (management_id, source) = if a.action == "use" {
                    let row = saved(
                        &mut tx,
                        signer,
                        &live,
                        &offer.enrollment_id,
                        user,
                        &a.mode,
                        &a.scope,
                        time,
                    )
                    .await?
                    .ok_or(PolicyError::Forbidden)?;
                    expires_at = expires_at.min(row.expires_at);
                    (Some(row.management_id), Some(row.source))
                } else {
                    (None, None)
                };
                let grant = Grant {
                    authority: signer.authority.clone(),
                    attempt_hash: controller.digest,
                    user_guid: guid(user)?,
                    management_id,
                    source,
                    expires_at,
                    nonce: nonce(),
                };
                serde_json::to_value(Signed::sign(signer, &prefix("grant"), &grant)?)?
            }
            RememberAccount::Issue {
                receipt,
                proof,
                signature,
            } => {
                let controller = proof.authenticate(&mut tx).await?;
                require(controller.attempt.destination == "account")?;
                let offer = Offer::parse(&controller.attempt.challenge, signer)?;
                let live = live_host(&mut tx, signer, &offer.enrollment_id).await?;
                detached(
                    &signature,
                    "claim",
                    &receipt.decode(16384)?.0,
                    &controller.proof_key,
                )?;
                let id = issue(
                    &mut tx,
                    signer,
                    &live,
                    &controller,
                    &receipt,
                    Some(user),
                    time,
                )
                .await?;
                json!({"management_id":id})
            }
            RememberAccount::Forget { management_id } => {
                let owner: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM remember_token
                    WHERE management_id=? AND user_guid=? AND token_type='account')",
                )
                .bind(&management_id)
                .bind(user)
                .fetch_one(&mut *tx)
                .await?;
                require(owner)?;
                forget(&mut tx, &guid(user)?, &management_id, "account").await?
            }
        };
        tx.commit().await?;
        Ok(response)
    }

    pub async fn remember_forget(&self, signer: &Signer, signed: Signed) -> Result<Value> {
        let (bytes, signature) = signed.decode(4096)?;
        let f: Forget = decode(&bytes)?;
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let time = now()?;
        require(
            f.authority == signer.authority
                && Token::from_str(&f.nonce).is_ok()
                && f.issued_at >= time - 30 * DAY
                && f.issued_at <= time + SIGNED_REQUEST_WINDOW,
        )?;
        let (pk, client): (Vec<u8>, String) = sqlx::query_as(
            "SELECT proof_pk,client_id FROM remember_token WHERE token_type='client' AND peer_guid=? AND management_id=?")
            .bind(uuid(&f.peer_guid)?).bind(&f.management_id).fetch_optional(&mut *tx).await?.ok_or(PolicyError::Forbidden)?;
        let key = sign::PublicKey::from_slice(&pk).ok_or(PolicyError::Forbidden)?;
        require(sign::verify_detached(
            &signature,
            &signed_bytes(&prefix("forget"), &bytes),
            &key,
        ))?;
        let reply = forget(&mut tx, &client, &f.management_id, "client").await?;
        tx.commit().await?;
        Ok(reply)
    }
}
