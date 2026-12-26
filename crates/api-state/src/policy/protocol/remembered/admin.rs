use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RememberSelector {
    token_type: String,
    management_id: Option<String>,
    client_id: Option<String>,
    user_guid: Option<String>,
    peer_guid: Option<String>,
    preview: Option<String>,
}

#[derive(FromRow)]
struct Target {
    management_id: String,
    peer_guid: Vec<u8>,
    peer_id: String,
    client_guid: Vec<u8>,
    client_id: String,
}

#[derive(FromRow)]
struct Inventory {
    management_id: String,
    token_type: String,
    source: String,
    peer_guid: Vec<u8>,
    peer_id: String,
    client_id: String,
    user_guid: Option<Vec<u8>>,
    mode: String,
    scope: String,
    created_at: i64,
    last_used_at: Option<i64>,
    expires_at: i64,
    status: String,
    last_sync: i64,
}

impl PolicyStore<'_> {
    pub async fn remember_tokens(&self, actor: &AuthenticatedUserInfo) -> Result<Value> {
        let mut tx = self.interactive(actor, true).await?;
        let rows: Vec<Inventory> = sqlx::query_as(
        "SELECT management_id,token_type,source,peer_guid,peer_id,client_id,user_guid,mode,scope,
            coalesce(issued_at,created_at) AS created_at,last_used_at,expires_at,last_sync,
            CASE WHEN revoked_at IS NOT NULL THEN 'revoked' WHEN expires_at<=unixepoch() THEN 'expired'
                WHEN issued_at IS NULL THEN 'pending' ELSE 'active' END AS status
         FROM remember_token WHERE issued_at IS NOT NULL OR expires_at>unixepoch() ORDER BY created_at DESC,management_id")
        .fetch_all(&mut *tx).await?;
        tx.commit().await?;
        let time = now()?;
        let tokens = rows.into_iter().map(|t| -> Result<Value> {
        Ok(json!({"management_id":t.management_id,"token_type":t.token_type,"source":t.source,
            "peer_guid":guid(&t.peer_guid)?,"peer_id":t.peer_id,"client_id":t.client_id,
            "user_guid":t.user_guid.as_deref().map(guid).transpose()?,"mode":t.mode,"scope":t.scope,
            "created_at":t.created_at,"last_used_at":t.last_used_at,"expires_at":t.expires_at,
            "status":t.status,"last_sync":t.last_sync,"stale":t.last_sync<time-300}))
    }).collect::<Result<Vec<_>>>()?;
        Ok(json!({"tokens":tokens}))
    }

    pub async fn remember_revoke(
        &self,
        actor: &AuthenticatedUserInfo,
        mut request: RememberSelector,
        apply: bool,
    ) -> Result<Value> {
        let mut tx = self.interactive(actor, true).await?;
        let preview = request.preview.take();
        let invalid =
            || PolicyError::Invalid("Select one token or one matching client or account.".into());
        if apply != preview.is_some() {
            return Err(invalid());
        }
        let selector = serde_json::to_string(&request)?;
        if let Some(digest) = preview.as_ref() {
            let done: Option<i64> = sqlx::query_scalar(
                "SELECT affected FROM remember_revocation WHERE preview=? AND actor=? AND selector=?")
            .bind(digest).bind(&actor.user_id).bind(&selector).fetch_optional(&mut *tx).await?;
            if let Some(n) = done {
                return Ok(json!({"revoked":n}));
            }
        }
        let kind = match request.token_type.as_str() {
            "client" => "client",
            "account" => "account",
            _ => return Err(invalid()),
        };
        let host = request
            .peer_guid
            .as_deref()
            .map(uuid)
            .transpose()
            .map_err(|_| invalid())?;
        let (target, category) = match (
            request.management_id.as_deref(),
            request.client_id.as_deref(),
            request.user_guid.as_deref(),
        ) {
            (Some(id), None, None) => {
                uuid(id).map_err(|_| invalid())?;
                (id, "one")
            }
            (None, Some(id), None) if kind == "client" && !id.is_empty() && id.len() <= 100 => {
                (id, "client")
            }
            (None, None, Some(id)) if kind == "account" => {
                uuid(id).map_err(|_| invalid())?;
                (id, "user")
            }
            _ => return Err(invalid()),
        };
        let mut aliases = BTreeSet::new();
        let mut registrations = BTreeMap::new();
        if category == "client" {
            let peers: Vec<(Vec<u8>, String)> = sqlx::query_as(
            "SELECT p.guid,p.id FROM peer p WHERE p.status=1 AND length(p.pk)=32 AND EXISTS (
              SELECT 1 FROM peer q WHERE q.status=1 AND p.pk=q.pk AND p.uuid=q.uuid
                AND (q.id=? COLLATE BINARY OR EXISTS (SELECT 1 FROM remember_token t
                    WHERE t.client_guid=q.guid AND t.client_id=? AND t.token_type='client' AND t.revoked_at IS NULL)))")
            .bind(target).bind(target).fetch_all(&mut *tx).await?;
            for (id, name) in peers {
                aliases.insert(name.clone());
                registrations.insert(id, name);
            }
            if registrations.is_empty() {
                return Err(PolicyError::NotFound);
            }
        }
        let rows: Vec<Target> = sqlx::query_as(
        "SELECT management_id,peer_guid,peer_id,client_guid,client_id FROM remember_token
         WHERE token_type=? AND revoked_at IS NULL AND expires_at>unixepoch()
         AND (? IS NULL OR peer_guid=?) AND (? IS NULL OR management_id=?) AND (? IS NULL OR user_guid=?)
         ORDER BY management_id")
         .bind(kind).bind(&host).bind(&host).bind(&request.management_id).bind(&request.management_id)
         .bind(&request.user_guid).bind(request.user_guid.as_deref().map(uuid).transpose()?)
         .fetch_all(&mut *tx).await?;
        let mut hosts = BTreeMap::new();
        let mut ids = Vec::new();
        for row in rows {
            if category == "client" {
                if !registrations.contains_key(&row.client_guid) {
                    continue;
                }
                aliases.insert(row.client_id);
            }
            *hosts
                .entry((guid(&row.peer_guid)?, row.peer_id))
                .or_insert(0usize) += 1;
            ids.push(row.management_id);
        }
        if kind == "account" {
            let grants: Vec<(String, Vec<u8>, String)> = sqlx::query_as(
                "SELECT g.management_id,g.peer_guid,p.id FROM remember_managed g JOIN peer p ON p.guid=g.peer_guid
                 WHERE g.expires_at>unixepoch() AND (?1 IS NULL OR g.peer_guid=?1)
                 AND (?2 IS NULL OR g.management_id=?2) AND (?3 IS NULL OR g.user_guid=?3)
                 ORDER BY g.management_id",
            )
            .bind(&host)
            .bind(&request.management_id)
            .bind(request.user_guid.as_deref().map(uuid).transpose()?)
            .fetch_all(&mut *tx)
            .await?;
            for (id, peer, name) in grants {
                *hosts.entry((guid(&peer)?, name)).or_default() += 1;
                ids.push(format!("managed:{id}"));
            }
        }
        let hosts = hosts
            .into_iter()
            .map(|((id, name), count)| json!({"peer_guid":id,"peer_id":name,"count":count}))
            .collect::<Vec<_>>();
        let registrations = registrations
            .into_iter()
            .map(|(id, name)| -> Result<Value> {
                Ok(json!({"client_guid":guid(&id)?,"client_id":name}))
            })
            .collect::<Result<Vec<_>>>()?;
        let digest = sha256_hex(&serde_json::to_vec(&(
            &actor.user_id,
            &selector,
            &registrations,
            &aliases,
            &hosts,
            &ids,
        ))?);
        if !apply {
            return Ok(
                json!({"preview":digest,"aliases":aliases,"registrations":registrations,"hosts":hosts,"count":ids.len()}),
            );
        }
        if preview.as_ref() != Some(&digest) {
            return Err(PolicyError::Conflict(current_revision(&mut tx).await?));
        }
        for id in &ids {
            if let Some(grant) = id.strip_prefix("managed:") {
                sqlx::query("DELETE FROM remember_managed WHERE management_id=?")
                    .bind(grant)
                    .execute(&mut *tx)
                    .await?;
                continue;
            }
            sqlx::query("UPDATE remember_token SET revoked_at=unixepoch(),account_box=NULL WHERE management_id=?")
            .bind(id).execute(&mut *tx).await?;
        }
        sqlx::query("INSERT INTO remember_revocation VALUES (?,?,?,?)")
            .bind(digest)
            .bind(&actor.user_id)
            .bind(selector)
            .bind(ids.len() as i64)
            .execute(&mut *tx)
            .await?;
        let scope = format!(
            "{category}={target} host={}",
            request.peer_guid.as_deref().unwrap_or("all")
        );
        record(
            &mut tx,
            &guid(&actor.user_id)?,
            "remember_revoke",
            kind,
            &scope,
            ids.len(),
        )
        .await?;
        tx.commit().await?;
        Ok(json!({"revoked":ids.len()}))
    }
}
