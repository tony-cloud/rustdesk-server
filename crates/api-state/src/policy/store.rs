use super::{
    catalog,
    protocol::{decode_public_key, Signer},
    revision, sha256_hex, valid_device_guid, PolicyError, ResolvedRules, Rules, Scope,
};
use crate::{bearer::AuthenticatedUserInfo, database::Database};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, Sqlite, SqliteConnection, Transaction};
use utils::Token;
use uuid::Uuid;

pub struct PolicyStore<'a> {
    pub(super) db: &'a Database,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeChange {
    base_revision: String,
    rules: Option<Rules>,
    rollback_revision: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevisionChange {
    base_revision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupChange {
    base_revision: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    base_revision: String,
    group_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketRequest {
    base_revision: String,
    public_key: String,
    fingerprint: String,
}

fn bad(message: &str) -> PolicyError {
    PolicyError::Invalid(message.into())
}

pub(super) async fn current_revision(conn: &mut SqliteConnection) -> Result<i64, PolicyError> {
    Ok(
        sqlx::query_scalar("SELECT revision FROM policy_authority WHERE id = 1")
            .fetch_one(conn)
            .await?,
    )
}

pub(super) async fn bump(conn: &mut SqliteConnection) -> Result<i64, PolicyError> {
    Ok(sqlx::query_scalar(
        "UPDATE policy_authority SET revision = revision + 1 WHERE id = 1 RETURNING revision",
    )
    .fetch_one(conn)
    .await?)
}

pub(super) async fn audit(
    conn: &mut SqliteConnection,
    actor: &str,
    action: &str,
    target: &Scope,
    revision: i64,
    outcome: &str,
    scope_rules: Option<&str>,
) -> Result<(), PolicyError> {
    sqlx::query("INSERT INTO policy_audit (revision, actor, action, target_kind, target_id, outcome, scope_rules) VALUES (?, ?, ?, ?, ?, ?, ?)")
        .bind(revision).bind(actor).bind(action).bind(target.kind).bind(&target.id)
        .bind(outcome).bind(scope_rules)
        .execute(conn).await?;
    Ok(())
}

async fn group_exists(conn: &mut SqliteConnection, id: &str) -> Result<(), PolicyError> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM policy_group WHERE id = ?)")
        .bind(id)
        .fetch_one(conn)
        .await?;
    exists.then_some(()).ok_or(PolicyError::NotFound)
}

pub(super) async fn device_group(
    conn: &mut SqliteConnection,
    guid: &str,
) -> Result<Option<String>, PolicyError> {
    Ok(
        sqlx::query_scalar("SELECT group_id FROM policy_device WHERE guid = ?")
            .bind(guid)
            .fetch_optional(conn)
            .await?
            .flatten(),
    )
}

async fn rules(conn: &mut SqliteConnection, scope: &Scope) -> Result<Rules, PolicyError> {
    let row: Option<String> =
        sqlx::query_scalar("SELECT rules FROM policy_scope WHERE kind = ? AND id = ?")
            .bind(scope.kind)
            .bind(&scope.id)
            .fetch_optional(conn)
            .await?;
    row.as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(Into::into)
}

async fn inherited(
    conn: &mut SqliteConnection,
    scope: &Scope,
    group: Option<&str>,
) -> Result<ResolvedRules, PolicyError> {
    let mut result = ResolvedRules::default();
    if scope.kind != "global" {
        let global = Scope::global();
        result.layer(&global, rules(conn, &global).await?);
    }
    if let Some(group) = group {
        let group = Scope::parse("group", group)?;
        result.layer(&group, rules(conn, &group).await?);
    }
    Ok(result)
}

pub(super) async fn resolve(
    conn: &mut SqliteConnection,
    scope: &Scope,
    group: Option<&str>,
) -> Result<ResolvedRules, PolicyError> {
    let mut result = inherited(conn, scope, group).await?;
    result.layer(scope, rules(conn, scope).await?);
    Ok(result)
}

impl PolicyStore<'_> {
    pub async fn initialize_catalog(&self) -> Result<(), PolicyError> {
        let current = &catalog()?.sha256;
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let previous: Option<String> =
            sqlx::query_scalar("SELECT catalog_sha256 FROM policy_authority WHERE id = 1")
                .fetch_one(&mut *tx)
                .await?;
        if previous.as_ref() != Some(current) {
            sqlx::query("UPDATE policy_authority SET catalog_sha256 = ? WHERE id = 1")
                .bind(current)
                .execute(&mut *tx)
                .await?;
            if previous.is_some() {
                let revision = bump(&mut tx).await?;
                audit(
                    &mut tx,
                    "server",
                    "catalog",
                    &Scope::global(),
                    revision,
                    "published",
                    None,
                )
                .await?;
            }
        }
        tx.commit().await?;
        Ok(())
    }

    async fn edit(
        &self,
        admin: &AuthenticatedUserInfo,
        base: &str,
        action: &str,
        target: &Scope,
    ) -> Result<(Transaction<'_, Sqlite>, i64), PolicyError> {
        let base = revision(base)?;
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let admin_active: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM api_session s JOIN user u ON u.guid = s.user
             WHERE s.token_hash = ? AND u.guid = ? AND u.status = 1 AND u.role = 1
               AND s.created_at > datetime('now', printf('-%d days', ?)))",
        )
        .bind(Database::token_hash(&admin.access_token))
        .bind(&admin.user_id)
        .bind(Database::SESSION_LIFETIME_DAYS)
        .fetch_one(&mut *tx)
        .await?;
        if !admin_active {
            return Err(PolicyError::Forbidden);
        }
        let current = current_revision(&mut tx).await?;
        if base != current {
            audit(
                &mut tx,
                &admin.username,
                action,
                target,
                current,
                "conflict",
                None,
            )
            .await?;
            tx.commit().await?;
            return Err(PolicyError::Conflict(current));
        }
        Ok((tx, current))
    }

    pub async fn scope(&self, scope: Scope) -> Result<Value, PolicyError> {
        let mut tx = self.db.pool.begin().await?;
        if scope.kind == "group" {
            group_exists(&mut tx, &scope.id).await?;
        }
        let group = if scope.kind == "device" {
            device_group(&mut tx, &scope.id).await?
        } else {
            None
        };
        let rules = rules(&mut tx, &scope).await?;
        let inherited = inherited(&mut tx, &scope, group.as_deref()).await?;
        let revision = current_revision(&mut tx).await?;
        let effective_report = if scope.kind == "device" {
            let stored: Option<String> = sqlx::query_scalar(
                "SELECT effective_report FROM policy_enrollment WHERE device_guid = ?
                 AND revoked_revision IS NULL AND applied_revision = ?",
            )
            .bind(&scope.id)
            .bind(revision)
            .fetch_optional(&mut *tx)
            .await?
            .flatten();
            stored
                .as_deref()
                .map(serde_json::from_str::<Value>)
                .transpose()?
        } else {
            None
        };
        let history: Vec<(i64, String, i64)> = sqlx::query_as(
            "SELECT revision, actor, at FROM policy_audit WHERE target_kind = ? AND target_id = ?
             AND scope_rules IS NOT NULL ORDER BY revision DESC LIMIT 50",
        )
        .bind(scope.kind)
        .bind(&scope.id)
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let mut versions = history.into_iter().map(|(revision, actor, at)| {
            json!({ "revision": revision.to_string(), "actor": actor, "at": at })
        }).collect::<Vec<_>>();
        versions.push(json!({ "revision": "0" }));
        Ok(
            json!({ "revision": revision.to_string(), "scope": scope, "group_id": group,
            "rules": rules, "inherited": inherited, "effective_report": effective_report, "history": versions }),
        )
    }

    pub async fn publish(
        &self,
        admin: &AuthenticatedUserInfo,
        scope: Scope,
        change: ScopeChange,
    ) -> Result<Value, PolicyError> {
        let action = if change.rollback_revision.is_some() {
            "rollback"
        } else {
            "publish"
        };
        let (mut tx, current) = self
            .edit(admin, &change.base_revision, action, &scope)
            .await?;
        if scope.kind == "group" {
            group_exists(&mut tx, &scope.id).await?;
        }
        let rules = match (change.rules, change.rollback_revision) {
            (Some(rules), None) => rules,
            (None, Some(previous)) => {
                let previous = revision(&previous)?;
                if previous == 0 {
                    Rules::default()
                } else {
                    let rules: String = sqlx::query_scalar(
                        "SELECT scope_rules FROM policy_audit WHERE target_kind = ? AND target_id = ?
                         AND revision = ? AND scope_rules IS NOT NULL",
                    ).bind(scope.kind).bind(&scope.id).bind(previous)
                        .fetch_optional(&mut *tx).await?.ok_or(PolicyError::NotFound)?;
                    serde_json::from_str(&rules)?
                }
            }
            _ => return Err(bad("Send rules or a revision to restore")),
        };
        if let Err(error) = rules.validate(catalog()?) {
            audit(
                &mut tx,
                &admin.username,
                action,
                &scope,
                current,
                "invalid",
                None,
            )
            .await?;
            tx.commit().await?;
            return Err(error);
        }
        let rules = serde_json::to_string(&rules)?;
        if scope.kind == "device" {
            remember_device(&mut tx, &scope.id).await?;
        }
        sqlx::query(
            "INSERT INTO policy_scope (kind, id, rules) VALUES (?, ?, ?)
            ON CONFLICT (kind, id) DO UPDATE SET rules = excluded.rules",
        )
        .bind(scope.kind)
        .bind(&scope.id)
        .bind(&rules)
        .execute(&mut *tx)
        .await?;
        let revision = bump(&mut tx).await?;
        audit(
            &mut tx,
            &admin.username,
            action,
            &scope,
            revision,
            "published",
            Some(&rules),
        )
        .await?;
        tx.commit().await?;
        Ok(json!({ "revision": revision.to_string() }))
    }

    pub async fn groups(&self) -> Result<Value, PolicyError> {
        let mut tx = self.db.pool.begin().await?;
        let revision = current_revision(&mut tx).await?;
        let rows: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT g.id, g.name, COUNT(d.guid) FROM policy_group g LEFT JOIN policy_device d
             ON d.group_id = g.id GROUP BY g.id ORDER BY g.name",
        )
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let groups = rows
            .into_iter()
            .map(|(id, name, devices)| json!({ "id": id, "name": name, "devices": devices }))
            .collect::<Vec<_>>();
        Ok(json!({ "revision": revision.to_string(), "groups": groups }))
    }

    pub async fn save_group(
        &self,
        admin: &AuthenticatedUserInfo,
        id: Option<&str>,
        change: GroupChange,
    ) -> Result<Value, PolicyError> {
        let name = change.name.trim();
        if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
            return Err(bad("Enter a group name of 1 to 80 characters"));
        }
        let new_id = Uuid::new_v4().to_string();
        let target = Scope::parse("group", id.unwrap_or(&new_id))?;
        let action = if id.is_some() {
            "group_rename"
        } else {
            "group_create"
        };
        let (mut tx, _) = self
            .edit(admin, &change.base_revision, action, &target)
            .await?;
        let result = if id.is_some() {
            sqlx::query("UPDATE policy_group SET name = ? WHERE id = ?")
        } else {
            sqlx::query("INSERT INTO policy_group (name, id) VALUES (?, ?)")
        }
        .bind(name)
        .bind(&target.id)
        .execute(&mut *tx)
        .await;
        match result {
            Ok(result) if result.rows_affected() == 0 => return Err(PolicyError::NotFound),
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                return Err(bad("A policy group already has this name"));
            }
            result => {
                result?;
            }
        }
        let revision = bump(&mut tx).await?;
        audit(
            &mut tx,
            &admin.username,
            action,
            &target,
            revision,
            "published",
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({ "id": target.id, "revision": revision.to_string() }))
    }

    pub async fn delete_group(
        &self,
        admin: &AuthenticatedUserInfo,
        id: &str,
        change: RevisionChange,
    ) -> Result<Value, PolicyError> {
        let target = Scope::parse("group", id)?;
        let (mut tx, _) = self
            .edit(admin, &change.base_revision, "group_delete", &target)
            .await?;
        let affected = sqlx::query("DELETE FROM policy_group WHERE id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if affected.rows_affected() == 0 {
            return Err(PolicyError::NotFound);
        }
        sqlx::query("UPDATE policy_device SET group_id = NULL WHERE group_id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM policy_scope WHERE kind = 'group' AND id = ?")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let revision = bump(&mut tx).await?;
        audit(
            &mut tx,
            &admin.username,
            "group_delete",
            &target,
            revision,
            "published",
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({ "revision": revision.to_string() }))
    }

    pub async fn assign(
        &self,
        admin: &AuthenticatedUserInfo,
        guid: &str,
        change: Assignment,
    ) -> Result<Value, PolicyError> {
        let target = Scope::parse("device", guid)?;
        let (mut tx, _) = self
            .edit(admin, &change.base_revision, "assign", &target)
            .await?;
        if let Some(id) = &change.group_id {
            group_exists(&mut tx, id).await?;
        }
        sqlx::query(
            "INSERT INTO policy_device (guid, group_id) VALUES (?, ?)
                     ON CONFLICT (guid) DO UPDATE SET group_id = excluded.group_id",
        )
        .bind(guid)
        .bind(change.group_id)
        .execute(&mut *tx)
        .await?;
        let revision = bump(&mut tx).await?;
        audit(
            &mut tx,
            &admin.username,
            "assign",
            &target,
            revision,
            "published",
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({ "revision": revision.to_string() }))
    }

    pub async fn ticket(
        &self,
        admin: &AuthenticatedUserInfo,
        signer: &Signer,
        guid: &str,
        request: TicketRequest,
    ) -> Result<Value, PolicyError> {
        let target = Scope::parse("device", guid)?;
        let public_key = decode_public_key(&request.public_key)
            .ok_or_else(|| bad("Invalid Ed25519 public key"))?;
        let fingerprint = sha256_hex(public_key.as_ref());
        if fingerprint != request.fingerprint {
            return Err(bad("Device key and fingerprint differ"));
        }
        let (mut tx, revision) = self
            .edit(admin, &request.base_revision, "ticket", &target)
            .await?;
        let enrolled: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM policy_enrollment WHERE device_guid = ? AND revoked_revision IS NULL)",
        ).bind(guid).fetch_one(&mut *tx).await?;
        if enrolled {
            return Err(bad(
                "Revoke the active enrollment before issuing another ticket",
            ));
        }
        let ticket = Token::new_random().to_base64();
        remember_device(&mut tx, guid).await?;
        let expires: i64 = sqlx::query_scalar(
            "INSERT INTO policy_ticket (token_hash, device_guid, public_key, authority, signer_sha256, expires_at)
             VALUES (?, ?, ?, ?, ?, unixepoch() + 600)
             ON CONFLICT (device_guid) DO UPDATE SET token_hash = excluded.token_hash,
                public_key = excluded.public_key, authority = excluded.authority, signer_sha256 = excluded.signer_sha256,
                expires_at = excluded.expires_at, enrollment_id = NULL
             RETURNING expires_at",
        ).bind(super::protocol::ticket_hash(&ticket)).bind(guid).bind(public_key.as_ref())
            .bind(&signer.authority).bind(&signer.fingerprint).fetch_one(&mut *tx).await?;
        audit(
            &mut tx,
            &admin.username,
            "ticket",
            &target,
            revision,
            "issued",
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({ "ticket": ticket, "expires_at": expires, "authority": signer.authority }))
    }

    pub async fn revoke(
        &self,
        admin: &AuthenticatedUserInfo,
        guid: &str,
        request: RevisionChange,
    ) -> Result<Value, PolicyError> {
        let target = Scope::parse("device", guid)?;
        let (mut tx, _) = self
            .edit(admin, &request.base_revision, "revoke", &target)
            .await?;
        let revision = bump(&mut tx).await?;
        let enrollment = sqlx::query(
            "UPDATE policy_enrollment SET revoked_revision = ?, status = 'pending', effective_report = NULL
            WHERE device_guid = ? AND revoked_revision IS NULL",
        )
        .bind(revision)
        .bind(guid)
        .execute(&mut *tx)
        .await?;
        let ticket = sqlx::query("DELETE FROM policy_ticket WHERE device_guid = ?")
            .bind(guid)
            .execute(&mut *tx)
            .await?;
        if enrollment.rows_affected() + ticket.rows_affected() == 0 {
            return Err(PolicyError::NotFound);
        }
        audit(
            &mut tx,
            &admin.username,
            "revoke",
            &target,
            revision,
            "published",
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({ "revision": revision.to_string() }))
    }

    pub async fn devices(&self) -> Result<Value, PolicyError> {
        let rows: Vec<(String, Option<String>)> =
            sqlx::query_as("SELECT guid, group_id FROM policy_device ORDER BY guid")
                .fetch_all(&self.db.pool)
                .await?;
        Ok(json!({ "devices": rows.into_iter().map(|(guid, group_id)|
            json!({ "guid": guid, "group_id": group_id })).collect::<Vec<_>>() }))
    }

    pub async fn status(&self, guid: &str) -> Result<Value, PolicyError> {
        if !valid_device_guid(guid) {
            return Err(bad("Invalid device GUID"));
        }
        let mut tx = self.db.pool.begin().await?;
        let revision = current_revision(&mut tx).await?;
        let group_id = device_group(&mut tx, guid).await?;
        let ticket_pending: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM policy_ticket WHERE device_guid = ? AND
                enrollment_id IS NULL AND expires_at > unixepoch())",
        )
        .bind(guid)
        .fetch_one(&mut *tx)
        .await?;
        let enrollment = sqlx::query(
            "SELECT public_key, authority, revoked_revision, delivered_revision, applied_revision, last_sync_at, status, platform, unsupported, effective_report
             FROM policy_enrollment WHERE device_guid = ? ORDER BY revoked_revision IS NULL DESC, revoked_revision DESC LIMIT 1",
        ).bind(guid).fetch_optional(&mut *tx).await?;
        let enrollment = if let Some(row) = enrollment {
            let revoked: Option<i64> = row.get("revoked_revision");
            let delivered: Option<i64> = row.get("delivered_revision");
            let applied: Option<i64> = row.get("applied_revision");
            let status: &str = row.get("status");
            let target = revoked.unwrap_or(revision);
            let unsupported: Vec<String> = serde_json::from_str(row.get("unsupported"))?;
            let mut effective_report = row
                .get::<Option<&str>, _>("effective_report")
                .map(serde_json::from_str::<Value>)
                .transpose()?;
            let sources = effective_report
                .as_mut()
                .and_then(|report| report.get_mut("sources"))
                .and_then(Value::as_object_mut);
            let build_unsupported = match sources {
                Some(sources)
                    if revoked.is_none()
                        && applied == Some(revision)
                        && sources.values().any(|source| source == "unsupported") =>
                {
                    let scope = Scope::parse("device", guid)?;
                    let resolved = resolve(&mut tx, &scope, group_id.as_deref()).await?;
                    sources.retain(|key, source| {
                        source != "unsupported"
                            || resolved.defaults.contains_key(key)
                            || resolved.enforced.contains_key(key)
                    });
                    sources.values().any(|source| source == "unsupported")
                }
                _ => false,
            };
            let delivery = if status == "catalog_mismatch" {
                status
            } else if applied != Some(target) {
                "pending"
            } else if !unsupported.is_empty() || build_unsupported {
                "unsupported"
            } else {
                status
            };
            Some(
                json!({ "fingerprint": sha256_hex(row.get::<&[u8], _>("public_key")),
                "authority": row.get::<&str, _>("authority"), "platform": row.get::<&str, _>("platform"), "unsupported": unsupported, "disposition": if revoked.is_some() { "revoked" } else { "active" },
                "status": delivery, "target_revision": target.to_string(),
                "delivered_revision": delivered.map(|n| n.to_string()),
                "applied_revision": applied.map(|n| n.to_string()), "last_sync_at": row.get::<Option<i64>, _>("last_sync_at"), "effective_report": effective_report }),
            )
        } else {
            None
        };
        tx.commit().await?;
        Ok(
            json!({ "revision": revision.to_string(), "group_id": group_id, "ticket_pending": ticket_pending, "enrollment": enrollment }),
        )
    }

    pub async fn audit_log(&self) -> Result<Value, PolicyError> {
        let rows = sqlx::query(
            "SELECT revision, actor, action, target_kind, target_id, outcome, at
            FROM policy_audit ORDER BY id DESC LIMIT 100",
        )
        .fetch_all(&self.db.pool)
        .await?;
        Ok(json!({ "events": rows.into_iter().map(|r| json!({
            "revision": r.get::<i64, _>("revision").to_string(), "actor": r.get::<String, _>("actor"),
            "action": r.get::<String, _>("action"), "target_kind": r.get::<String, _>("target_kind"),
            "target_id": r.get::<String, _>("target_id"), "outcome": r.get::<String, _>("outcome"), "at": r.get::<i64, _>("at")
        })).collect::<Vec<_>>() }))
    }
}

async fn remember_device(conn: &mut SqliteConnection, guid: &str) -> Result<(), PolicyError> {
    sqlx::query("INSERT OR IGNORE INTO policy_device (guid) VALUES (?)")
        .bind(guid)
        .execute(conn)
        .await?;
    Ok(())
}
