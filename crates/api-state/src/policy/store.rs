use super::{
    catalog,
    protocol::{decode_public_key, Signer},
    revision, sha256_hex, valid_device_guid, PolicyError, ResolvedRules, Rules, Scope,
};
use crate::{bearer::AuthenticatedUserInfo, database::Database};
use base64::prelude::{Engine as _, BASE64_STANDARD};
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::{Row, Sqlite, SqliteConnection, Transaction};
use std::collections::BTreeMap;
use utils::{guid_into_uuid, Token};
use uuid::Uuid;

pub const DEFAULT_TEMPLATE_ID: &str = "00000000-0000-4000-8000-000000000001";

pub struct PolicyStore<'a> {
    pub(super) db: &'a Database,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeChange {
    base_revision: String,
    rules: Option<Rules>,
    rollback_revision: Option<String>,
    #[serde(default)]
    request_restart: bool,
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
pub struct TemplateChange {
    base_revision: String,
    name: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    clone_from_id: Option<String>,
    #[serde(default)]
    is_default: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateAssignment {
    base_revision: String,
    template_id: Option<String>,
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

async fn template_exists(conn: &mut SqliteConnection, id: &str) -> Result<(), PolicyError> {
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM policy_template WHERE id = ?)")
            .bind(id)
            .fetch_one(conn)
            .await?;
    exists.then_some(()).ok_or(PolicyError::NotFound)
}

async fn ensure_default_template(conn: &mut SqliteConnection) -> Result<(), PolicyError> {
    sqlx::query(
        "INSERT INTO policy_template (id, name, description, is_default)
         SELECT ?, 'Default',
                'Default configuration template applied to managed clients without a specific template assignment.',
                1
         WHERE NOT EXISTS (SELECT 1 FROM policy_template)",
    )
    .bind(DEFAULT_TEMPLATE_ID)
    .execute(conn)
    .await?;
    Ok(())
}

async fn default_template_id(conn: &mut SqliteConnection) -> Result<Option<String>, PolicyError> {
    Ok(
        sqlx::query_scalar("SELECT id FROM policy_template WHERE is_default = 1 LIMIT 1")
            .fetch_optional(conn)
            .await?,
    )
}

async fn device_template(
    conn: &mut SqliteConnection,
    guid: &str,
) -> Result<Option<String>, PolicyError> {
    Ok(
        sqlx::query_scalar("SELECT template_id FROM policy_device_template WHERE device_guid = ?")
            .bind(guid)
            .fetch_optional(conn)
            .await?,
    )
}

pub(super) async fn effective_device_template(
    conn: &mut SqliteConnection,
    guid: &str,
) -> Result<Option<String>, PolicyError> {
    if let Some(assigned) = device_template(conn, guid).await? {
        return Ok(Some(assigned));
    }
    default_template_id(conn).await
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
    template: Option<&str>,
    group: Option<&str>,
) -> Result<ResolvedRules, PolicyError> {
    let mut result = ResolvedRules::default();
    if scope.kind != "global" {
        let global = Scope::global();
        result.layer(&global, rules(conn, &global).await?);
    }
    if let Some(template) = template {
        let template = Scope::parse("template", template)?;
        result.layer(&template, rules(conn, &template).await?);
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
    template: Option<&str>,
    group: Option<&str>,
) -> Result<ResolvedRules, PolicyError> {
    let mut result = inherited(conn, scope, template, group).await?;
    result.layer(scope, rules(conn, scope).await?);
    Ok(result)
}

impl PolicyStore<'_> {
    pub(super) async fn pending_restart_nonce(
        conn: &mut SqliteConnection,
        device_guid: &str,
        template: Option<&str>,
        group: Option<&str>,
        applied_revision: Option<i64>,
    ) -> Result<Option<(String, i64)>, PolicyError> {
        let Some(applied) = applied_revision else {
            return Ok(None);
        };
        let row: Option<(String, i64)> = sqlx::query_as(
            "SELECT nonce, revision FROM policy_restart
             WHERE revision > ?
               AND (
                    (kind = 'global' AND id = 'all')
                 OR (kind = 'template' AND id = ?)
                 OR (kind = 'group' AND id = ?)
                 OR (kind = 'device' AND id = ?)
               )
             ORDER BY revision DESC LIMIT 1",
        )
        .bind(applied)
        .bind(template.unwrap_or(""))
        .bind(group.unwrap_or(""))
        .bind(device_guid)
        .fetch_optional(conn)
        .await?;
        Ok(row)
    }

    pub async fn initialize_catalog(&self) -> Result<(), PolicyError> {
        let current = &catalog()?.sha256;
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        ensure_default_template(&mut tx).await?;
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

    pub(super) async fn edit(
        &self,
        admin: &AuthenticatedUserInfo,
        base: &str,
        action: &str,
        target: &Scope,
    ) -> Result<(Transaction<'_, Sqlite>, i64), PolicyError> {
        let base = revision(base)?;
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let admin_active: bool = if let Some(ref key_id) = admin.api_key_id {
            if !admin.has_scope("policy:write") {
                false
            } else {
                sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM api_key k JOIN user u ON u.guid = k.user_guid
                     WHERE k.id = ? AND u.guid = ? AND u.status = 1 AND u.role IN (1, 2)
                       AND k.team_guid = u.team
                       AND k.revoked_at IS NULL
                       AND (k.expires_at IS NULL OR k.expires_at > unixepoch()))",
                )
                .bind(key_id)
                .bind(&admin.user_id)
                .fetch_one(&mut *tx)
                .await?
            }
        } else {
            let lifetime_hours: i64 = sqlx::query_scalar::<_, String>(
                "SELECT value FROM settings WHERE key = 'session_lifetime_hours'",
            )
            .fetch_optional(&mut *tx)
            .await?
            .as_deref()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .map(|h| {
                h.clamp(
                    Database::MIN_SESSION_LIFETIME_HOURS,
                    Database::MAX_SESSION_LIFETIME_HOURS,
                )
            })
            .unwrap_or(Database::DEFAULT_SESSION_LIFETIME_HOURS);
            sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM api_session s JOIN user u ON u.guid = s.user
                 WHERE s.token_hash = ? AND u.guid = ? AND u.status = 1 AND u.role IN (1, 2)
                   AND COALESCE(s.last_active_at, s.created_at) > datetime('now', printf('-%d hours', ?)))",
            )
            .bind(Database::token_hash(&admin.access_token))
            .bind(&admin.user_id)
            .bind(lifetime_hours)
            .fetch_one(&mut *tx)
            .await?
        };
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
        } else if scope.kind == "template" {
            template_exists(&mut tx, &scope.id).await?;
        }
        let (template, effective_template, group) = if scope.kind == "device" {
            let assigned = device_template(&mut tx, &scope.id).await?;
            let effective = match &assigned {
                Some(id) => Some(id.clone()),
                None => default_template_id(&mut tx).await?,
            };
            let group = device_group(&mut tx, &scope.id).await?;
            (assigned, effective, group)
        } else {
            (None, None, None)
        };
        let rules = rules(&mut tx, &scope).await?;
        let inherited = inherited(
            &mut tx,
            &scope,
            effective_template.as_deref(),
            group.as_deref(),
        )
        .await?;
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
            "template_id": template, "effective_template_id": effective_template,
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
        } else if scope.kind == "template" {
            template_exists(&mut tx, &scope.id).await?;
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
        let restart_nonce = if change.request_restart {
            let nonce = Uuid::new_v4().to_string();
            sqlx::query(
                "INSERT INTO policy_restart (kind, id, nonce, revision, requested_at)
                 VALUES (?, ?, ?, ?, unixepoch())
                 ON CONFLICT (kind, id) DO UPDATE SET
                   nonce = excluded.nonce,
                   revision = excluded.revision,
                   requested_at = excluded.requested_at",
            )
            .bind(scope.kind)
            .bind(&scope.id)
            .bind(&nonce)
            .bind(revision)
            .execute(&mut *tx)
            .await?;
            audit(
                &mut tx,
                &admin.username,
                "request_restart",
                &scope,
                revision,
                "published",
                None,
            )
            .await?;
            Some(nonce)
        } else {
            None
        };
        tx.commit().await?;
        if let Some(nonce) = restart_nonce {
            Ok(json!({ "revision": revision.to_string(), "restart_nonce": nonce }))
        } else {
            Ok(json!({ "revision": revision.to_string() }))
        }
    }

    pub async fn request_restart(
        &self,
        admin: &AuthenticatedUserInfo,
        guid: &str,
        change: RevisionChange,
    ) -> Result<Value, PolicyError> {
        let target = Scope::parse("device", guid)?;
        let (mut tx, _) = self
            .edit(admin, &change.base_revision, "request_restart", &target)
            .await?;
        remember_device(&mut tx, guid).await?;
        let revision = bump(&mut tx).await?;
        let nonce = Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO policy_restart (kind, id, nonce, revision, requested_at)
             VALUES ('device', ?, ?, ?, unixepoch())
             ON CONFLICT (kind, id) DO UPDATE SET
               nonce = excluded.nonce,
               revision = excluded.revision,
               requested_at = excluded.requested_at",
        )
        .bind(guid)
        .bind(&nonce)
        .bind(revision)
        .execute(&mut *tx)
        .await?;
        audit(
            &mut tx,
            &admin.username,
            "request_restart",
            &target,
            revision,
            "published",
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({ "revision": revision.to_string(), "restart_nonce": nonce }))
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

    pub async fn templates(&self) -> Result<Value, PolicyError> {
        let mut tx = self.db.pool.begin().await?;
        let revision = current_revision(&mut tx).await?;
        let default_id = default_template_id(&mut tx).await?;
        let rows: Vec<(String, String, String, i64, i64, Option<String>)> = sqlx::query_as(
            "SELECT t.id, t.name, t.description, t.is_default, COUNT(dt.device_guid), s.rules
             FROM policy_template t
             LEFT JOIN policy_device_template dt ON dt.template_id = t.id
             LEFT JOIN policy_scope s ON s.kind = 'template' AND s.id = t.id
             GROUP BY t.id
             ORDER BY t.is_default DESC, t.name ASC",
        )
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;
        let templates = rows
            .into_iter()
            .map(|(id, name, description, is_default, devices, rules_json)| {
                let rule_count = rules_json
                    .as_deref()
                    .and_then(|raw| serde_json::from_str::<Rules>(raw).ok())
                    .map(|r| r.defaults.len() + r.enforced.len())
                    .unwrap_or(0);
                json!({
                    "id": id,
                    "name": name,
                    "description": description,
                    "is_default": is_default != 0,
                    "devices": devices,
                    "rule_count": rule_count,
                })
            })
            .collect::<Vec<_>>();
        Ok(json!({
            "revision": revision.to_string(),
            "default_template_id": default_id,
            "templates": templates,
        }))
    }

    pub async fn save_template(
        &self,
        admin: &AuthenticatedUserInfo,
        id: Option<&str>,
        change: TemplateChange,
    ) -> Result<Value, PolicyError> {
        let name = change.name.trim();
        if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
            return Err(bad("Enter a template name of 1 to 80 characters"));
        }
        let description = change.description.as_deref().unwrap_or("").trim();
        if description.chars().count() > 500
            || description
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err(bad("Template description must be at most 500 characters"));
        }
        let new_id = Uuid::new_v4().to_string();
        let target = Scope::parse("template", id.unwrap_or(&new_id))?;
        let action = if id.is_some() {
            "template_update"
        } else {
            "template_create"
        };
        let (mut tx, _) = self
            .edit(admin, &change.base_revision, action, &target)
            .await?;

        let cloned_rules = if id.is_none() {
            if let Some(source_id) = change.clone_from_id.as_deref().filter(|s| !s.is_empty()) {
                let source = Scope::parse("template", source_id)?;
                template_exists(&mut tx, &source.id).await?;
                Some(rules(&mut tx, &source).await?)
            } else {
                None
            }
        } else {
            None
        };

        let make_default = change.is_default == Some(true);
        if make_default {
            sqlx::query("UPDATE policy_template SET is_default = 0 WHERE is_default = 1")
                .execute(&mut *tx)
                .await?;
        }

        let result = if id.is_some() {
            if make_default {
                sqlx::query(
                    "UPDATE policy_template SET name = ?, description = ?, is_default = 1, updated_at = unixepoch() WHERE id = ?",
                )
            } else {
                sqlx::query(
                    "UPDATE policy_template SET name = ?, description = ?, updated_at = unixepoch() WHERE id = ?",
                )
            }
            .bind(name)
            .bind(description)
            .bind(&target.id)
            .execute(&mut *tx)
            .await
        } else {
            sqlx::query(
                "INSERT INTO policy_template (id, name, description, is_default) VALUES (?, ?, ?, ?)",
            )
            .bind(&target.id)
            .bind(name)
            .bind(description)
            .bind(if make_default { 1_i64 } else { 0_i64 })
            .execute(&mut *tx)
            .await
        };

        match result {
            Ok(result) if result.rows_affected() == 0 => return Err(PolicyError::NotFound),
            Err(sqlx::Error::Database(error)) if error.is_unique_violation() => {
                return Err(bad("A config template already has this name"));
            }
            result => {
                result?;
            }
        }

        let scope_rules_json = if let Some(cloned) = cloned_rules {
            let serialized = serde_json::to_string(&cloned)?;
            sqlx::query(
                "INSERT INTO policy_scope (kind, id, rules) VALUES ('template', ?, ?)
                 ON CONFLICT (kind, id) DO UPDATE SET rules = excluded.rules",
            )
            .bind(&target.id)
            .bind(&serialized)
            .execute(&mut *tx)
            .await?;
            Some(serialized)
        } else {
            None
        };

        let revision = bump(&mut tx).await?;
        audit(
            &mut tx,
            &admin.username,
            action,
            &target,
            revision,
            "published",
            scope_rules_json.as_deref(),
        )
        .await?;
        tx.commit().await?;
        Ok(json!({ "id": target.id, "revision": revision.to_string() }))
    }

    pub async fn set_default_template(
        &self,
        admin: &AuthenticatedUserInfo,
        id: &str,
        change: RevisionChange,
    ) -> Result<Value, PolicyError> {
        let target = Scope::parse("template", id)?;
        let (mut tx, _) = self
            .edit(admin, &change.base_revision, "template_default", &target)
            .await?;
        template_exists(&mut tx, &target.id).await?;
        sqlx::query("UPDATE policy_template SET is_default = 0 WHERE is_default = 1")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE policy_template SET is_default = 1, updated_at = unixepoch() WHERE id = ?",
        )
        .bind(&target.id)
        .execute(&mut *tx)
        .await?;
        let revision = bump(&mut tx).await?;
        audit(
            &mut tx,
            &admin.username,
            "template_default",
            &target,
            revision,
            "published",
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({ "revision": revision.to_string() }))
    }

    pub async fn delete_template(
        &self,
        admin: &AuthenticatedUserInfo,
        id: &str,
        change: RevisionChange,
    ) -> Result<Value, PolicyError> {
        let target = Scope::parse("template", id)?;
        let (mut tx, _) = self
            .edit(admin, &change.base_revision, "template_delete", &target)
            .await?;
        let is_default: Option<i64> =
            sqlx::query_scalar("SELECT is_default FROM policy_template WHERE id = ?")
                .bind(&target.id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(is_default) = is_default else {
            return Err(PolicyError::NotFound);
        };
        if is_default != 0 {
            return Err(bad(
                "Set another default template before deleting the current default template",
            ));
        }
        sqlx::query("DELETE FROM policy_device_template WHERE template_id = ?")
            .bind(&target.id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM policy_scope WHERE kind = 'template' AND id = ?")
            .bind(&target.id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM policy_template WHERE id = ?")
            .bind(&target.id)
            .execute(&mut *tx)
            .await?;
        let revision = bump(&mut tx).await?;
        audit(
            &mut tx,
            &admin.username,
            "template_delete",
            &target,
            revision,
            "published",
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({ "revision": revision.to_string() }))
    }

    pub async fn assign_template(
        &self,
        admin: &AuthenticatedUserInfo,
        guid: &str,
        change: TemplateAssignment,
    ) -> Result<Value, PolicyError> {
        let target = Scope::parse("device", guid)?;
        let (mut tx, _) = self
            .edit(admin, &change.base_revision, "assign_template", &target)
            .await?;
        remember_device(&mut tx, guid).await?;
        if let Some(id) = &change.template_id {
            let template_scope = Scope::parse("template", id)?;
            template_exists(&mut tx, &template_scope.id).await?;
            sqlx::query(
                "INSERT INTO policy_device_template (device_guid, template_id) VALUES (?, ?)
                 ON CONFLICT (device_guid) DO UPDATE SET template_id = excluded.template_id",
            )
            .bind(guid)
            .bind(&template_scope.id)
            .execute(&mut *tx)
            .await?;
        } else {
            sqlx::query("DELETE FROM policy_device_template WHERE device_guid = ?")
                .bind(guid)
                .execute(&mut *tx)
                .await?;
        }
        let revision = bump(&mut tx).await?;
        audit(
            &mut tx,
            &admin.username,
            "assign_template",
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
        let approved: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM policy_bootstrap WHERE device_guid = ?
             AND approved = 1 AND expires_at > unixepoch())",
        )
        .bind(guid)
        .fetch_one(&mut *tx)
        .await?;
        if approved {
            return Err(bad("Cancel bootstrap approval before issuing a ticket"));
        }
        sqlx::query("DELETE FROM policy_bootstrap WHERE device_guid = ?")
            .bind(guid)
            .execute(&mut *tx)
            .await?;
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
        let approval =
            sqlx::query("DELETE FROM policy_bootstrap WHERE device_guid = ? AND approved = 1")
                .bind(guid)
                .execute(&mut *tx)
                .await?;
        if enrollment.rows_affected() + ticket.rows_affected() + approval.rows_affected() == 0 {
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
        let mut tx = self.db.pool.begin().await?;
        let revision = current_revision(&mut tx).await?;
        let default_template = default_template_id(&mut tx).await?;

        let policy_rows: Vec<(String, Option<String>, Option<String>, bool)> = sqlx::query_as(
            "SELECT d.guid, d.group_id, dt.template_id,
                    EXISTS(SELECT 1 FROM policy_enrollment e
                           WHERE e.device_guid = d.guid AND e.revoked_revision IS NULL)
             FROM policy_device d
             LEFT JOIN policy_device_template dt ON dt.device_guid = d.guid
             ORDER BY d.guid",
        )
        .fetch_all(&mut *tx)
        .await?;

        let peer_rows: Vec<(Vec<u8>, String, Vec<u8>, String)> = sqlx::query_as(
            "SELECT guid, id, uuid, info FROM peer WHERE length(uuid) BETWEEN 1 AND 256",
        )
        .fetch_all(&mut *tx)
        .await?;
        let pending_rows: Vec<(String, Option<String>)> = sqlx::query_as(
            "WITH requests(device_guid, peer_id) AS (
                SELECT b.device_guid, CASE WHEN b.request_id GLOB 'host-v1:*' THEN p.id END
                FROM policy_bootstrap b JOIN peer p ON p.guid = b.peer_guid
                WHERE b.approved = 0 AND b.enrollment_id IS NULL AND b.expires_at > unixepoch()
                UNION
                SELECT c.device_guid, NULL FROM policy_bootstrap_candidate c
                WHERE c.expires_at > unixepoch()
                  AND NOT EXISTS(SELECT 1 FROM policy_bootstrap b WHERE b.request_id = c.request_id)
             )
             SELECT r.device_guid, r.peer_id FROM requests r
             WHERE NOT EXISTS(SELECT 1 FROM policy_enrollment e
                              WHERE e.device_guid = r.device_guid AND e.revoked_revision IS NULL)
               AND NOT EXISTS(SELECT 1 FROM policy_ticket t
                              WHERE t.device_guid = r.device_guid AND t.expires_at > unixepoch())
               AND NOT EXISTS(SELECT 1 FROM policy_bootstrap b
                              WHERE b.device_guid = r.device_guid AND b.approved = 1 AND b.expires_at > unixepoch())
             ORDER BY r.device_guid, r.peer_id",
        )
        .fetch_all(&mut *tx)
        .await?;
        tx.commit().await?;

        let mut pending: BTreeMap<String, (bool, Vec<String>)> = BTreeMap::new();
        for (guid, peer_id) in pending_rows {
            let (shared, ids) = pending.entry(guid).or_default();
            match peer_id {
                Some(id) => ids.push(id),
                None => *shared = true,
            }
        }

        struct DeviceRecord {
            group_id: Option<String>,
            template_id: Option<String>,
            peer_id: Option<String>,
            peer_guid: Option<String>,
            hostname: Option<String>,
            aliases: Vec<Value>,
            enrolled: bool,
        }

        let mut by_guid: BTreeMap<String, DeviceRecord> = BTreeMap::new();
        for (guid, group_id, template_id, enrolled) in policy_rows {
            by_guid.insert(
                guid,
                DeviceRecord {
                    group_id,
                    template_id,
                    peer_id: None,
                    peer_guid: None,
                    hostname: None,
                    aliases: Vec::new(),
                    enrolled,
                },
            );
        }
        for (peer_guid_bytes, peer_id, uuid_bytes, info_raw) in peer_rows {
            let device_guid = BASE64_STANDARD.encode(&uuid_bytes);
            if !valid_device_guid(&device_guid) {
                continue;
            }
            let peer_guid = guid_into_uuid(peer_guid_bytes);
            let hostname = serde_json::from_str::<Value>(&info_raw)
                .ok()
                .and_then(|v| v.get("hostname").and_then(Value::as_str).map(str::to_owned))
                .filter(|h| !h.is_empty());
            let entry = by_guid.entry(device_guid).or_insert(DeviceRecord {
                group_id: None,
                template_id: None,
                peer_id: None,
                peer_guid: None,
                hostname: None,
                aliases: Vec::new(),
                enrolled: false,
            });
            if let Some(id) = entry.peer_id.take() {
                entry
                    .aliases
                    .push(json!({"id":id, "hostname":entry.hostname.take()}));
                entry.peer_guid = None;
            }
            if !entry.aliases.is_empty() {
                entry
                    .aliases
                    .push(json!({"id":peer_id, "hostname":hostname}));
                continue;
            }
            entry.peer_id = Some(peer_id);
            entry.peer_guid = peer_guid;
            entry.hostname = hostname;
        }

        let devices = by_guid
            .into_iter()
            .map(|(guid, record)| {
                let (pending_shared, pending_peer_ids) = pending.remove(&guid).unwrap_or_default();
                let effective_template_id = record
                    .template_id
                    .clone()
                    .or_else(|| default_template.clone());
                json!({
                    "guid": guid,
                    "group_id": record.group_id,
                    "template_id": record.template_id,
                    "effective_template_id": effective_template_id,
                    "peer_id": record.peer_id,
                    "peer_guid": record.peer_guid,
                    "hostname": record.hostname,
                    "aliases": record.aliases,
                    "enrolled": record.enrolled,
                    "pending_approval": pending_shared || !pending_peer_ids.is_empty(),
                    "pending_shared": pending_shared,
                    "pending_peer_ids": pending_peer_ids,
                })
            })
            .collect::<Vec<_>>();

        Ok(json!({
            "revision": revision.to_string(),
            "default_template_id": default_template,
            "devices": devices,
        }))
    }

    pub async fn status(&self, guid: &str) -> Result<Value, PolicyError> {
        if !valid_device_guid(guid) {
            return Err(bad("Invalid device GUID"));
        }
        let mut tx = self.db.pool.begin().await?;
        let revision = current_revision(&mut tx).await?;
        let group_id = device_group(&mut tx, guid).await?;
        let template_id = device_template(&mut tx, guid).await?;
        let effective_template_id = match &template_id {
            Some(id) => Some(id.clone()),
            None => default_template_id(&mut tx).await?,
        };
        let registrations = Self::registration_status(&mut tx, guid).await?;
        let recovery_requests = Self::recovery_status(&mut tx, guid).await?;
        let host_verification = Self::verification_status(&mut tx, guid).await?;
        let managed_password = Self::managed_password_status(&mut tx, guid).await?;
        let bootstrap_requests = sqlx::query(
            "SELECT b.request_id, b.fingerprint, b.platform, b.approved, b.expires_at,
                    b.request_id GLOB 'host-v1:*' OR EXISTS(SELECT 1 FROM policy_bootstrap_candidate c WHERE c.request_id = b.request_id) AS requires_peer,
                    CASE WHEN b.request_id GLOB 'host-v1:*' THEN p.id END AS verified_peer_id
             FROM policy_bootstrap b LEFT JOIN peer p ON p.guid = b.peer_guid
             WHERE b.device_guid = ?1 AND b.enrollment_id IS NULL AND b.expires_at > unixepoch()
             UNION ALL
             SELECT c.request_id, c.fingerprint, c.platform, 0, c.expires_at, 1, NULL
             FROM policy_bootstrap_candidate c
             WHERE c.device_guid = ?1 AND c.expires_at > unixepoch()
               AND NOT EXISTS(SELECT 1 FROM policy_bootstrap b WHERE b.request_id = c.request_id)
             ORDER BY fingerprint, platform",
        )
        .bind(guid)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .map(|row| {
            let mut request = json!({
                "request_id": row.get::<String, _>("request_id"),
                "fingerprint": row.get::<String, _>("fingerprint"),
                "platform": row.get::<String, _>("platform"),
                "approved": row.get::<bool, _>("approved"),
                "requires_peer": row.get::<bool, _>("requires_peer"),
                "expires_at": row.get::<i64, _>("expires_at"),
            });
            if let Some(id) = row.get::<Option<&str>, _>("verified_peer_id") {
                request["verified_peer_id"] = json!(id);
                if row.get::<&str, _>("request_id").starts_with("host-v1:fleet:") {
                    request["managed_password_requested"] = json!(true);
                }
            }
            request
        })
        .collect::<Vec<_>>();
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
                    let resolved = resolve(
                        &mut tx,
                        &scope,
                        effective_template_id.as_deref(),
                        group_id.as_deref(),
                    )
                    .await?;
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
            let pending_restart = if revoked.is_none() {
                Self::pending_restart_nonce(
                    &mut tx,
                    guid,
                    effective_template_id.as_deref(),
                    group_id.as_deref(),
                    applied,
                )
                .await?
                .is_some()
            } else {
                false
            };
            Some(
                json!({ "fingerprint": sha256_hex(row.get::<&[u8], _>("public_key")),
                "authority": row.get::<&str, _>("authority"), "platform": row.get::<&str, _>("platform"), "unsupported": unsupported, "disposition": if revoked.is_some() { "revoked" } else { "active" },
                "status": delivery, "target_revision": target.to_string(),
                "delivered_revision": delivered.map(|n| n.to_string()),
                "applied_revision": applied.map(|n| n.to_string()), "last_sync_at": row.get::<Option<i64>, _>("last_sync_at"),
                "pending_restart": pending_restart, "effective_report": effective_report }),
            )
        } else {
            None
        };
        tx.commit().await?;
        Ok(
            json!({ "revision": revision.to_string(), "group_id": group_id,
            "template_id": template_id, "effective_template_id": effective_template_id,
            "registrations": registrations, "recovery_requests": recovery_requests,
            "host_verification": host_verification,
            "bootstrap_requests": bootstrap_requests, "managed_password": managed_password,
            "ticket_pending": ticket_pending, "enrollment": enrollment }),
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

pub(super) async fn remember_device(
    conn: &mut SqliteConnection,
    guid: &str,
) -> Result<(), PolicyError> {
    sqlx::query("INSERT OR IGNORE INTO policy_device (guid) VALUES (?)")
        .bind(guid)
        .execute(conn)
        .await?;
    Ok(())
}
