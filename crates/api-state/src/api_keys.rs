//! Programmatic API key storage, scope checks, and verification (`tcdk_...`).

use crate::{bearer::AuthenticatedUserInfo, state::ApiState};
use sha2::{Digest, Sha256};
use sqlx::Row;
use std::collections::BTreeSet;
use std::time::{SystemTime, UNIX_EPOCH};
use utils::{
    guid_into_uuid, uuid_into_guid, ApiKeyCreateRequest, ApiKeyCreateResponse, ApiKeyItem,
    ApiKeysResponse, Token, UserRole, API_KEY_PREFIX,
};
use uuid::Uuid;

pub const ALL_API_KEY_SCOPES: &[&str] = &[
    "dashboard:read",
    "peers:read",
    "peers:write",
    "users:read",
    "users:write",
    "groups:read",
    "groups:write",
    "ab:read",
    "ab:write",
    "audit:read",
    "audit:write",
    "policy:read",
    "policy:write",
    "tenants:read",
    "tenants:write",
];

pub fn allowed_scopes_for_role(role: UserRole) -> Vec<String> {
    let list: &[&str] = match role {
        UserRole::SystemAdmin => ALL_API_KEY_SCOPES,
        UserRole::TenantAdmin => &[
            "dashboard:read",
            "peers:read",
            "peers:write",
            "users:read",
            "users:write",
            "groups:read",
            "groups:write",
            "ab:read",
            "ab:write",
            "audit:read",
            "audit:write",
            "policy:read",
            "policy:write",
        ],
        UserRole::Member => &[
            "dashboard:read",
            "peers:read",
            "users:read",
            "ab:read",
            "ab:write",
            "audit:read",
        ],
        UserRole::External => &["dashboard:read", "peers:read", "ab:read", "audit:read"],
    };
    list.iter().map(|s| (*s).to_string()).collect()
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn hash_secret(secret: &str) -> Vec<u8> {
    Sha256::digest(secret.as_bytes()).to_vec()
}

fn row_to_api_key_item(row: &sqlx::sqlite::SqliteRow, now: i64) -> Option<ApiKeyItem> {
    let id_bytes: Vec<u8> = row.try_get("id").ok()?;
    let user_bytes: Vec<u8> = row.try_get("user_guid").ok()?;
    let team_bytes: Vec<u8> = row.try_get("team_guid").ok()?;
    let scopes_raw: String = row.try_get("scopes").ok()?;
    let scopes: Vec<String> = serde_json::from_str(&scopes_raw).unwrap_or_default();
    let expires_at: Option<i64> = row.try_get("expires_at").ok().flatten();
    let revoked_at: Option<i64> = row.try_get("revoked_at").ok().flatten();
    let user_active: bool = row.try_get::<i64, _>("user_status").unwrap_or(0) == 1;
    let expired = expires_at.map(|ts| ts <= now).unwrap_or(false);
    let active = user_active && revoked_at.is_none() && !expired;
    Some(ApiKeyItem {
        id: guid_into_uuid(id_bytes)?,
        user_guid: guid_into_uuid(user_bytes)?,
        user_name: row.try_get("user_name").unwrap_or_default(),
        team_guid: guid_into_uuid(team_bytes)?,
        team_name: row.try_get("team_name").unwrap_or_default(),
        name: row.try_get("name").unwrap_or_default(),
        prefix: row.try_get("prefix").unwrap_or_default(),
        scopes,
        expires_at,
        last_used_at: row.try_get("last_used_at").ok().flatten(),
        created_at: row.try_get("created_at").unwrap_or(0),
        revoked_at,
        active,
    })
}

impl ApiState {
    pub async fn authenticate_api_key(&self, secret: &str) -> Option<AuthenticatedUserInfo> {
        let digest = hash_secret(secret);
        let now = now_unix();
        let row = sqlx::query(
            "SELECT k.id, k.user_guid, k.team_guid, k.scopes, k.expires_at, k.revoked_at,
                    u.name, u.status, u.role, u.grp, u.team
             FROM api_key k
             JOIN user u ON u.guid = k.user_guid
             WHERE k.key_hash = ?",
        )
        .bind(&digest)
        .fetch_optional(&self.db.pool)
        .await
        .ok()??;

        let revoked_at: Option<i64> = row.try_get("revoked_at").ok().flatten();
        let expires_at: Option<i64> = row.try_get("expires_at").ok().flatten();
        let user_status: i64 = row.try_get("status").ok()?;
        if revoked_at.is_some() || user_status != 1 {
            return None;
        }
        if let Some(exp) = expires_at {
            if exp <= now {
                return None;
            }
        }

        let key_team: Vec<u8> = row.try_get("team_guid").ok()?;
        let user_team: Vec<u8> = row.try_get("team").ok()?;
        if key_team != user_team {
            return None;
        }

        let role_raw: i64 = row.try_get("role").ok()?;
        let role = UserRole::from_i64(role_raw)?;
        let allowed: BTreeSet<String> = allowed_scopes_for_role(role).into_iter().collect();
        let scopes_raw: String = row.try_get("scopes").ok()?;
        let parsed_scopes: Vec<String> = serde_json::from_str(&scopes_raw).ok()?;
        // Intersect with currently allowed role scopes so a role change never expands access.
        let effective_scopes: Vec<String> = parsed_scopes
            .into_iter()
            .filter(|s| allowed.contains(s))
            .collect();

        let key_id: Vec<u8> = row.try_get("id").ok()?;
        let user_id: Vec<u8> = row.try_get("user_guid").ok()?;
        let group_id: Vec<u8> = row.try_get("grp").ok()?;
        let username: String = row.try_get("name").ok()?;

        let _ = sqlx::query("UPDATE api_key SET last_used_at = ? WHERE id = ?")
            .bind(now)
            .bind(&key_id)
            .execute(&self.db.pool)
            .await;

        Some(AuthenticatedUserInfo {
            user_id,
            username,
            admin: role.is_system_admin(),
            role,
            team_id: user_team,
            group_id,
            // Sentinel token never matches an interactive api_session row.
            access_token: Token::new_random(),
            api_key_id: Some(key_id),
            scopes: Some(effective_scopes),
        })
    }

    pub async fn list_api_keys(
        &self,
        principal: &AuthenticatedUserInfo,
        admin_view: bool,
    ) -> Result<ApiKeysResponse, String> {
        let now = now_unix();
        let rows = if admin_view && principal.is_system_admin() {
            sqlx::query(
                "SELECT k.id, k.user_guid, k.team_guid, k.name, k.prefix, k.scopes,
                        k.expires_at, k.last_used_at, k.created_at, k.revoked_at,
                        u.name AS user_name, u.status AS user_status, t.name AS team_name
                 FROM api_key k
                 JOIN user u ON u.guid = k.user_guid
                 JOIN team t ON t.guid = k.team_guid
                 ORDER BY k.created_at DESC",
            )
            .fetch_all(&self.db.pool)
            .await
        } else if admin_view && principal.is_tenant_admin() {
            sqlx::query(
                "SELECT k.id, k.user_guid, k.team_guid, k.name, k.prefix, k.scopes,
                        k.expires_at, k.last_used_at, k.created_at, k.revoked_at,
                        u.name AS user_name, u.status AS user_status, t.name AS team_name
                 FROM api_key k
                 JOIN user u ON u.guid = k.user_guid
                 JOIN team t ON t.guid = k.team_guid
                 WHERE k.team_guid = ?
                 ORDER BY k.created_at DESC",
            )
            .bind(&principal.team_id)
            .fetch_all(&self.db.pool)
            .await
        } else {
            sqlx::query(
                "SELECT k.id, k.user_guid, k.team_guid, k.name, k.prefix, k.scopes,
                        k.expires_at, k.last_used_at, k.created_at, k.revoked_at,
                        u.name AS user_name, u.status AS user_status, t.name AS team_name
                 FROM api_key k
                 JOIN user u ON u.guid = k.user_guid
                 JOIN team t ON t.guid = k.team_guid
                 WHERE k.user_guid = ?
                 ORDER BY k.created_at DESC",
            )
            .bind(&principal.user_id)
            .fetch_all(&self.db.pool)
            .await
        }
        .map_err(|err| {
            log::error!("Failed to list api_keys: {err}");
            "Failed to load API keys.".to_string()
        })?;

        let data = rows
            .iter()
            .filter_map(|r| row_to_api_key_item(r, now))
            .collect();
        Ok(ApiKeysResponse {
            data,
            available_scopes: allowed_scopes_for_role(principal.role),
        })
    }

    pub async fn create_api_key(
        &self,
        principal: &AuthenticatedUserInfo,
        req: &ApiKeyCreateRequest,
        admin_mode: bool,
    ) -> Result<ApiKeyCreateResponse, (u16, String)> {
        if !principal.is_interactive() {
            return Err((
                403,
                "API keys can only be created from an interactive session.".to_string(),
            ));
        }
        let name = req.name.trim();
        if name.is_empty() || name.chars().count() > 100 {
            return Err((
                400,
                "API key name must be between 1 and 100 characters.".to_string(),
            ));
        }

        let target_user_guid = if admin_mode {
            if let Some(target_uuid) = req.user_guid.as_deref().filter(|s| !s.trim().is_empty()) {
                uuid_into_guid(target_uuid)
                    .ok_or_else(|| (400, "Invalid target user GUID.".to_string()))?
            } else {
                principal.user_id.clone()
            }
        } else {
            principal.user_id.clone()
        };

        let target_row = sqlx::query(
            "SELECT u.guid, u.name, u.status, u.role, u.team, t.name AS team_name
             FROM user u JOIN team t ON t.guid = u.team
             WHERE u.guid = ?",
        )
        .bind(&target_user_guid)
        .fetch_optional(&self.db.pool)
        .await
        .map_err(|err| {
            log::error!("Failed to query target user for API key: {err}");
            (500, "Internal database error.".to_string())
        })?
        .ok_or_else(|| (404, "Target user not found.".to_string()))?;

        let target_status: i64 = target_row.try_get("status").unwrap_or(0);
        if target_status != 1 {
            return Err((
                400,
                "Cannot create an API key for a disabled user.".to_string(),
            ));
        }
        let target_team: Vec<u8> = target_row.try_get("team").unwrap_or_default();
        let target_role_raw: i64 = target_row.try_get("role").unwrap_or(0);
        let target_role = UserRole::from_i64(target_role_raw)
            .ok_or_else(|| (400, "Invalid target user role.".to_string()))?;

        if target_user_guid != principal.user_id {
            if principal.is_tenant_admin() {
                if target_team != principal.team_id || target_role.is_system_admin() {
                    return Err((
                        403,
                        "Cannot issue API keys outside your tenant.".to_string(),
                    ));
                }
            } else if !principal.is_system_admin() {
                return Err((403, "Forbidden.".to_string()));
            }
        }

        if req.scopes.is_empty() {
            return Err((400, "Select at least one API key scope.".to_string()));
        }
        let allowed: BTreeSet<String> = allowed_scopes_for_role(target_role).into_iter().collect();
        let mut clean_scopes = BTreeSet::new();
        for scope in &req.scopes {
            let trimmed = scope.trim();
            if !allowed.contains(trimmed) {
                return Err((
                    400,
                    format!("Scope '{trimmed}' is invalid or exceeds account permissions."),
                ));
            }
            clean_scopes.insert(trimmed.to_string());
        }
        let scopes_vec: Vec<String> = clean_scopes.into_iter().collect();

        let now = now_unix();
        let expires_at = if let Some(ts) = req.expires_at {
            if ts <= now {
                return Err((
                    400,
                    "Expiration timestamp must be in the future.".to_string(),
                ));
            }
            Some(ts)
        } else if let Some(days) = req.expires_in_days {
            if !(1..=3650).contains(&days) {
                return Err((
                    400,
                    "Expiration days must be between 1 and 3650.".to_string(),
                ));
            }
            Some(now + days * 86_400)
        } else {
            None
        };

        let secret = format!("{API_KEY_PREFIX}{}", Token::new_random().to_base64());
        let prefix = secret.chars().take(12).collect::<String>();
        let key_hash = hash_secret(&secret);
        let key_id = Uuid::new_v4().as_bytes().to_vec();
        let scopes_json = serde_json::to_string(&scopes_vec).unwrap_or_else(|_| "[]".to_string());

        sqlx::query(
            "INSERT INTO api_key (id, user_guid, team_guid, name, prefix, key_hash, scopes, expires_at, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&key_id)
        .bind(&target_user_guid)
        .bind(&target_team)
        .bind(name)
        .bind(&prefix)
        .bind(&key_hash)
        .bind(&scopes_json)
        .bind(expires_at)
        .bind(now)
        .execute(&self.db.pool)
        .await
        .map_err(|err| {
            log::error!("Failed to insert api_key: {err}");
            (500, "Failed to create API key.".to_string())
        })?;

        let key_item = ApiKeyItem {
            id: guid_into_uuid(key_id).unwrap_or_default(),
            user_guid: guid_into_uuid(target_user_guid).unwrap_or_default(),
            user_name: target_row.try_get("name").unwrap_or_default(),
            team_guid: guid_into_uuid(target_team).unwrap_or_default(),
            team_name: target_row.try_get("team_name").unwrap_or_default(),
            name: name.to_string(),
            prefix,
            scopes: scopes_vec,
            expires_at,
            last_used_at: None,
            created_at: now,
            revoked_at: None,
            active: true,
        };

        Ok(ApiKeyCreateResponse {
            key: key_item,
            secret,
        })
    }

    pub async fn revoke_api_key(
        &self,
        principal: &AuthenticatedUserInfo,
        key_uuid: &str,
        admin_mode: bool,
    ) -> Result<bool, (u16, String)> {
        if !principal.is_interactive() {
            return Err((
                403,
                "API keys can only be revoked from an interactive session.".to_string(),
            ));
        }
        let Some(key_id) = uuid_into_guid(key_uuid) else {
            return Err((400, "Invalid API key ID.".to_string()));
        };
        let now = now_unix();
        let res = if admin_mode && principal.is_system_admin() {
            sqlx::query("UPDATE api_key SET revoked_at = coalesce(revoked_at, ?) WHERE id = ?")
                .bind(now)
                .bind(&key_id)
                .execute(&self.db.pool)
                .await
        } else if admin_mode && principal.is_tenant_admin() {
            sqlx::query(
                "UPDATE api_key SET revoked_at = coalesce(revoked_at, ?)
                 WHERE id = ? AND team_guid = ?",
            )
            .bind(now)
            .bind(&key_id)
            .bind(&principal.team_id)
            .execute(&self.db.pool)
            .await
        } else {
            sqlx::query(
                "UPDATE api_key SET revoked_at = coalesce(revoked_at, ?)
                 WHERE id = ? AND user_guid = ?",
            )
            .bind(now)
            .bind(&key_id)
            .bind(&principal.user_id)
            .execute(&self.db.pool)
            .await
        }
        .map_err(|err| {
            log::error!("Failed to revoke api_key: {err}");
            (500, "Failed to revoke API key.".to_string())
        })?;
        Ok(res.rows_affected() > 0)
    }
}
