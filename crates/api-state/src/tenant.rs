//! Multi-tenant (`team`) CRUD, explicit peer grants, real online-status computation,
//! and role-scoped visibility queries across the 4-tier workspace model.

use crate::{bearer::AuthenticatedUserInfo, state::ApiState};
use base64::prelude::{Engine as _, BASE64_STANDARD};
use chrono::{NaiveDateTime, Utc};
use sqlx::Row;
use std::collections::{BTreeSet, HashMap};
use utils::{
    guid_into_uuid, uuid_into_guid, Group, Peer, PeerGrantCreateRequest, PeerGrantItem, PeerInfo,
    TenantCreateRequest, TenantItem, TenantUpdateRequest, UserListResponse, UserRole,
};
use uuid::Uuid;

/// Bootstrap `Default` tenant GUID from `db.sql`.
pub const DEFAULT_TEAM_GUID_BYTES: [u8; 16] = [
    0x01, 0x8f, 0x25, 0x56, 0x22, 0xf7, 0x77, 0x78, 0xa0, 0x06, 0x70, 0x2c, 0xa5, 0xc2, 0x37, 0x14,
];

/// Peers with a heartbeat (`last_online`) within this many seconds of UTC now are considered online.
pub const PEER_ONLINE_WINDOW_SECS: i64 = 300;

/// Compute real online status from SQLite UTC timestamp (`YYYY-MM-DD HH:MM:SS`).
/// Sentinel values (`2011-11-16 11:55:19`), invalid strings, and future timestamps are offline.
pub fn is_peer_online(last_online: &str, now_utc: i64) -> bool {
    let trimmed = last_online.trim();
    if trimmed.is_empty() || trimmed.starts_with("2011-11-16") || trimmed.starts_with("1901-") {
        return false;
    }
    let parsed = NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S")
        .or_else(|_| NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S%.f"))
        .or_else(|_| NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%dT%H:%M:%S"))
        .or_else(|_| chrono::DateTime::parse_from_rfc3339(trimmed).map(|dt| dt.naive_utc()));
    let Ok(dt) = parsed else {
        return false;
    };
    let ts = dt.and_utc().timestamp();
    let delta = now_utc - ts;
    (0..=PEER_ONLINE_WINDOW_SECS).contains(&delta)
}

pub fn capabilities_for_role(role: UserRole) -> Vec<String> {
    let caps: &[&str] = match role {
        UserRole::SystemAdmin => &[
            "dashboard",
            "devices",
            "users",
            "groups",
            "tenants",
            "addressBooks",
            "connections",
            "policy",
            "apiKeys",
            "backup",
            "settings",
        ],
        UserRole::TenantAdmin => &[
            "dashboard",
            "devices",
            "users",
            "groups",
            "addressBooks",
            "connections",
            "policy",
            "apiKeys",
        ],
        UserRole::Member => &[
            "dashboard",
            "devices",
            "addressBooks",
            "connections",
            "apiKeys",
        ],
        UserRole::External => &[
            "dashboard",
            "devices",
            "addressBooks",
            "connections",
            "apiKeys",
        ],
    };
    caps.iter().map(|s| (*s).to_string()).collect()
}

// Only a bound host can identify one peer among several sharing a device UUID.
pub(crate) type UnissuedPassword = (String, Option<Vec<u8>>, Option<Vec<u8>>);
pub(crate) const UNISSUED_PASSWORDS: &str = "
    SELECT e.device_guid, h.peer_guid, d.team_guid
    FROM policy_enrollment e
    JOIN policy_device d ON d.guid = e.device_guid
    LEFT JOIN policy_enrollment_host h ON h.enrollment_id = e.id
    LEFT JOIN peer p ON p.guid = h.peer_guid
    LEFT JOIN policy_device_password w ON w.enrollment_id = e.id
    WHERE (?1 IS NULL OR e.device_guid = ?1)
      AND e.revoked_revision IS NULL AND w.expires_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM policy_password_pins WHERE enrollment_id = e.id)
      AND ((h.peer_guid IS NULL AND w.peer_guid IS NULL)
           OR (p.status = 1 AND p.id = h.peer_id COLLATE BINARY
               AND p.pk = h.peer_pk AND p.uuid = h.device_uuid AND p.team_guid IS h.peer_team
               AND (d.team_guid IS NULL OR d.team_guid = p.team_guid)))";

type EnrollmentHosts = HashMap<Vec<u8>, (Option<Vec<u8>>, Option<Vec<u8>>)>;

fn row_to_peer(
    row: &sqlx::sqlite::SqliteRow,
    now_utc: i64,
    hosts: Option<&EnrollmentHosts>,
) -> Option<Peer> {
    let guid_bytes: Vec<u8> = row.try_get("guid").ok()?;
    let id: String = row.try_get("id").ok()?;
    let status: i32 = row.try_get("status").unwrap_or(1);
    let last_online: String = row.try_get("last_online").unwrap_or_default();
    let info_raw: String = row.try_get("info").unwrap_or_else(|_| "{}".to_string());
    let mut info: PeerInfo = serde_json::from_str(&info_raw).unwrap_or_default();
    if let Some(ip) = info.ip.as_deref() {
        info.ip = Some(utils::normalize_ip(ip));
    }
    let team_guid = row
        .try_get::<Option<Vec<u8>>, _>("team_guid")
        .ok()
        .flatten()
        .and_then(guid_into_uuid);
    let team_name = row.try_get::<Option<String>, _>("team_name").ok().flatten();
    let mut managed_password_status = row
        .try_get::<Option<String>, _>("managed_password_status")
        .ok()
        .flatten();
    if managed_password_status.is_none() && status == 1 {
        if let Some((peer, team)) =
            hosts.and_then(|hosts| hosts.get(row.try_get::<&[u8], _>("uuid").ok()?))
        {
            if let Some(peer) = peer {
                if peer == &guid_bytes {
                    managed_password_status = Some("not_issued".to_string());
                }
            } else if row.get::<i64, _>("uuid_count") == 1
                && (team.is_none() || *team == row.get::<Option<Vec<u8>>, _>("team_guid"))
            {
                managed_password_status = Some("unbound".to_string());
            }
        }
    }
    let online = is_peer_online(&last_online, now_utc);
    Some(Peer {
        guid: guid_into_uuid(guid_bytes)?,
        id,
        status,
        online,
        strategy_name: String::new(),
        last_online,
        info,
        team_guid,
        team_name,
        managed_password_status,
    })
}

impl ApiState {
    pub async fn list_tenants(&self) -> Result<Vec<TenantItem>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT t.guid, t.name, t.email, t.note, t.created_at, t.updated_at,
                    (SELECT COUNT(*) FROM user u WHERE u.team = t.guid) AS user_count,
                    (SELECT COUNT(*) FROM peer p WHERE p.team_guid = t.guid) AS device_count,
                    (SELECT COUNT(*) FROM grp g WHERE g.team = t.guid) AS group_count
             FROM team t
             ORDER BY CASE WHEN t.guid = ? THEN 0 ELSE 1 END, t.name COLLATE NOCASE",
        )
        .bind(&DEFAULT_TEAM_GUID_BYTES[..])
        .fetch_all(&self.db.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let guid_bytes: Vec<u8> = row.try_get("guid")?;
            let is_default = guid_bytes.as_slice() == DEFAULT_TEAM_GUID_BYTES;
            let Some(guid) = guid_into_uuid(guid_bytes) else {
                continue;
            };
            out.push(TenantItem {
                guid,
                name: row.try_get("name")?,
                email: row.try_get("email").unwrap_or_default(),
                note: row.try_get("note").ok().flatten(),
                created_at: row.try_get("created_at").unwrap_or_default(),
                updated_at: row.try_get("updated_at").unwrap_or_default(),
                user_count: row.try_get("user_count").unwrap_or(0),
                device_count: row.try_get("device_count").unwrap_or(0),
                group_count: row.try_get("group_count").unwrap_or(0),
                is_default,
            });
        }
        Ok(out)
    }

    pub async fn create_tenant(
        &self,
        req: &TenantCreateRequest,
    ) -> Result<TenantItem, (u16, String)> {
        let name = req.name.trim();
        if name.is_empty() || name.chars().count() > 100 {
            return Err((
                400,
                "Tenant name must be between 1 and 100 characters.".to_string(),
            ));
        }
        let email = req.email.trim();
        let note = req.note.as_deref().map(str::trim).filter(|s| !s.is_empty());

        let mut tx = self
            .db
            .pool
            .begin()
            .await
            .map_err(|_| (500, "Internal database error.".to_string()))?;

        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM team WHERE name = ? COLLATE NOCASE)")
                .bind(name)
                .fetch_one(&mut *tx)
                .await
                .unwrap_or(false);
        if exists {
            return Err((409, format!("Tenant '{name}' already exists.")));
        }

        let team_guid = Uuid::new_v4().as_bytes().to_vec();
        let default_grp_guid = Uuid::new_v4().as_bytes().to_vec();

        sqlx::query("INSERT INTO team (guid, name, email, note, info) VALUES (?, ?, ?, ?, '{}')")
            .bind(&team_guid)
            .bind(name)
            .bind(email)
            .bind(note)
            .execute(&mut *tx)
            .await
            .map_err(|err| {
                log::error!("Failed to insert tenant: {err}");
                (500, "Failed to create tenant.".to_string())
            })?;

        sqlx::query(
            "INSERT INTO grp (guid, team, name, note, info) VALUES (?, ?, 'Default', 'Default tenant group', '{}')",
        )
        .bind(&default_grp_guid)
        .bind(&team_guid)
        .execute(&mut *tx)
        .await
        .map_err(|err| {
            log::error!("Failed to create default group for tenant: {err}");
            (500, "Failed to initialize tenant default group.".to_string())
        })?;

        tx.commit()
            .await
            .map_err(|_| (500, "Internal database error.".to_string()))?;

        let guid = guid_into_uuid(team_guid).unwrap_or_default();
        Ok(TenantItem {
            guid,
            name: name.to_string(),
            email: email.to_string(),
            note: note.map(str::to_string),
            created_at: Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            updated_at: Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            user_count: 0,
            device_count: 0,
            group_count: 1,
            is_default: false,
        })
    }

    pub async fn update_tenant(
        &self,
        guid_str: &str,
        req: &TenantUpdateRequest,
    ) -> Result<TenantItem, (u16, String)> {
        let Some(team_guid) = uuid_into_guid(guid_str) else {
            return Err((400, "Invalid tenant GUID.".to_string()));
        };
        let mut tx = self
            .db
            .pool
            .begin()
            .await
            .map_err(|_| (500, "Internal database error.".to_string()))?;

        let existing = sqlx::query("SELECT name, email, note, created_at FROM team WHERE guid = ?")
            .bind(&team_guid)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|_| (500, "Internal database error.".to_string()))?
            .ok_or_else(|| (404, "Tenant not found.".to_string()))?;

        let current_name: String = existing.try_get("name").unwrap_or_default();
        let current_email: String = existing.try_get("email").unwrap_or_default();
        let current_note: Option<String> = existing.try_get("note").ok().flatten();
        let created_at: String = existing.try_get("created_at").unwrap_or_default();

        let new_name = match &req.name {
            Some(n) => {
                let trimmed = n.trim();
                if trimmed.is_empty() || trimmed.chars().count() > 100 {
                    return Err((
                        400,
                        "Tenant name must be between 1 and 100 characters.".to_string(),
                    ));
                }
                if team_guid.as_slice() == DEFAULT_TEAM_GUID_BYTES && trimmed != current_name {
                    return Err((
                        400,
                        "Cannot rename the bootstrap Default tenant.".to_string(),
                    ));
                }
                trimmed.to_string()
            }
            None => current_name,
        };
        let new_email = req
            .email
            .as_deref()
            .map(|e| e.trim().to_string())
            .unwrap_or(current_email);
        let new_note = match &req.note {
            Some(n) => {
                let trimmed = n.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            None => current_note,
        };

        let conflict: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM team WHERE name = ? COLLATE NOCASE AND guid <> ?)",
        )
        .bind(&new_name)
        .bind(&team_guid)
        .fetch_one(&mut *tx)
        .await
        .unwrap_or(false);
        if conflict {
            return Err((409, format!("Tenant '{new_name}' already exists.")));
        }

        sqlx::query(
            "UPDATE team SET name = ?, email = ?, note = ?, updated_at = current_timestamp WHERE guid = ?",
        )
        .bind(&new_name)
        .bind(&new_email)
        .bind(&new_note)
        .bind(&team_guid)
        .execute(&mut *tx)
        .await
        .map_err(|err| {
            log::error!("Failed to update tenant: {err}");
            (500, "Failed to update tenant.".to_string())
        })?;

        let user_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM user WHERE team = ?")
            .bind(&team_guid)
            .fetch_one(&mut *tx)
            .await
            .unwrap_or(0);
        let device_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM peer WHERE team_guid = ?")
            .bind(&team_guid)
            .fetch_one(&mut *tx)
            .await
            .unwrap_or(0);
        let group_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM grp WHERE team = ?")
            .bind(&team_guid)
            .fetch_one(&mut *tx)
            .await
            .unwrap_or(0);

        tx.commit()
            .await
            .map_err(|_| (500, "Internal database error.".to_string()))?;

        Ok(TenantItem {
            guid: guid_str.to_string(),
            name: new_name,
            email: new_email,
            note: new_note,
            created_at,
            updated_at: Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            user_count,
            device_count,
            group_count,
            is_default: team_guid.as_slice() == DEFAULT_TEAM_GUID_BYTES,
        })
    }

    pub async fn delete_tenant(&self, guid_str: &str) -> Result<(), (u16, String)> {
        let Some(team_guid) = uuid_into_guid(guid_str) else {
            return Err((400, "Invalid tenant GUID.".to_string()));
        };
        if team_guid.as_slice() == DEFAULT_TEAM_GUID_BYTES {
            return Err((
                409,
                "Cannot delete the bootstrap Default tenant.".to_string(),
            ));
        }
        let mut tx = self
            .db
            .pool
            .begin()
            .await
            .map_err(|_| (500, "Internal database error.".to_string()))?;

        let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM team WHERE guid = ?)")
            .bind(&team_guid)
            .fetch_one(&mut *tx)
            .await
            .unwrap_or(false);
        if !exists {
            return Err((404, "Tenant not found.".to_string()));
        }

        let refs: i64 = sqlx::query_scalar(
            "SELECT
                (SELECT COUNT(*) FROM user WHERE team = ?) +
                (SELECT COUNT(*) FROM peer WHERE team_guid = ?) +
                (SELECT COUNT(*) FROM ab WHERE team_guid = ?) +
                (SELECT COUNT(*) FROM api_key WHERE team_guid = ?) +
                (SELECT COUNT(*) FROM policy_device WHERE team_guid = ?) +
                (SELECT COUNT(*) FROM policy_group WHERE team_guid = ?) +
                (SELECT COUNT(*) FROM policy_template WHERE team_guid = ?)",
        )
        .bind(&team_guid)
        .bind(&team_guid)
        .bind(&team_guid)
        .bind(&team_guid)
        .bind(&team_guid)
        .bind(&team_guid)
        .bind(&team_guid)
        .fetch_one(&mut *tx)
        .await
        .unwrap_or(1);

        if refs > 0 {
            return Err((
                409,
                "Cannot delete tenant while users, devices, address books, API keys, or policies belong to it."
                    .to_string(),
            ));
        }

        sqlx::query("DELETE FROM grp_access WHERE src IN (SELECT guid FROM grp WHERE team = ?) OR dst IN (SELECT guid FROM grp WHERE team = ?)")
            .bind(&team_guid)
            .bind(&team_guid)
            .execute(&mut *tx)
            .await
            .ok();
        sqlx::query("DELETE FROM grp WHERE team = ?")
            .bind(&team_guid)
            .execute(&mut *tx)
            .await
            .map_err(|_| (500, "Failed to clean up tenant groups.".to_string()))?;
        sqlx::query("DELETE FROM team WHERE guid = ?")
            .bind(&team_guid)
            .execute(&mut *tx)
            .await
            .map_err(|_| (500, "Failed to delete tenant.".to_string()))?;

        tx.commit()
            .await
            .map_err(|_| (500, "Internal database error.".to_string()))?;
        Ok(())
    }

    /// Role-scoped peer list with real `online` status.
    pub async fn get_scoped_peers(&self, principal: &AuthenticatedUserInfo) -> Vec<Peer> {
        let now_utc = Utc::now().timestamp();
        let hosts = if principal.role == UserRole::SystemAdmin {
            let rows: Vec<UnissuedPassword> = sqlx::query_as(UNISSUED_PASSWORDS)
                .bind(None::<&str>)
                .fetch_all(&self.db.pool)
                .await
                .unwrap_or_default();
            Some(
                rows.into_iter()
                    .filter_map(|(guid, peer, team)| {
                        Some((BASE64_STANDARD.decode(guid).ok()?, (peer, team)))
                    })
                    .collect::<EnrollmentHosts>(),
            )
        } else {
            None
        };
        let rows = match principal.role {
            UserRole::SystemAdmin => {
                sqlx::query(
                    "SELECT p.guid, p.id, p.uuid, p.status, p.info, p.last_online,
                            count(*) OVER (PARTITION BY p.uuid) AS uuid_count,
                            p.team_guid, t.name AS team_name,
                            CASE
                                WHEN EXISTS (
                                    SELECT 1
                                    FROM policy_device_password w
                                    JOIN policy_enrollment e ON e.id = w.enrollment_id
                                    JOIN policy_device d ON d.guid = e.device_guid
                                    WHERE w.peer_guid = p.guid AND p.status = 1
                                      AND NOT EXISTS (SELECT 1 FROM policy_password_pins WHERE enrollment_id = e.id)
                                      AND p.id = w.peer_id AND p.pk = w.peer_pk
                                      AND p.uuid = w.device_uuid AND p.team_guid IS w.peer_team
                                      AND (w.approved_team IS NULL OR w.approved_team = p.team_guid)
                                      AND (d.team_guid IS NULL OR d.team_guid = p.team_guid)
                                      AND e.revoked_revision IS NULL
                                      AND w.expires_at > unixepoch()
                                ) THEN 'active'
                                WHEN EXISTS (
                                    SELECT 1
                                    FROM policy_device_password w
                                    JOIN policy_enrollment e ON e.id = w.enrollment_id
                                    WHERE w.peer_guid = p.guid AND e.revoked_revision IS NULL
                                      AND w.expires_at IS NOT NULL AND w.expires_at <= unixepoch()
                                ) THEN 'expired'
                                ELSE (SELECT state FROM policy_password_status_v2 v
                                      WHERE v.peer_guid = p.guid)
                            END AS managed_password_status
                     FROM peer p
                     LEFT JOIN team t ON t.guid = p.team_guid
                     ORDER BY p.last_online DESC",
                )
                .fetch_all(&self.db.pool)
                .await
            }
            UserRole::TenantAdmin => {
                sqlx::query(
                    "SELECT p.guid, p.id, p.status, p.info, p.last_online,
                            p.team_guid, t.name AS team_name,
                            CASE
                                WHEN EXISTS (SELECT 1 FROM policy_password_status_v2 v
                                    WHERE v.peer_guid = p.guid AND v.state = 'active'
                                      AND v.approved_team = p.team_guid AND v.approved_team = ?1) THEN 'active'
                                WHEN EXISTS (
                                    SELECT 1
                                    FROM policy_device_password w
                                    JOIN policy_enrollment e ON e.id = w.enrollment_id
                                    JOIN policy_device d ON d.guid = e.device_guid
                                    WHERE w.peer_guid = p.guid AND p.status = 1
                                      AND NOT EXISTS (SELECT 1 FROM policy_password_pins WHERE enrollment_id = e.id)
                                      AND p.id = w.peer_id AND p.pk = w.peer_pk
                                      AND p.uuid = w.device_uuid AND p.team_guid IS w.peer_team
                                      AND w.approved_team = ?1
                                      AND w.approved_team = p.team_guid
                                      AND (d.team_guid IS NULL OR d.team_guid = p.team_guid)
                                      AND e.revoked_revision IS NULL
                                      AND w.expires_at > unixepoch()
                                ) THEN 'active'
                                ELSE NULL
                            END AS managed_password_status
                     FROM peer p
                     LEFT JOIN team t ON t.guid = p.team_guid
                     WHERE p.team_guid = ?
                        OR p.\"user\" IN (SELECT guid FROM user WHERE team = ?)
                     ORDER BY p.last_online DESC",
                )
                .bind(&principal.team_id)
                .bind(&principal.team_id)
                .bind(&principal.team_id)
                .fetch_all(&self.db.pool)
                .await
            }
            UserRole::Member => {
                sqlx::query(
                    "SELECT DISTINCT p.guid, p.id, p.status, p.info, p.last_online,
                            p.team_guid, t.name AS team_name
                     FROM peer p
                     LEFT JOIN team t ON t.guid = p.team_guid
                     WHERE p.\"user\" = ?
                        OR p.\"user\" IN (
                            SELECT u.guid FROM user u
                            WHERE u.team = ?
                              AND (u.grp = ? OR u.grp IN (SELECT dst FROM grp_access WHERE src = ?))
                        )
                        OR p.guid IN (SELECT peer_guid FROM peer_grant WHERE user_guid = ?)
                        OR p.guid IN (
                            SELECT pg.peer_guid FROM peer_grant pg
                            JOIN ab a ON a.guid = pg.ab_guid
                            WHERE a.personal = 0 AND a.team_guid = ?
                              AND (a.owner = ? OR EXISTS (
                                  SELECT 1 FROM ab_rule r
                                  WHERE r.ab = a.guid AND r.rule >= 1
                                    AND (r.\"user\" = ? OR r.grp = ?)
                              ))
                        )
                     ORDER BY p.last_online DESC",
                )
                .bind(&principal.user_id)
                .bind(&principal.team_id)
                .bind(&principal.group_id)
                .bind(&principal.group_id)
                .bind(&principal.user_id)
                .bind(&principal.team_id)
                .bind(&principal.user_id)
                .bind(&principal.user_id)
                .bind(&principal.group_id)
                .fetch_all(&self.db.pool)
                .await
            }
            UserRole::External => {
                // External users are isolated: never inherit group-level peers or Default shared AB.
                sqlx::query(
                    "SELECT DISTINCT p.guid, p.id, p.status, p.info, p.last_online,
                            p.team_guid, t.name AS team_name
                     FROM peer p
                     LEFT JOIN team t ON t.guid = p.team_guid
                     WHERE p.\"user\" = ?
                        OR p.guid IN (SELECT peer_guid FROM peer_grant WHERE user_guid = ?)
                        OR p.guid IN (
                            SELECT pg.peer_guid FROM peer_grant pg
                            JOIN ab a ON a.guid = pg.ab_guid
                            WHERE a.personal = 0 AND a.team_guid = ?
                              AND EXISTS (
                                  SELECT 1 FROM ab_rule r
                                  WHERE r.ab = a.guid AND r.rule >= 1 AND r.\"user\" = ?
                              )
                        )
                     ORDER BY p.last_online DESC",
                )
                .bind(&principal.user_id)
                .bind(&principal.user_id)
                .bind(&principal.team_id)
                .bind(&principal.user_id)
                .fetch_all(&self.db.pool)
                .await
            }
        }
        .unwrap_or_default();

        rows.iter()
            .filter_map(|r| row_to_peer(r, now_utc, hosts.as_ref()))
            .collect()
    }

    pub async fn get_scoped_users(
        &self,
        principal: &AuthenticatedUserInfo,
    ) -> Vec<UserListResponse> {
        let rows = match principal.role {
            UserRole::SystemAdmin => {
                sqlx::query(
                    "SELECT u.guid, u.name, u.email, u.note, u.status, u.role,
                            g.name AS group_name, t.guid AS team_guid, t.name AS team_name
                     FROM user u
                     JOIN grp g ON g.guid = u.grp
                     JOIN team t ON t.guid = u.team
                     ORDER BY u.name COLLATE NOCASE",
                )
                .fetch_all(&self.db.pool)
                .await
            }
            UserRole::TenantAdmin => {
                sqlx::query(
                    "SELECT u.guid, u.name, u.email, u.note, u.status, u.role,
                            g.name AS group_name, t.guid AS team_guid, t.name AS team_name
                     FROM user u
                     JOIN grp g ON g.guid = u.grp
                     JOIN team t ON t.guid = u.team
                     WHERE u.team = ?
                     ORDER BY u.name COLLATE NOCASE",
                )
                .bind(&principal.team_id)
                .fetch_all(&self.db.pool)
                .await
            }
            UserRole::Member => {
                sqlx::query(
                    "SELECT u.guid, u.name, u.email, u.note, u.status, u.role,
                            g.name AS group_name, t.guid AS team_guid, t.name AS team_name
                     FROM user u
                     JOIN grp g ON g.guid = u.grp
                     JOIN team t ON t.guid = u.team
                     WHERE u.team = ? AND u.role <> 3
                       AND (u.grp = ? OR u.grp IN (SELECT dst FROM grp_access WHERE src = ?))
                     ORDER BY u.name COLLATE NOCASE",
                )
                .bind(&principal.team_id)
                .bind(&principal.group_id)
                .bind(&principal.group_id)
                .fetch_all(&self.db.pool)
                .await
            }
            UserRole::External => {
                sqlx::query(
                    "SELECT u.guid, u.name, u.email, u.note, u.status, u.role,
                            g.name AS group_name, t.guid AS team_guid, t.name AS team_name
                     FROM user u
                     JOIN grp g ON g.guid = u.grp
                     JOIN team t ON t.guid = u.team
                     WHERE u.guid = ?",
                )
                .bind(&principal.user_id)
                .fetch_all(&self.db.pool)
                .await
            }
        }
        .unwrap_or_default();

        rows.into_iter()
            .filter_map(|row| {
                let guid_bytes: Vec<u8> = row.try_get("guid").ok()?;
                let team_bytes: Vec<u8> = row.try_get("team_guid").ok()?;
                let role: i32 = row.try_get("role").unwrap_or(0);
                Some(UserListResponse {
                    guid: guid_into_uuid(guid_bytes)?,
                    name: row.try_get("name").unwrap_or_default(),
                    email: row
                        .try_get::<Option<String>, _>("email")
                        .ok()
                        .flatten()
                        .unwrap_or_default(),
                    note: row.try_get("note").ok().flatten(),
                    status: row.try_get("status").unwrap_or(0),
                    group_name: row.try_get("group_name").unwrap_or_default(),
                    is_admin: role == UserRole::SystemAdmin.as_i32(),
                    role,
                    team_guid: guid_into_uuid(team_bytes).unwrap_or_default(),
                    team_name: row.try_get("team_name").unwrap_or_default(),
                })
            })
            .collect()
    }

    pub async fn get_scoped_groups(&self, principal: &AuthenticatedUserInfo) -> Vec<Group> {
        if principal.is_external() {
            return Vec::new();
        }
        let rows = if principal.is_system_admin() {
            sqlx::query(
                "SELECT g.guid, g.name, t.name AS team_name, g.created_at, g.note, g.info
                 FROM grp g JOIN team t ON t.guid = g.team
                 ORDER BY t.name COLLATE NOCASE, g.name COLLATE NOCASE",
            )
            .fetch_all(&self.db.pool)
            .await
        } else if principal.is_tenant_admin() {
            sqlx::query(
                "SELECT g.guid, g.name, t.name AS team_name, g.created_at, g.note, g.info
                 FROM grp g JOIN team t ON t.guid = g.team
                 WHERE g.team = ?
                 ORDER BY g.name COLLATE NOCASE",
            )
            .bind(&principal.team_id)
            .fetch_all(&self.db.pool)
            .await
        } else {
            // Regular members only see their own group and groups reachable via grp_access in their tenant.
            sqlx::query(
                "SELECT g.guid, g.name, t.name AS team_name, g.created_at, g.note, g.info
                 FROM grp g JOIN team t ON t.guid = g.team
                 WHERE g.team = ?
                   AND (g.guid = ? OR g.guid IN (SELECT dst FROM grp_access WHERE src = ?))
                 ORDER BY g.name COLLATE NOCASE",
            )
            .bind(&principal.team_id)
            .bind(&principal.group_id)
            .bind(&principal.group_id)
            .fetch_all(&self.db.pool)
            .await
        }
        .unwrap_or_default();

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let guid_bytes: Vec<u8> = match row.try_get("guid") {
                Ok(v) => v,
                Err(_) => continue,
            };
            let Some(guid) = guid_into_uuid(guid_bytes.clone()) else {
                continue;
            };
            let access_to: Vec<String> = sqlx::query_scalar(
                "SELECT dst.name FROM grp_access a JOIN grp dst ON dst.guid = a.dst WHERE a.src = ?",
            )
            .bind(&guid_bytes)
            .fetch_all(&self.db.pool)
            .await
            .unwrap_or_default();
            let accessed_from: Vec<String> = sqlx::query_scalar(
                "SELECT src.name FROM grp_access a JOIN grp src ON src.guid = a.src WHERE a.dst = ?",
            )
            .bind(&guid_bytes)
            .fetch_all(&self.db.pool)
            .await
            .unwrap_or_default();
            out.push(Group {
                guid,
                name: row.try_get("name").unwrap_or_default(),
                team: row.try_get("team_name").unwrap_or_default(),
                created_at: row.try_get("created_at").unwrap_or_default(),
                access_to,
                accessed_from,
                note: row.try_get("note").ok().flatten(),
                info: row.try_get("info").unwrap_or_else(|_| "{}".to_string()),
            });
        }
        out
    }

    pub async fn list_peer_grants(
        &self,
        principal: &AuthenticatedUserInfo,
        peer_guid_str: &str,
    ) -> Result<Vec<PeerGrantItem>, (u16, String)> {
        let Some(peer_guid) = uuid_into_guid(peer_guid_str) else {
            return Err((400, "Invalid peer GUID.".to_string()));
        };
        let peer_team: Option<Option<Vec<u8>>> =
            sqlx::query_scalar("SELECT team_guid FROM peer WHERE guid = ?")
                .bind(&peer_guid)
                .fetch_optional(&self.db.pool)
                .await
                .map_err(|_| (500, "Internal database error.".to_string()))?;
        let Some(peer_team) = peer_team else {
            return Err((404, "Device not found.".to_string()));
        };
        if !principal.is_system_admin()
            && peer_team.as_deref() != Some(principal.team_id.as_slice())
        {
            return Err((404, "Device not found.".to_string()));
        }

        let rows = sqlx::query(
            "SELECT pg.id, pg.peer_guid, pg.user_guid, u.name AS user_name,
                    pg.ab_guid, a.name AS ab_name, pg.created_at
             FROM peer_grant pg
             LEFT JOIN user u ON u.guid = pg.user_guid
             LEFT JOIN ab a ON a.guid = pg.ab_guid
             WHERE pg.peer_guid = ?
             ORDER BY pg.created_at DESC",
        )
        .bind(&peer_guid)
        .fetch_all(&self.db.pool)
        .await
        .map_err(|_| (500, "Failed to load device grants.".to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let id_bytes: Vec<u8> = row.try_get("id").unwrap_or_default();
            let pg_bytes: Vec<u8> = row.try_get("peer_guid").unwrap_or_default();
            let user_guid = row
                .try_get::<Option<Vec<u8>>, _>("user_guid")
                .ok()
                .flatten()
                .and_then(guid_into_uuid);
            let ab_guid = row
                .try_get::<Option<Vec<u8>>, _>("ab_guid")
                .ok()
                .flatten()
                .and_then(guid_into_uuid);
            out.push(PeerGrantItem {
                id: guid_into_uuid(id_bytes).unwrap_or_default(),
                peer_guid: guid_into_uuid(pg_bytes).unwrap_or_default(),
                user_guid,
                user_name: row.try_get("user_name").ok().flatten(),
                ab_guid,
                ab_name: row.try_get("ab_name").ok().flatten(),
                created_at: row.try_get("created_at").unwrap_or(0),
            });
        }
        Ok(out)
    }

    pub async fn add_peer_grant(
        &self,
        principal: &AuthenticatedUserInfo,
        peer_guid_str: &str,
        req: &PeerGrantCreateRequest,
    ) -> Result<PeerGrantItem, (u16, String)> {
        let Some(peer_guid) = uuid_into_guid(peer_guid_str) else {
            return Err((400, "Invalid peer GUID.".to_string()));
        };
        let has_user = req
            .user_guid
            .as_deref()
            .is_some_and(|s| !s.trim().is_empty());
        let has_ab = req.ab_guid.as_deref().is_some_and(|s| !s.trim().is_empty());
        if has_user == has_ab {
            return Err((
                400,
                "Specify exactly one of user_guid or ab_guid.".to_string(),
            ));
        }

        let peer_team: Option<Option<Vec<u8>>> =
            sqlx::query_scalar("SELECT team_guid FROM peer WHERE guid = ?")
                .bind(&peer_guid)
                .fetch_optional(&self.db.pool)
                .await
                .map_err(|_| (500, "Internal database error.".to_string()))?;
        let Some(peer_team) = peer_team else {
            return Err((404, "Device not found.".to_string()));
        };
        if !principal.is_system_admin()
            && peer_team.as_deref() != Some(principal.team_id.as_slice())
        {
            return Err((404, "Device not found.".to_string()));
        }

        let grant_id = Uuid::new_v4().as_bytes().to_vec();
        let now = Utc::now().timestamp();

        let (user_bytes, user_name, ab_bytes, ab_name) =
            if let Some(u_str) = req.user_guid.as_deref().filter(|s| !s.trim().is_empty()) {
                let Some(u_guid) = uuid_into_guid(u_str) else {
                    return Err((400, "Invalid user_guid.".to_string()));
                };
                let row = sqlx::query("SELECT name, team FROM user WHERE guid = ?")
                    .bind(&u_guid)
                    .fetch_optional(&self.db.pool)
                    .await
                    .map_err(|_| (500, "Internal database error.".to_string()))?
                    .ok_or_else(|| (404, "User not found.".to_string()))?;
                let u_team: Vec<u8> = row.try_get("team").unwrap_or_default();
                if !principal.is_system_admin() && u_team != principal.team_id {
                    return Err((
                        403,
                        "Cannot grant device to a user in another tenant.".to_string(),
                    ));
                }
                let name: String = row.try_get("name").unwrap_or_default();
                (Some(u_guid), Some(name), None, None)
            } else {
                let a_str = req.ab_guid.as_deref().unwrap_or("");
                let Some(a_guid) = uuid_into_guid(a_str) else {
                    return Err((400, "Invalid ab_guid.".to_string()));
                };
                let row = sqlx::query("SELECT name, personal, team_guid FROM ab WHERE guid = ?")
                    .bind(&a_guid)
                    .fetch_optional(&self.db.pool)
                    .await
                    .map_err(|_| (500, "Internal database error.".to_string()))?
                    .ok_or_else(|| (404, "Address book not found.".to_string()))?;
                let personal: i64 = row.try_get("personal").unwrap_or(1);
                if personal != 0 {
                    return Err((
                        400,
                        "Device grants can only target shared address books.".to_string(),
                    ));
                }
                let a_team: Option<Vec<u8>> = row.try_get("team_guid").ok().flatten();
                if !principal.is_system_admin()
                    && a_team.as_deref() != Some(principal.team_id.as_slice())
                {
                    return Err((
                        403,
                        "Cannot grant device to another tenant's address book.".to_string(),
                    ));
                }
                let name: String = row.try_get("name").unwrap_or_default();
                (None, None, Some(a_guid), Some(name))
            };

        sqlx::query(
            "INSERT OR IGNORE INTO peer_grant (id, peer_guid, user_guid, ab_guid, created_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&grant_id)
        .bind(&peer_guid)
        .bind(&user_bytes)
        .bind(&ab_bytes)
        .bind(now)
        .execute(&self.db.pool)
        .await
        .map_err(|err| {
            log::error!("Failed to add peer_grant: {err}");
            (500, "Failed to save device grant.".to_string())
        })?;

        Ok(PeerGrantItem {
            id: guid_into_uuid(grant_id).unwrap_or_default(),
            peer_guid: peer_guid_str.to_string(),
            user_guid: user_bytes.and_then(guid_into_uuid),
            user_name,
            ab_guid: ab_bytes.and_then(guid_into_uuid),
            ab_name,
            created_at: now,
        })
    }

    pub async fn delete_peer_grant(
        &self,
        principal: &AuthenticatedUserInfo,
        peer_guid_str: &str,
        grant_id_str: &str,
    ) -> Result<(), (u16, String)> {
        let Some(peer_guid) = uuid_into_guid(peer_guid_str) else {
            return Err((400, "Invalid peer GUID.".to_string()));
        };
        let Some(grant_id) = uuid_into_guid(grant_id_str) else {
            return Err((400, "Invalid grant ID.".to_string()));
        };
        let peer_team: Option<Option<Vec<u8>>> =
            sqlx::query_scalar("SELECT team_guid FROM peer WHERE guid = ?")
                .bind(&peer_guid)
                .fetch_optional(&self.db.pool)
                .await
                .map_err(|_| (500, "Internal database error.".to_string()))?;
        let Some(peer_team) = peer_team else {
            return Err((404, "Device not found.".to_string()));
        };
        if !principal.is_system_admin()
            && peer_team.as_deref() != Some(principal.team_id.as_slice())
        {
            return Err((404, "Device not found.".to_string()));
        }

        sqlx::query("DELETE FROM peer_grant WHERE id = ? AND peer_guid = ?")
            .bind(&grant_id)
            .bind(&peer_guid)
            .execute(&self.db.pool)
            .await
            .map_err(|_| (500, "Failed to remove device grant.".to_string()))?;
        Ok(())
    }

    /// System admin assigns or transfers a device to a tenant (clearing old grants on transfer).
    pub async fn assign_peer_tenant(
        &self,
        peer_guid_str: &str,
        team_guid_opt: Option<&str>,
    ) -> Result<(), (u16, String)> {
        let Some(peer_guid) = uuid_into_guid(peer_guid_str) else {
            return Err((400, "Invalid peer GUID.".to_string()));
        };
        let team_bytes = match team_guid_opt.filter(|s| !s.trim().is_empty()) {
            Some(t) => {
                let Some(bytes) = uuid_into_guid(t) else {
                    return Err((400, "Invalid team_guid.".to_string()));
                };
                let exists: bool =
                    sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM team WHERE guid = ?)")
                        .bind(&bytes)
                        .fetch_one(&self.db.pool)
                        .await
                        .unwrap_or(false);
                if !exists {
                    return Err((404, "Tenant not found.".to_string()));
                }
                Some(bytes)
            }
            None => None,
        };

        let mut tx = self
            .db
            .pool
            .begin()
            .await
            .map_err(|_| (500, "Internal database error.".to_string()))?;
        let res = sqlx::query("UPDATE peer SET team_guid = ? WHERE guid = ?")
            .bind(&team_bytes)
            .bind(&peer_guid)
            .execute(&mut *tx)
            .await
            .map_err(|_| (500, "Failed to update device tenant.".to_string()))?;
        if res.rows_affected() == 0 {
            return Err((404, "Device not found.".to_string()));
        }
        // Clear existing explicit grants on transfer to prevent cross-tenant leakage.
        sqlx::query("DELETE FROM peer_grant WHERE peer_guid = ?")
            .bind(&peer_guid)
            .execute(&mut *tx)
            .await
            .ok();
        tx.commit()
            .await
            .map_err(|_| (500, "Internal database error.".to_string()))?;
        Ok(())
    }

    /// Helper to check whether a user can view/access a given peer ID.
    pub async fn user_visible_peer_ids(
        &self,
        principal: &AuthenticatedUserInfo,
    ) -> BTreeSet<String> {
        self.get_scoped_peers(principal)
            .await
            .into_iter()
            .map(|p| p.id)
            .collect()
    }

    pub async fn sign_out_everywhere(
        &self,
        actor: &AuthenticatedUserInfo,
        target: Uuid,
    ) -> Result<u64, crate::policy::PolicyError> {
        use crate::{database::Database, policy::PolicyError};

        let guid = target.as_bytes().to_vec();
        let mut tx = self.db.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query(r#"SELECT team, role FROM "user" WHERE guid = ?"#)
            .bind(&guid)
            .fetch_optional(&mut *tx)
            .await?;
        let result = if !actor.is_interactive() || !actor.has_scope("users:write") {
            Err(PolicyError::Forbidden)
        } else if let Some(row) = row {
            let allowed = actor.is_system_admin()
                || (actor.is_tenant_admin()
                    && row.try_get::<Vec<u8>, _>("team")? == actor.team_id
                    && row.try_get::<i32, _>("role")? != UserRole::SystemAdmin.as_i32());
            if allowed {
                Ok(Database::delete_user_sessions_on(&mut *tx, &guid).await?)
            } else {
                Err(PolicyError::Forbidden)
            }
        } else {
            Err(PolicyError::NotFound)
        };
        let outcome = match &result {
            Ok(count) => format!("success affected={count}"),
            Err(PolicyError::NotFound) => "not_found affected=0".into(),
            Err(_) => "forbidden affected=0".into(),
        };
        sqlx::query(
            "INSERT INTO policy_audit (revision, actor, action, target_kind, target_id, outcome)
             VALUES ((SELECT revision FROM policy_authority WHERE id = 1), ?,
                     'sign-out-everywhere', 'user', ?, ?)",
        )
        .bind(&actor.username)
        .bind(target.to_string())
        .bind(outcome)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        result
    }

    /// True if `actor` (SystemAdmin or TenantAdmin) is allowed to manage `target_guid`.
    /// Tenant admins may manage users in their own tenant except System Admins.
    pub async fn can_admin_manage_user(
        &self,
        actor: &AuthenticatedUserInfo,
        target_guid: &[u8],
    ) -> bool {
        if actor.is_system_admin() {
            return true;
        }
        if !actor.is_tenant_admin() {
            return false;
        }
        let row = sqlx::query(r#"SELECT team, role FROM "user" WHERE guid = ?"#)
            .bind(target_guid)
            .fetch_optional(&self.db.pool)
            .await
            .ok()
            .flatten();
        let Some(row) = row else {
            return false;
        };
        let target_team: Vec<u8> = row.try_get("team").unwrap_or_default();
        let target_role: i64 = row.try_get("role").unwrap_or(0);
        target_team == actor.team_id && target_role != UserRole::SystemAdmin.as_i32() as i64
    }
}
