//! Role-scoped dashboard summary analytics (`GET /api/dashboard/summary`).

use crate::{bearer::AuthenticatedUserInfo, state::ApiState, tenant::is_peer_online};
use chrono::{Duration, Utc};
use sqlx::Row;
use std::collections::BTreeMap;
use utils::{
    guid_into_uuid, DashboardBucket, DashboardCompliance, DashboardConnectionDay,
    DashboardDeviceCounts, DashboardSummary, UserRole,
};

/// Normalize raw `peer.info.os` values into clean platform buckets.
/// Recognizes Android before Linux and iOS before macOS/Darwin, and folds Linux distros into Linux.
pub fn normalize_os_label(raw: Option<&str>) -> &'static str {
    let Some(s) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return "Unreported";
    };
    let lower = s.to_ascii_lowercase();
    if lower.contains("android") {
        return "Android";
    }
    if lower.contains("ios") || lower.contains("ipad") || lower.contains("iphone") {
        return "iOS";
    }
    if lower.contains("windows") || lower.starts_with("win") {
        return "Windows";
    }
    if lower.contains("macos")
        || lower.contains("mac os")
        || lower.contains("darwin")
        || lower.contains("os x")
    {
        return "macOS";
    }
    if lower.contains("linux")
        || lower.contains("ubuntu")
        || lower.contains("debian")
        || lower.contains("fedora")
        || lower.contains("arch")
        || lower.contains("centos")
        || lower.contains("rhel")
        || lower.contains("red hat")
        || lower.contains("suse")
        || lower.contains("alpine")
        || lower.contains("manjaro")
        || lower.contains("mint")
        || lower.contains("pop!_os")
        || lower.contains("nixos")
        || lower.contains("gentoo")
        || lower.contains("kali")
        || lower.contains("rocky")
        || lower.contains("alma")
        || lower.contains("deepin")
        || lower.contains("kylin")
        || lower.contains("uos")
        || lower.contains("raspbian")
        || lower.contains("freebsd")
    {
        return "Linux";
    }
    "Other"
}

fn sorted_buckets(counts: BTreeMap<String, i64>, max_named: usize) -> Vec<DashboardBucket> {
    let mut items: Vec<(String, i64)> = counts.into_iter().filter(|(_, c)| *c > 0).collect();
    items.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    if items.len() <= max_named {
        return items
            .into_iter()
            .map(|(label, count)| DashboardBucket { label, count })
            .collect();
    }
    let mut head: Vec<DashboardBucket> = items[..max_named]
        .iter()
        .map(|(label, count)| DashboardBucket {
            label: label.clone(),
            count: *count,
        })
        .collect();
    let other_sum: i64 = items[max_named..].iter().map(|(_, c)| *c).sum();
    if other_sum > 0 {
        head.push(DashboardBucket {
            label: "Other".to_string(),
            count: other_sum,
        });
    }
    head
}

impl ApiState {
    pub async fn dashboard_summary(
        &self,
        principal: &AuthenticatedUserInfo,
    ) -> Result<DashboardSummary, sqlx::Error> {
        let now_dt = Utc::now();
        let as_of = now_dt.timestamp();

        let team_name: String = sqlx::query_scalar("SELECT name FROM team WHERE guid = ?")
            .bind(&principal.team_id)
            .fetch_optional(&self.db.pool)
            .await?
            .unwrap_or_else(|| "Default".to_string());

        let visible_peers = self.get_scoped_peers(principal).await;
        let mut online = 0i64;
        let mut os_counts: BTreeMap<String, i64> = BTreeMap::new();
        let mut ver_counts: BTreeMap<String, i64> = BTreeMap::new();

        for peer in &visible_peers {
            if is_peer_online(&peer.last_online, as_of) {
                online += 1;
            }
            let os_label = normalize_os_label(peer.info.os.as_deref()).to_string();
            *os_counts.entry(os_label).or_insert(0) += 1;

            let ver_label = peer
                .info
                .version
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .unwrap_or("Unreported")
                .to_string();
            *ver_counts.entry(ver_label).or_insert(0) += 1;
        }
        let total_devices = visible_peers.len() as i64;
        let offline = total_devices - online;

        let visible_users = self.get_scoped_users(principal).await;
        let users_total = visible_users.len() as i64;
        let users_active = visible_users.iter().filter(|u| u.status == 1).count() as i64;

        let groups_total = self.get_scoped_groups(principal).await.len() as i64;

        let tenants_total: i64 = if principal.is_system_admin() {
            sqlx::query_scalar("SELECT COUNT(*) FROM team")
                .fetch_one(&self.db.pool)
                .await
                .unwrap_or(1)
        } else {
            1
        };

        let api_keys_active: i64 = if principal.is_system_admin() {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM api_key
                 WHERE revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
            )
            .bind(as_of)
            .fetch_one(&self.db.pool)
            .await
            .unwrap_or(0)
        } else if principal.is_tenant_admin() {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM api_key
                 WHERE team_guid = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
            )
            .bind(&principal.team_id)
            .bind(as_of)
            .fetch_one(&self.db.pool)
            .await
            .unwrap_or(0)
        } else {
            sqlx::query_scalar(
                "SELECT COUNT(*) FROM api_key
                 WHERE user_guid = ? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)",
            )
            .bind(&principal.user_id)
            .bind(as_of)
            .fetch_one(&self.db.pool)
            .await
            .unwrap_or(0)
        };

        // 14 UTC calendar days, inclusive of today, zero-filled.
        let mut day_counts: BTreeMap<String, i64> = BTreeMap::new();
        let today = now_dt.date_naive();
        for offset in (0..14).rev() {
            let d = today - Duration::days(offset);
            day_counts.insert(d.format("%Y-%m-%d").to_string(), 0);
        }
        let start_date_str = format!("{} 00:00:00", (today - Duration::days(13)).format("%Y-%m-%d"));

        let conn_rows: Vec<(String, i64)> = match principal.role {
            UserRole::SystemAdmin => {
                sqlx::query_as(
                    "SELECT substr(started_at, 1, 10) AS day, COUNT(*)
                     FROM conn_history
                     WHERE started_at >= ?
                     GROUP BY day",
                )
                .bind(&start_date_str)
                .fetch_all(&self.db.pool)
                .await
                .unwrap_or_default()
            }
            UserRole::TenantAdmin => {
                sqlx::query_as(
                    "SELECT substr(started_at, 1, 10) AS day, COUNT(*)
                     FROM conn_history
                     WHERE started_at >= ?
                       AND (team_guid = ? OR \"user\" IN (SELECT guid FROM user WHERE team = ?))
                     GROUP BY day",
                )
                .bind(&start_date_str)
                .bind(&principal.team_id)
                .bind(&principal.team_id)
                .fetch_all(&self.db.pool)
                .await
                .unwrap_or_default()
            }
            UserRole::Member | UserRole::External => {
                sqlx::query_as(
                    "SELECT substr(started_at, 1, 10) AS day, COUNT(*)
                     FROM conn_history
                     WHERE started_at >= ? AND \"user\" = ?
                     GROUP BY day",
                )
                .bind(&start_date_str)
                .bind(&principal.user_id)
                .fetch_all(&self.db.pool)
                .await
                .unwrap_or_default()
            }
        };

        let mut connections_14d_total = 0i64;
        for (day, count) in conn_rows {
            if let Some(slot) = day_counts.get_mut(&day) {
                *slot = count;
                connections_14d_total += count;
            }
        }
        let connections = day_counts
            .into_iter()
            .map(|(date, count)| DashboardConnectionDay { date, count })
            .collect();

        let active_connections: i64 = match principal.role {
            UserRole::SystemAdmin => {
                sqlx::query_scalar("SELECT COUNT(*) FROM conn_history WHERE ended_at IS NULL")
                    .fetch_one(&self.db.pool)
                    .await
                    .unwrap_or(0)
            }
            UserRole::TenantAdmin => {
                sqlx::query_scalar(
                    "SELECT COUNT(*) FROM conn_history
                     WHERE ended_at IS NULL
                       AND (team_guid = ? OR \"user\" IN (SELECT guid FROM user WHERE team = ?))",
                )
                .bind(&principal.team_id)
                .bind(&principal.team_id)
                .fetch_one(&self.db.pool)
                .await
                .unwrap_or(0)
            }
            UserRole::Member | UserRole::External => {
                sqlx::query_scalar(
                    "SELECT COUNT(*) FROM conn_history WHERE ended_at IS NULL AND \"user\" = ?",
                )
                .bind(&principal.user_id)
                .fetch_one(&self.db.pool)
                .await
                .unwrap_or(0)
            }
        };

        let compliance = if principal.is_admin_or_tenant_admin() {
            let current_rev: i64 =
                sqlx::query_scalar("SELECT revision FROM policy_authority WHERE id = 1")
                    .fetch_optional(&self.db.pool)
                    .await?
                    .unwrap_or(0);
            let rows = if principal.is_system_admin() {
                sqlx::query(
                    "SELECT d.guid,
                            EXISTS(SELECT 1 FROM policy_enrollment e
                                   WHERE e.device_guid = d.guid AND e.revoked_revision IS NULL) AS active_enr,
                            EXISTS(SELECT 1 FROM policy_enrollment e
                                   WHERE e.device_guid = d.guid AND e.revoked_revision IS NOT NULL) AS has_rev,
                            (SELECT MAX(s.applied_revision) FROM policy_status s
                             WHERE s.device_guid = d.guid AND s.status = 'applied') AS applied_rev
                     FROM policy_device d",
                )
                .fetch_all(&self.db.pool)
                .await
                .unwrap_or_default()
            } else {
                sqlx::query(
                    "SELECT d.guid,
                            EXISTS(SELECT 1 FROM policy_enrollment e
                                   WHERE e.device_guid = d.guid AND e.revoked_revision IS NULL) AS active_enr,
                            EXISTS(SELECT 1 FROM policy_enrollment e
                                   WHERE e.device_guid = d.guid AND e.revoked_revision IS NOT NULL) AS has_rev,
                            (SELECT MAX(s.applied_revision) FROM policy_status s
                             WHERE s.device_guid = d.guid AND s.status = 'applied') AS applied_rev
                     FROM policy_device d
                     WHERE d.team_guid = ?",
                )
                .bind(&principal.team_id)
                .fetch_all(&self.db.pool)
                .await
                .unwrap_or_default()
            };
            let mut enrolled = 0i64;
            let mut applied = 0i64;
            let mut pending = 0i64;
            let mut revoked = 0i64;
            for r in &rows {
                let active_enr: bool = r.try_get("active_enr").unwrap_or(false);
                let has_rev: bool = r.try_get("has_rev").unwrap_or(false);
                let applied_rev: Option<i64> = r.try_get("applied_rev").ok().flatten();
                if active_enr {
                    enrolled += 1;
                    if applied_rev.map(|v| v >= current_rev).unwrap_or(false) {
                        applied += 1;
                    } else {
                        pending += 1;
                    }
                } else if has_rev {
                    revoked += 1;
                }
            }
            let total_known = total_devices.max(rows.len() as i64);
            let unenrolled = (total_known - enrolled - revoked).max(0);
            Some(DashboardCompliance {
                total: total_known,
                enrolled,
                applied,
                pending,
                revoked,
                unenrolled,
            })
        } else {
            None
        };

        Ok(DashboardSummary {
            as_of,
            role: principal.role.as_i32(),
            team_guid: guid_into_uuid(principal.team_id.clone()).unwrap_or_default(),
            team_name,
            devices: DashboardDeviceCounts {
                total: total_devices,
                online,
                offline,
            },
            users_total,
            users_active,
            groups_total,
            tenants_total,
            api_keys_active,
            active_connections,
            connections_14d_total,
            os: sorted_buckets(os_counts, 8),
            versions: sorted_buckets(ver_counts, 8),
            connections,
            compliance,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tenant::is_peer_online;

    #[test]
    fn os_normalization_handles_distros_android_ios_and_missing() {
        assert_eq!(normalize_os_label(None), "Unreported");
        assert_eq!(normalize_os_label(Some("")), "Unreported");
        assert_eq!(normalize_os_label(Some("Windows 11 Pro")), "Windows");
        assert_eq!(normalize_os_label(Some("Ubuntu 24.04 LTS")), "Linux");
        assert_eq!(normalize_os_label(Some("Debian GNU/Linux 12")), "Linux");
        assert_eq!(normalize_os_label(Some("Fedora Linux 41")), "Linux");
        assert_eq!(normalize_os_label(Some("Android 14 (Linux)")), "Android");
        assert_eq!(normalize_os_label(Some("iOS 18.1 (Darwin)")), "iOS");
        assert_eq!(normalize_os_label(Some("macOS 15.2")), "macOS");
        assert_eq!(normalize_os_label(Some("Darwin 24.1")), "macOS");
    }

    #[test]
    fn online_window_checks_300s_boundary_and_sentinels() {
        let now = 1_765_000_000i64;
        let at_300 = chrono::DateTime::from_timestamp(now - 300, 0)
            .unwrap()
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let at_301 = chrono::DateTime::from_timestamp(now - 301, 0)
            .unwrap()
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        let future = chrono::DateTime::from_timestamp(now + 60, 0)
            .unwrap()
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();

        assert!(is_peer_online(&at_300, now));
        assert!(!is_peer_online(&at_301, now));
        assert!(!is_peer_online(&future, now));
        assert!(!is_peer_online("2011-11-16 11:55:19", now));
        assert!(!is_peer_online("", now));
    }
}
