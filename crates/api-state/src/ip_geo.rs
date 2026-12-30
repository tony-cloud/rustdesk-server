use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::ApiState;

/// Cache IPLocate.io lookup results for one day (24 hours).
pub const IP_GEO_CACHE_TTL_SECS: i64 = 86_400;
const IP_GEO_CACHE_PRUNE_SECS: i64 = 7 * 86_400;

const SETTING_ENABLED: &str = "iplocate_enabled";
const SETTING_API_KEY: &str = "iplocate_api_key";
const ENV_API_KEY: &str = "IPLOCATE_API_KEY";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct IpGeoDetails {
    #[serde(default)]
    pub continent: String,
    #[serde(default)]
    pub postal_code: String,
    #[serde(default)]
    pub time_zone: String,
    #[serde(default)]
    pub latitude: Option<f64>,
    #[serde(default)]
    pub longitude: Option<f64>,
    #[serde(default)]
    pub is_eu: bool,
    #[serde(default)]
    pub calling_code: String,
    #[serde(default)]
    pub currency_code: String,
    #[serde(default)]
    pub is_anycast: bool,
    #[serde(default)]
    pub is_satellite: bool,
    #[serde(default)]
    pub asn_name: String,
    #[serde(default)]
    pub asn_netname: String,
    #[serde(default)]
    pub asn_route: String,
    #[serde(default)]
    pub asn_type: String,
    #[serde(default)]
    pub asn_domain: String,
    #[serde(default)]
    pub asn_rir: String,
    #[serde(default)]
    pub company_name: String,
    #[serde(default)]
    pub company_domain: String,
    #[serde(default)]
    pub company_type: String,
    #[serde(default)]
    pub is_abuser: bool,
    #[serde(default)]
    pub is_anonymous: bool,
    #[serde(default)]
    pub is_bogon: bool,
    #[serde(default)]
    pub is_tor: bool,
    #[serde(default)]
    pub is_icloud_relay: bool,
    #[serde(default)]
    pub hosting_provider: String,
    #[serde(default)]
    pub hosting_domain: String,
    #[serde(default)]
    pub abuse_name: String,
    #[serde(default)]
    pub abuse_email: String,
    #[serde(default)]
    pub abuse_phone: String,
    #[serde(default)]
    pub abuse_address: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct IpGeoRecord {
    pub ip: String,
    #[serde(default)]
    pub is_private: bool,
    #[serde(default)]
    pub country: String,
    #[serde(default)]
    pub country_code: String,
    #[serde(default)]
    pub subdivision: String,
    #[serde(default)]
    pub city: String,
    #[serde(default)]
    pub org: String,
    #[serde(default)]
    pub asn: String,
    #[serde(default)]
    pub is_vpn: bool,
    #[serde(default)]
    pub is_proxy: bool,
    #[serde(default)]
    pub is_hosting: bool,
    #[serde(default)]
    pub fetched_at: i64,
    #[serde(default)]
    pub cached: bool,
    #[serde(default, flatten)]
    pub details: IpGeoDetails,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpLocateSettingsStatus {
    pub enabled: bool,
    pub has_api_key: bool,
    pub api_key_source: String,
    pub cache_ttl_hours: u32,
    pub cached_entries: i64,
}

impl ApiState {
    pub async fn iplocate_enabled(&self) -> bool {
        !matches!(self.iplocate_enabled_setting().await, Ok(Some(false)))
    }

    // The console defaults to enabled. Automatic connection lookups need explicit consent.
    pub async fn iplocate_enabled_setting(&self) -> Result<Option<bool>, sqlx::Error> {
        let raw: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
            .bind(SETTING_ENABLED)
            .fetch_optional(&self.db.pool)
            .await?;
        Ok(
            match raw.as_deref().map(|s| s.trim().to_ascii_lowercase()) {
                Some(v) if matches!(v.as_str(), "false" | "0" | "no" | "off") => Some(false),
                Some(v) if matches!(v.as_str(), "true" | "1" | "yes" | "on") => Some(true),
                Some(_) => return Err(sqlx::Error::Protocol("Invalid IPLocate setting".into())),
                None => None,
            },
        )
    }

    pub async fn iplocate_api_key(&self) -> Option<(String, &'static str)> {
        self.try_iplocate_api_key()
            .await
            .unwrap_or_else(|_| Self::iplocate_env_key())
    }

    pub async fn try_iplocate_api_key(
        &self,
    ) -> Result<Option<(String, &'static str)>, sqlx::Error> {
        let db_val: Option<String> = sqlx::query_scalar("SELECT value FROM settings WHERE key = ?")
            .bind(SETTING_API_KEY)
            .fetch_optional(&self.db.pool)
            .await?;
        if let Some(key) = db_val
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        {
            return Ok(Some((key, "database")));
        }
        Ok(Self::iplocate_env_key())
    }

    fn iplocate_env_key() -> Option<(String, &'static str)> {
        if let Ok(env_val) = std::env::var(ENV_API_KEY) {
            let trimmed = env_val.trim().to_string();
            if !trimmed.is_empty() {
                return Some((trimmed, "env"));
            }
        }
        None
    }

    pub async fn ip_geo_cache_count(&self) -> i64 {
        let cutoff = chrono::Utc::now().timestamp() - IP_GEO_CACHE_TTL_SECS;
        sqlx::query_scalar(
            "SELECT COUNT(*) FROM ip_geo_cache WHERE fetched_at > ? AND details_json <> ''",
        )
        .bind(cutoff)
        .fetch_one(&self.db.pool)
        .await
        .unwrap_or(0)
    }

    pub async fn iplocate_settings_status(&self) -> IpLocateSettingsStatus {
        let enabled = self.iplocate_enabled().await;
        let api_key = self.iplocate_api_key().await;
        let cached_entries = self.ip_geo_cache_count().await;
        IpLocateSettingsStatus {
            enabled,
            has_api_key: api_key.is_some(),
            api_key_source: api_key
                .map(|(_, src)| src.to_string())
                .unwrap_or_else(|| "none".to_string()),
            cache_ttl_hours: (IP_GEO_CACHE_TTL_SECS / 3600) as u32,
            cached_entries,
        }
    }

    pub async fn set_iplocate_settings(
        &self,
        enabled: Option<bool>,
        api_key: Option<String>,
        clear_api_key: bool,
        clear_cache: bool,
    ) -> Result<IpLocateSettingsStatus, String> {
        if let Some(enabled) = enabled {
            sqlx::query(
                "INSERT INTO settings (key, value) VALUES (?, ?)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            )
            .bind(SETTING_ENABLED)
            .bind(if enabled { "true" } else { "false" })
            .execute(&self.db.pool)
            .await
            .map_err(|err| {
                log::error!("Failed to save iplocate_enabled: {err}");
                "Failed to save IPLocate settings.".to_string()
            })?;
        }

        if clear_api_key {
            sqlx::query("DELETE FROM settings WHERE key = ?")
                .bind(SETTING_API_KEY)
                .execute(&self.db.pool)
                .await
                .map_err(|err| {
                    log::error!("Failed to clear iplocate_api_key: {err}");
                    "Failed to clear IPLocate API key.".to_string()
                })?;
        } else if let Some(raw_key) = api_key {
            let trimmed = raw_key.trim();
            if !trimmed.is_empty() {
                if trimmed.len() > 256 || trimmed.chars().any(|c| c.is_control()) {
                    return Err("Invalid IPLocate API key.".to_string());
                }
                sqlx::query(
                    "INSERT INTO settings (key, value) VALUES (?, ?)
                     ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                )
                .bind(SETTING_API_KEY)
                .bind(trimmed)
                .execute(&self.db.pool)
                .await
                .map_err(|err| {
                    log::error!("Failed to save iplocate_api_key: {err}");
                    "Failed to save IPLocate API key.".to_string()
                })?;
            }
        }

        if clear_cache {
            self.clear_ip_geo_cache().await?;
        }

        Ok(self.iplocate_settings_status().await)
    }

    pub async fn get_cached_ip_geo(&self, ip: &str) -> Option<IpGeoRecord> {
        let normalized = utils::normalize_ip(ip);
        if normalized.is_empty() {
            return None;
        }
        let cutoff = chrono::Utc::now().timestamp() - IP_GEO_CACHE_TTL_SECS;
        let row = sqlx::query(
            "SELECT ip, country, country_code, subdivision, city, org, asn,
                    is_vpn, is_proxy, is_hosting, details_json, fetched_at
             FROM ip_geo_cache
             WHERE ip = ? AND fetched_at > ? AND details_json <> ''",
        )
        .bind(&normalized)
        .bind(cutoff)
        .fetch_optional(&self.db.pool)
        .await
        .ok()??;

        let details_raw: String = row.get("details_json");
        let details = serde_json::from_str::<IpGeoDetails>(&details_raw).unwrap_or_default();

        Some(IpGeoRecord {
            ip: row.get("ip"),
            is_private: false,
            country: row.get("country"),
            country_code: row.get("country_code"),
            subdivision: row.get("subdivision"),
            city: row.get("city"),
            org: row.get("org"),
            asn: row.get("asn"),
            is_vpn: row.get::<i64, _>("is_vpn") != 0,
            is_proxy: row.get::<i64, _>("is_proxy") != 0,
            is_hosting: row.get::<i64, _>("is_hosting") != 0,
            fetched_at: row.get("fetched_at"),
            cached: true,
            details,
        })
    }

    pub async fn put_cached_ip_geo(&self, record: &IpGeoRecord) {
        let normalized = utils::normalize_ip(&record.ip);
        if normalized.is_empty() || record.is_private {
            return;
        }
        let now = chrono::Utc::now().timestamp();
        let fetched_at = if record.fetched_at > 0 {
            record.fetched_at
        } else {
            now
        };
        let details_json =
            serde_json::to_string(&record.details).unwrap_or_else(|_| "{}".to_string());
        let res = sqlx::query(
            "INSERT INTO ip_geo_cache (
                ip, country, country_code, subdivision, city, org, asn,
                is_vpn, is_proxy, is_hosting, details_json, fetched_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
             ON CONFLICT(ip) DO UPDATE SET
                country = excluded.country,
                country_code = excluded.country_code,
                subdivision = excluded.subdivision,
                city = excluded.city,
                org = excluded.org,
                asn = excluded.asn,
                is_vpn = excluded.is_vpn,
                is_proxy = excluded.is_proxy,
                is_hosting = excluded.is_hosting,
                details_json = excluded.details_json,
                fetched_at = excluded.fetched_at",
        )
        .bind(&normalized)
        .bind(&record.country)
        .bind(&record.country_code)
        .bind(&record.subdivision)
        .bind(&record.city)
        .bind(&record.org)
        .bind(&record.asn)
        .bind(if record.is_vpn { 1_i64 } else { 0_i64 })
        .bind(if record.is_proxy { 1_i64 } else { 0_i64 })
        .bind(if record.is_hosting { 1_i64 } else { 0_i64 })
        .bind(&details_json)
        .bind(fetched_at)
        .execute(&self.db.pool)
        .await;
        if let Err(err) = res {
            log::warn!("Failed to cache IP geolocation: {err}");
            return;
        }
        let prune_before = now - IP_GEO_CACHE_PRUNE_SECS;
        let _ = sqlx::query("DELETE FROM ip_geo_cache WHERE fetched_at < ?")
            .bind(prune_before)
            .execute(&self.db.pool)
            .await;
    }

    pub async fn clear_ip_geo_cache(&self) -> Result<u64, String> {
        let res = sqlx::query("DELETE FROM ip_geo_cache")
            .execute(&self.db.pool)
            .await
            .map_err(|err| {
                log::error!("Failed to clear ip_geo_cache: {err}");
                "Failed to clear IP geolocation cache.".to_string()
            })?;
        Ok(res.rows_affected())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[tokio::test]
    async fn ip_geo_cache_respects_24h_ttl_and_persists_full_details() {
        let path = std::env::temp_dir().join(format!("ip-geo-cache-{}.sqlite3", Uuid::new_v4()));
        let state = ApiState::new_with_db(&path).await;

        let now = chrono::Utc::now().timestamp();
        let rec = IpGeoRecord {
            ip: "::ffff:8.8.8.8".to_string(),
            is_private: false,
            country: "United States".to_string(),
            country_code: "US".to_string(),
            subdivision: "California".to_string(),
            city: "Mountain View".to_string(),
            org: "Google LLC".to_string(),
            asn: "AS15169".to_string(),
            is_vpn: false,
            is_proxy: false,
            is_hosting: true,
            fetched_at: now,
            cached: false,
            details: IpGeoDetails {
                continent: "North America".to_string(),
                postal_code: "94035".to_string(),
                time_zone: "America/Los_Angeles".to_string(),
                latitude: Some(37.38605),
                longitude: Some(-122.08385),
                is_anycast: true,
                asn_route: "8.8.8.0/24".to_string(),
                asn_netname: "GOOGLE".to_string(),
                asn_type: "hosting".to_string(),
                asn_rir: "ARIN".to_string(),
                company_name: "Google LLC".to_string(),
                company_domain: "google.com".to_string(),
                company_type: "business".to_string(),
                is_anonymous: true,
                abuse_email: "network-abuse@google.com".to_string(),
                ..Default::default()
            },
        };
        state.put_cached_ip_geo(&rec).await;

        let hit = state
            .get_cached_ip_geo("8.8.8.8")
            .await
            .expect("fresh entry must hit cache");
        assert_eq!(hit.ip, "8.8.8.8");
        assert_eq!(hit.country_code, "US");
        assert_eq!(hit.city, "Mountain View");
        assert!(hit.is_hosting);
        assert!(hit.cached);
        assert_eq!(hit.details.continent, "North America");
        assert_eq!(hit.details.time_zone, "America/Los_Angeles");
        assert_eq!(hit.details.asn_route, "8.8.8.0/24");
        assert_eq!(hit.details.abuse_email, "network-abuse@google.com");
        assert!(hit.details.is_anycast);
        assert!(hit.details.is_anonymous);
        assert_eq!(state.ip_geo_cache_count().await, 1);

        // Age entry past 24 hours (25h ago) -> must miss cache
        let expired_ts = now - IP_GEO_CACHE_TTL_SECS - 3600;
        sqlx::query("UPDATE ip_geo_cache SET fetched_at = ? WHERE ip = '8.8.8.8'")
            .bind(expired_ts)
            .execute(&state.db.pool)
            .await
            .unwrap();
        assert!(state.get_cached_ip_geo("8.8.8.8").await.is_none());
        assert_eq!(state.ip_geo_cache_count().await, 0);

        // Clear cache succeeds cleanly
        let deleted = state.clear_ip_geo_cache().await.unwrap();
        assert_eq!(deleted, 1);

        state.db.pool.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn iplocate_settings_round_trip() {
        let path = std::env::temp_dir().join(format!("ip-geo-settings-{}.sqlite3", Uuid::new_v4()));
        let state = ApiState::new_with_db(&path).await;

        let initial = state.iplocate_settings_status().await;
        assert!(initial.enabled);
        assert_eq!(state.iplocate_enabled_setting().await.unwrap(), None);
        assert_eq!(initial.cache_ttl_hours, 24);

        sqlx::query("INSERT INTO settings (key, value) VALUES (?, 'invalid')")
            .bind(SETTING_ENABLED)
            .execute(&state.db.pool)
            .await
            .unwrap();
        assert!(state.iplocate_enabled_setting().await.is_err());

        let updated = state
            .set_iplocate_settings(Some(false), Some("test-key-123".to_string()), false, false)
            .await
            .unwrap();
        assert!(!updated.enabled);
        assert_eq!(state.iplocate_enabled_setting().await.unwrap(), Some(false));
        assert!(updated.has_api_key);
        assert_eq!(updated.api_key_source, "database");

        let cleared = state
            .set_iplocate_settings(Some(true), None, true, true)
            .await
            .unwrap();
        assert!(cleared.enabled);
        assert_eq!(state.iplocate_enabled_setting().await.unwrap(), Some(true));
        assert_eq!(cleared.cached_entries, 0);
        if std::env::var(ENV_API_KEY)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .is_none()
        {
            assert!(!cleared.has_api_key);
            assert_eq!(cleared.api_key_source, "none");
        }

        state.db.pool.close().await;
        let _ = std::fs::remove_file(path);
    }
}
