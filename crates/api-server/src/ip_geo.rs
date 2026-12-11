use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rocket::http::Status;
use rocket::serde::json::Json;
use rocket::{get, post, put, routes, Build, Rocket, State};
use serde::{Deserialize, Serialize};
use state::{ApiState, IpGeoRecord, IpLocateSettingsStatus, IP_GEO_CACHE_TTL_SECS};
use tokio::sync::Semaphore;
use utils::ErrorBody;

use crate::{AuthenticatedAdmin, AuthenticatedUser};

const MAX_LOOKUP_BATCH: usize = 50;
const MAX_CONCURRENT_LOOKUPS: usize = 4;
const IPLOCATE_BASE_URL: &str = "https://iplocate.io/api/lookup";

struct IpGeoClient {
    http: reqwest::Client,
    sem: Arc<Semaphore>,
}

fn client() -> &'static IpGeoClient {
    static CLIENT: OnceLock<IpGeoClient> = OnceLock::new();
    CLIENT.get_or_init(|| {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(5))
            .user_agent("rustdesk-server-ipgeo/1.0")
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        IpGeoClient {
            http,
            sem: Arc::new(Semaphore::new(MAX_CONCURRENT_LOOKUPS)),
        }
    })
}

#[derive(Deserialize)]
pub struct IpGeoLookupRequest {
    #[serde(default)]
    pub ips: Vec<String>,
}

#[derive(Serialize)]
pub struct IpGeoLookupResponse {
    pub enabled: bool,
    pub cache_ttl_hours: u32,
    pub results: BTreeMap<String, IpGeoRecord>,
}

#[derive(Deserialize)]
pub struct IpLocateSettingsUpdate {
    pub enabled: Option<bool>,
    pub api_key: Option<String>,
    #[serde(default)]
    pub clear_api_key: bool,
    #[serde(default)]
    pub clear_cache: bool,
}

fn non_empty_str(val: Option<&serde_json::Value>) -> String {
    val.and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_default()
        .to_string()
}

fn parse_asn(body: &serde_json::Value) -> String {
    let format_asn_num = |n: u64| -> String {
        if n > 0 {
            format!("AS{n}")
        } else {
            String::new()
        }
    };
    if let Some(asn_obj) = body.get("asn") {
        if let Some(s) = asn_obj.as_str() {
            return s.trim().to_string();
        }
        if let Some(inner) = asn_obj.get("asn") {
            if let Some(s) = inner.as_str() {
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    return if trimmed.starts_with("AS") || trimmed.starts_with("as") {
                        trimmed.to_ascii_uppercase()
                    } else {
                        format!("AS{trimmed}")
                    };
                }
            } else if let Some(n) = inner.as_u64() {
                return format_asn_num(n);
            }
        }
    }
    String::new()
}

pub(crate) fn parse_iplocate_response(
    ip: &str,
    body: &serde_json::Value,
    now: i64,
) -> Option<IpGeoRecord> {
    if let Some(err) = body.get("error").and_then(|v| v.as_str()) {
        log::warn!("IPLocate API returned error for {ip}: {err}");
        return None;
    }

    let country = non_empty_str(body.get("country"));
    let country_code = non_empty_str(body.get("country_code")).to_ascii_uppercase();
    let subdivision = {
        let first = non_empty_str(body.get("subdivision"));
        if !first.is_empty() {
            first
        } else {
            non_empty_str(body.get("subdivision2"))
        }
    };
    let city = non_empty_str(body.get("city"));
    let org = {
        let company = non_empty_str(body.get("company").and_then(|v| v.get("name")));
        if !company.is_empty() {
            company
        } else {
            let asn_name = non_empty_str(body.get("asn").and_then(|v| v.get("name")));
            if !asn_name.is_empty() {
                asn_name
            } else {
                non_empty_str(body.get("org"))
            }
        }
    };
    let asn = parse_asn(body);

    let privacy = body.get("privacy");
    let is_vpn = privacy
        .and_then(|p| p.get("vpn"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let is_proxy = privacy
        .and_then(|p| p.get("proxy"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || privacy
            .and_then(|p| p.get("tor"))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    let is_hosting = privacy
        .and_then(|p| p.get("hosting"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if country.is_empty()
        && country_code.is_empty()
        && city.is_empty()
        && subdivision.is_empty()
        && org.is_empty()
    {
        return None;
    }

    Some(IpGeoRecord {
        ip: ip.to_string(),
        is_private: false,
        country,
        country_code,
        subdivision,
        city,
        org,
        asn,
        is_vpn,
        is_proxy,
        is_hosting,
        fetched_at: now,
        cached: false,
    })
}

enum FetchOutcome {
    Found(IpGeoRecord),
    RateLimited,
    Unavailable,
}

async fn fetch_from_iplocate(ip: &str, api_key: Option<&str>) -> FetchOutcome {
    let c = client();
    let Ok(_permit) = c.sem.clone().acquire_owned().await else {
        return FetchOutcome::Unavailable;
    };
    let url = format!("{IPLOCATE_BASE_URL}/{}", urlencoding::encode(ip));
    let mut req = c.http.get(&url).header("Accept", "application/json");
    if let Some(key) = api_key.filter(|k| !k.is_empty()) {
        req = req.header("X-API-Key", key);
    }
    let resp = match req.send().await {
        Ok(r) => r,
        Err(err) => {
            log::warn!("IPLocate lookup request failed for {ip}: {err}");
            return FetchOutcome::Unavailable;
        }
    };
    let status = resp.status();
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        log::warn!("IPLocate API rate limited (HTTP 429) while looking up {ip}");
        return FetchOutcome::RateLimited;
    }
    if !status.is_success() {
        log::warn!("IPLocate API returned HTTP {} for {ip}", status.as_u16());
        return FetchOutcome::Unavailable;
    }
    let body = match resp.json::<serde_json::Value>().await {
        Ok(v) => v,
        Err(err) => {
            log::warn!("IPLocate API JSON parse failed for {ip}: {err}");
            return FetchOutcome::Unavailable;
        }
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    match parse_iplocate_response(ip, &body, now) {
        Some(record) => FetchOutcome::Found(record),
        None => FetchOutcome::Unavailable,
    }
}

#[post("/api/ip-geo/lookup", format = "application/json", data = "<req>")]
async fn lookup_ip_geo(
    state: &State<ApiState>,
    _user: AuthenticatedUser,
    req: Json<IpGeoLookupRequest>,
) -> Json<IpGeoLookupResponse> {
    let enabled = state.iplocate_enabled().await;
    let mut results = BTreeMap::new();
    let mut seen = HashSet::new();
    let mut misses = Vec::new();

    for raw in &req.ips {
        if seen.len() >= MAX_LOOKUP_BATCH {
            break;
        }
        let Some(parsed) = utils::parse_canonical_ip(raw) else {
            continue;
        };
        let ip = parsed.to_string();
        if !seen.insert(ip.clone()) {
            continue;
        }
        if utils::is_private_or_special_ip(&ip) {
            results.insert(
                ip.clone(),
                IpGeoRecord {
                    ip,
                    is_private: true,
                    ..Default::default()
                },
            );
            continue;
        }
        if let Some(cached) = state.get_cached_ip_geo(&ip).await {
            results.insert(ip, cached);
        } else {
            misses.push(ip);
        }
    }

    if enabled && !misses.is_empty() {
        let api_key = state.iplocate_api_key().await.map(|(k, _)| k);
        let mut join_set = tokio::task::JoinSet::new();
        for ip in misses {
            let key = api_key.clone();
            join_set.spawn(async move {
                let outcome = fetch_from_iplocate(&ip, key.as_deref()).await;
                (ip, outcome)
            });
        }
        let mut rate_limited = false;
        while let Some(joined) = join_set.join_next().await {
            let Ok((ip, outcome)) = joined else {
                continue;
            };
            match outcome {
                FetchOutcome::Found(record) => {
                    state.put_cached_ip_geo(&record).await;
                    results.insert(ip, record);
                }
                FetchOutcome::RateLimited => {
                    if !rate_limited {
                        rate_limited = true;
                        join_set.abort_all();
                    }
                }
                FetchOutcome::Unavailable => {}
            }
        }
    }

    Json(IpGeoLookupResponse {
        enabled,
        cache_ttl_hours: (IP_GEO_CACHE_TTL_SECS / 3600) as u32,
        results,
    })
}

#[get("/api/settings/iplocate")]
async fn get_iplocate_settings(
    state: &State<ApiState>,
    _admin: AuthenticatedAdmin,
) -> Json<IpLocateSettingsStatus> {
    Json(state.iplocate_settings_status().await)
}

#[put("/api/settings/iplocate", format = "application/json", data = "<req>")]
async fn update_iplocate_settings(
    state: &State<ApiState>,
    _admin: AuthenticatedAdmin,
    req: Json<IpLocateSettingsUpdate>,
) -> Result<Json<IpLocateSettingsStatus>, (Status, Json<ErrorBody>)> {
    let body = req.into_inner();
    state
        .set_iplocate_settings(
            body.enabled,
            body.api_key,
            body.clear_api_key,
            body.clear_cache,
        )
        .await
        .map(Json)
        .map_err(|error| (Status::BadRequest, Json(ErrorBody { error })))
}

pub fn mount(rocket: Rocket<Build>) -> Rocket<Build> {
    rocket.mount(
        "/",
        routes![
            lookup_ip_geo,
            get_iplocate_settings,
            update_iplocate_settings
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_iplocate_json_payload_with_numeric_asn_and_privacy() {
        let payload = json!({
            "ip": "8.8.8.8",
            "country": "United States",
            "country_code": "us",
            "city": "Mountain View",
            "subdivision": "California",
            "asn": {
                "asn": 15169,
                "name": "GOOGLE"
            },
            "company": {
                "name": "Google LLC"
            },
            "privacy": {
                "vpn": false,
                "proxy": false,
                "tor": false,
                "hosting": true
            }
        });
        let rec = parse_iplocate_response("8.8.8.8", &payload, 1_700_000_000).unwrap();
        assert_eq!(rec.ip, "8.8.8.8");
        assert_eq!(rec.country, "United States");
        assert_eq!(rec.country_code, "US");
        assert_eq!(rec.subdivision, "California");
        assert_eq!(rec.city, "Mountain View");
        assert_eq!(rec.org, "Google LLC");
        assert_eq!(rec.asn, "AS15169");
        assert!(!rec.is_vpn);
        assert!(!rec.is_proxy);
        assert!(rec.is_hosting);
        assert!(!rec.cached);
    }

    #[test]
    fn parses_iplocate_json_payload_with_string_asn_and_missing_company() {
        let payload = json!({
            "ip": "114.114.114.114",
            "country": "China",
            "country_code": "CN",
            "subdivision": "Jiangsu",
            "city": "Nanjing",
            "asn": {
                "asn": "AS4134",
                "name": "CHINANET-BACKBONE"
            },
            "privacy": {
                "vpn": true,
                "proxy": false,
                "tor": true,
                "hosting": false
            }
        });
        let rec = parse_iplocate_response("114.114.114.114", &payload, 1_700_000_000).unwrap();
        assert_eq!(rec.country_code, "CN");
        assert_eq!(rec.city, "Nanjing");
        assert_eq!(rec.org, "CHINANET-BACKBONE");
        assert_eq!(rec.asn, "AS4134");
        assert!(rec.is_vpn);
        assert!(rec.is_proxy);
    }

    #[test]
    fn ignores_iplocate_error_payload() {
        let payload = json!({
            "error": "Rate limit exceeded"
        });
        assert!(parse_iplocate_response("8.8.8.8", &payload, 1_700_000_000).is_none());
    }
}
