use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rocket::http::Status;
use rocket::serde::json::Json;
use rocket::{get, post, put, routes, Build, Rocket, State};
use serde::{Deserialize, Serialize};
use state::{ApiState, IpGeoDetails, IpGeoRecord, IpLocateSettingsStatus, IP_GEO_CACHE_TTL_SECS};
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

fn first_non_empty<'a>(
    candidates: impl IntoIterator<Item = Option<&'a serde_json::Value>>,
) -> String {
    for val in candidates {
        let s = non_empty_str(val);
        if !s.is_empty() {
            return s;
        }
    }
    String::new()
}

fn bool_any(obj: Option<&serde_json::Value>, keys: &[&str]) -> bool {
    let Some(obj) = obj else {
        return false;
    };
    keys.iter()
        .any(|k| obj.get(*k).and_then(|v| v.as_bool()).unwrap_or(false))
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
    if body.get("error").is_some_and(|v| v.is_string()) {
        log::warn!("IPLocate API returned an error");
        return None;
    }

    let country = non_empty_str(body.get("country"));
    let country_code = non_empty_str(body.get("country_code")).to_ascii_uppercase();
    let subdivision = first_non_empty([body.get("subdivision"), body.get("subdivision2")]);
    let city = non_empty_str(body.get("city"));

    let asn_obj = body.get("asn");
    let company_obj = body.get("company");
    let hosting_obj = body.get("hosting");
    let abuse_obj = body.get("abuse");
    let privacy = body.get("privacy");

    let asn_name = non_empty_str(asn_obj.and_then(|v| v.get("name")));
    let asn_netname = non_empty_str(asn_obj.and_then(|v| v.get("netname")));
    let asn_route = non_empty_str(asn_obj.and_then(|v| v.get("route")));
    let asn_type = non_empty_str(asn_obj.and_then(|v| v.get("type")));
    let asn_domain = non_empty_str(asn_obj.and_then(|v| v.get("domain")));
    let asn_rir = non_empty_str(asn_obj.and_then(|v| v.get("rir")));

    let company_name = non_empty_str(company_obj.and_then(|v| v.get("name")));
    let company_domain = non_empty_str(company_obj.and_then(|v| v.get("domain")));
    let company_type = non_empty_str(company_obj.and_then(|v| v.get("type")));

    let org = if !company_name.is_empty() {
        company_name.clone()
    } else if !asn_name.is_empty() {
        asn_name.clone()
    } else {
        non_empty_str(body.get("org"))
    };
    let asn = parse_asn(body);

    // IPLocate uses `is_*` keys in `privacy` (`is_vpn`, `is_proxy`, `is_tor`, `is_hosting`,
    // `is_abuser`, `is_anonymous`, `is_bogon`, `is_icloud_relay`); also accept legacy unprefixed names.
    let is_vpn = bool_any(privacy, &["is_vpn", "vpn"]);
    let is_tor = bool_any(privacy, &["is_tor", "tor"]);
    let is_proxy = bool_any(privacy, &["is_proxy", "proxy"]);
    let is_hosting = bool_any(privacy, &["is_hosting", "hosting"]);
    let is_abuser = bool_any(privacy, &["is_abuser", "abuser"]);
    let is_anonymous = bool_any(privacy, &["is_anonymous", "anonymous"]);
    let is_bogon = bool_any(privacy, &["is_bogon", "bogon"]);
    let is_icloud_relay = bool_any(privacy, &["is_icloud_relay", "icloud_relay", "relay"]);

    let hosting_provider = first_non_empty([
        hosting_obj.and_then(|v| v.get("provider")),
        hosting_obj.and_then(|v| v.get("service")),
        privacy.and_then(|v| v.get("service")),
    ]);
    let hosting_domain = non_empty_str(hosting_obj.and_then(|v| v.get("domain")));

    let details = IpGeoDetails {
        continent: non_empty_str(body.get("continent")),
        postal_code: non_empty_str(body.get("postal_code")),
        time_zone: first_non_empty([body.get("time_zone"), body.get("timezone")]),
        latitude: body.get("latitude").and_then(|v| v.as_f64()),
        longitude: body.get("longitude").and_then(|v| v.as_f64()),
        is_eu: body.get("is_eu").and_then(|v| v.as_bool()).unwrap_or(false),
        calling_code: non_empty_str(body.get("calling_code")),
        currency_code: non_empty_str(body.get("currency_code")),
        is_anycast: body
            .get("is_anycast")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        is_satellite: body
            .get("is_satellite")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        asn_name,
        asn_netname,
        asn_route,
        asn_type,
        asn_domain,
        asn_rir,
        company_name,
        company_domain,
        company_type,
        is_abuser,
        is_anonymous,
        is_bogon,
        is_tor,
        is_icloud_relay,
        hosting_provider,
        hosting_domain,
        abuse_name: non_empty_str(abuse_obj.and_then(|v| v.get("name"))),
        abuse_email: non_empty_str(abuse_obj.and_then(|v| v.get("email"))),
        abuse_phone: non_empty_str(abuse_obj.and_then(|v| v.get("phone"))),
        abuse_address: non_empty_str(abuse_obj.and_then(|v| v.get("address"))),
    };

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
        details,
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
            log::warn!("IPLocate lookup request failed: {}", err.without_url());
            return FetchOutcome::Unavailable;
        }
    };
    let status = resp.status();
    if status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        log::warn!("IPLocate API rate limited (HTTP 429)");
        return FetchOutcome::RateLimited;
    }
    if !status.is_success() {
        log::warn!("IPLocate API returned HTTP {}", status.as_u16());
        return FetchOutcome::Unavailable;
    }
    let body = match resp.json::<serde_json::Value>().await {
        Ok(v) => v,
        Err(err) => {
            log::warn!("IPLocate API JSON parse failed: {}", err.without_url());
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectionGeoRequest {
    ip: String,
}

#[derive(Default, Serialize)]
struct ConnectionGeo {
    ip: String,
    city: String,
    subdivision: String,
    country: String,
    country_code: String,
}

fn public_connection_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;

    if utils::is_private_or_special_ip(&ip.to_string()) {
        return false;
    }
    match ip {
        // Exclude protocol assignments, deprecated relays and benchmarking networks.
        IpAddr::V4(addr) => !matches!(
            addr.octets(),
            [192, 0, 0, _] | [192, 88, 99, _] | [198, 18..=19, _, _]
        ),
        IpAddr::V6(addr) => {
            let [first, second, ..] = addr.segments();
            // Only global unicast, excluding special assignments, 6to4 and documentation.
            (0x2000..=0x3fff).contains(&first)
                && !(first == 0x2001 && second <= 0x1ff)
                && first != 0x2002
                && !(first == 0x3fff && second <= 0xfff)
        }
    }
}

async fn connection_geo(state: &ApiState, raw: &str) -> ConnectionGeo {
    let Some(addr) = utils::parse_canonical_ip(raw) else {
        return ConnectionGeo::default();
    };
    let empty = ConnectionGeo {
        ip: addr.to_string(),
        ..Default::default()
    };
    if !public_connection_ip(addr) {
        return empty;
    }
    let Ok(enabled) = state.iplocate_enabled_setting().await else {
        return empty;
    };
    if enabled == Some(false) {
        return empty;
    }
    let record = if let Some(hit) = state.get_cached_ip_geo(&empty.ip).await {
        hit
    } else {
        let Ok(key) = state.try_iplocate_api_key().await else {
            return empty;
        };
        if enabled != Some(true) && key.is_none() {
            return empty;
        }
        let api_key = key.as_ref().map(|(key, _)| key.as_str());
        let FetchOutcome::Found(record) = fetch_from_iplocate(&empty.ip, api_key).await else {
            return empty;
        };
        state.put_cached_ip_geo(&record).await;
        record
    };
    ConnectionGeo {
        ip: empty.ip,
        city: record.city,
        subdivision: record.subdivision,
        country: record.country,
        country_code: record.country_code,
    }
}

#[post("/api/ip-geo/connection", format = "application/json", data = "<req>")]
async fn lookup_connection_geo(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    req: Json<ConnectionGeoRequest>,
) -> Result<Json<ConnectionGeo>, Status> {
    if !user.info.is_interactive() {
        return Err(Status::Forbidden);
    }
    Ok(Json(connection_geo(state, &req.ip).await))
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
            lookup_connection_geo,
            get_iplocate_settings,
            update_iplocate_settings
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rocket::{http::Header, local::asynchronous::Client};
    use serde_json::json;

    #[rocket::async_test]
    async fn connection_geo_requires_auth_and_returns_only_coarse_public_location() {
        let path = std::env::temp_dir().join(format!("geo-{}.sqlite3", uuid::Uuid::new_v4()));
        let state = ApiState::new_with_db(&path).await;
        for ip in ["8.8.8.8", "192.168.0.1", "198.18.0.1", "fc00::1"] {
            state
                .put_cached_ip_geo(&IpGeoRecord {
                    ip: ip.into(),
                    city: "Mountain View".into(),
                    subdivision: "California".into(),
                    country: "United States".into(),
                    country_code: "US".into(),
                    org: "Hidden".into(),
                    ..Default::default()
                })
                .await;
        }
        state
            .add_user(utils::AddUserRequest {
                name: "geo-admin".into(),
                password: "test-password".into(),
                confirm_password: "test-password".into(),
                email: "geo-admin@example.invalid".into(),
                is_admin: true,
                group_name: "Default".into(),
                role: None,
                team_guid: None,
            })
            .await
            .unwrap();
        let (_, token) = state
            .user_login(
                &"geo-admin".to_string(),
                state::UserPasswordInfo::from_password("test-password"),
                true,
            )
            .await
            .unwrap();
        let key = state
            .create_api_key(
                &state.find_session(&token).await.unwrap(),
                &serde_json::from_value(json!({"name":"test","scopes":["peers:read"]})).unwrap(),
                false,
            )
            .await
            .unwrap();
        let client = Client::tracked(mount(rocket::build().manage(state)))
            .await
            .unwrap();
        let request = || {
            client
                .post("/api/ip-geo/connection")
                .json(&json!({"ip":"[::ffff:8.8.8.8]:21116"}))
        };
        assert_eq!(request().dispatch().await.status(), Status::Unauthorized);
        let denied = request()
            .header(Header::new("X-API-Key", key.secret))
            .dispatch()
            .await;
        assert_eq!(denied.status(), Status::Forbidden);
        drop(denied);
        let hit = request()
            .header(Header::new(
                "Authorization",
                format!("Bearer {}", token.to_base64()),
            ))
            .dispatch()
            .await;
        assert_eq!(
            hit.into_json::<serde_json::Value>().await.unwrap(),
            json!({"ip":"8.8.8.8", "city":"Mountain View", "subdivision":"California",
                   "country":"United States", "country_code":"US"})
        );
        let state = client.rocket().state::<ApiState>().unwrap();
        for raw in ["::ffff:192.168.0.1", "198.18.0.1", "fc00::1", "invalid"] {
            assert!(connection_geo(state, raw).await.city.is_empty());
        }
        state
            .set_iplocate_settings(Some(false), Some("key".into()), false, false)
            .await
            .unwrap();
        assert!(connection_geo(state, "8.8.8.8").await.city.is_empty());
        drop(client);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn parses_full_iplocate_intelligence_payload() {
        let payload = json!({
            "ip": "8.8.8.8",
            "country": "United States",
            "country_code": "us",
            "is_eu": false,
            "city": "Mountain View",
            "continent": "North America",
            "latitude": 37.38605,
            "longitude": -122.08385,
            "time_zone": "America/Los_Angeles",
            "postal_code": "94035",
            "subdivision": "California",
            "currency_code": "USD",
            "calling_code": "1",
            "is_anycast": true,
            "is_satellite": false,
            "asn": {
                "asn": "AS15169",
                "route": "8.8.8.0/24",
                "netname": "GOOGLE",
                "name": "Google LLC",
                "domain": "google.com",
                "type": "hosting",
                "rir": "ARIN"
            },
            "company": {
                "name": "Google LLC",
                "domain": "google.com",
                "type": "business"
            },
            "privacy": {
                "is_abuser": false,
                "is_anonymous": true,
                "is_bogon": false,
                "is_hosting": true,
                "is_icloud_relay": false,
                "is_proxy": false,
                "is_tor": false,
                "is_vpn": false
            },
            "hosting": {
                "provider": "Google Cloud",
                "domain": "cloud.google.com"
            },
            "abuse": {
                "address": "1600 Amphitheatre Parkway, Mountain View, CA 94043, US",
                "email": "network-abuse@google.com",
                "name": "Google LLC Abuse",
                "phone": "+1-650-253-0000"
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
        assert!(rec.details.is_anonymous);
        assert!(!rec.details.is_abuser);
        assert!(!rec.details.is_tor);
        assert!(rec.details.is_anycast);
        assert_eq!(rec.details.continent, "North America");
        assert_eq!(rec.details.time_zone, "America/Los_Angeles");
        assert_eq!(rec.details.postal_code, "94035");
        assert_eq!(rec.details.asn_route, "8.8.8.0/24");
        assert_eq!(rec.details.asn_netname, "GOOGLE");
        assert_eq!(rec.details.asn_rir, "ARIN");
        assert_eq!(rec.details.asn_type, "hosting");
        assert_eq!(rec.details.company_domain, "google.com");
        assert_eq!(rec.details.hosting_provider, "Google Cloud");
        assert_eq!(rec.details.abuse_email, "network-abuse@google.com");
        assert_eq!(rec.details.abuse_phone, "+1-650-253-0000");
    }

    #[test]
    fn parses_threat_and_legacy_privacy_keys() {
        let payload = json!({
            "ip": "185.220.101.1",
            "country": "Germany",
            "country_code": "DE",
            "city": "Frankfurt",
            "asn": {
                "asn": 205100,
                "name": "F3 Netze e.V."
            },
            "privacy": {
                "is_abuser": true,
                "is_tor": true,
                "is_vpn": true,
                "is_proxy": true,
                "is_icloud_relay": true,
                "is_bogon": false
            }
        });
        let rec = parse_iplocate_response("185.220.101.1", &payload, 1_700_000_000).unwrap();
        assert_eq!(rec.asn, "AS205100");
        assert!(rec.is_vpn);
        assert!(rec.is_proxy);
        assert!(rec.details.is_abuser);
        assert!(rec.details.is_tor);
        assert!(rec.details.is_icloud_relay);
    }

    #[test]
    fn ignores_iplocate_error_payload() {
        let payload = json!({
            "error": "Rate limit exceeded"
        });
        assert!(parse_iplocate_response("8.8.8.8", &payload, 1_700_000_000).is_none());
    }
}
