//! Self-hosted TcDesk Flutter Web client serving (`/webui/`) and dynamic `/webui/network.json`.

use crate::trusted_browser_url;
use base64::prelude::{Engine as _, BASE64_STANDARD};
use rocket::{
    get,
    http::{ContentType, Header, Status},
    request::{FromRequest, Outcome, Request},
    response::Responder,
    routes, Build, Response, Rocket, State,
};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::env;
use std::io::Cursor;
use std::path::{Component, Path, PathBuf};
use utils::get_host::get_host;

#[derive(Clone, Debug)]
pub(crate) struct WebClientHost {
    root: Option<PathBuf>,
    db_dir: Option<PathBuf>,
}

impl WebClientHost {
    pub(crate) fn resolve(db_path: Option<&Path>) -> Self {
        let db_dir = db_path
            .and_then(|p| p.parent())
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf);

        if let Ok(explicit) = env::var("WEB_CLIENT_DIR") {
            let trimmed = explicit.trim();
            if !trimmed.is_empty() {
                let candidate = PathBuf::from(trimmed);
                let canonical = candidate.canonicalize().ok();
                return Self {
                    root: canonical.or(Some(candidate)),
                    db_dir,
                };
            }
        }

        let mut candidates: Vec<PathBuf> = vec![PathBuf::from("webui")];
        if let Some(ref dir) = db_dir {
            candidates.push(dir.join("webui"));
        }
        if let Ok(exe) = env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("webui"));
            }
        }

        let root = candidates
            .into_iter()
            .find(|dir| dir.join("index.html").is_file())
            .and_then(|dir| dir.canonicalize().ok());

        Self { root, db_dir }
    }

    #[cfg(test)]
    pub(crate) fn from_dir(root: PathBuf, db_dir: Option<PathBuf>) -> Self {
        Self {
            root: root.canonicalize().ok().or(Some(root)),
            db_dir,
        }
    }

    pub(crate) fn has_index(&self) -> bool {
        self.root
            .as_ref()
            .is_some_and(|dir| dir.join("index.html").is_file())
    }

    /// Resolve a request path strictly inside `self.root`, rejecting traversal and symlink escapes.
    fn resolve_asset(&self, rel: &Path) -> Option<PathBuf> {
        let root = self.root.as_ref()?.canonicalize().ok()?;
        let mut clean = PathBuf::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => {
                    if seg.to_string_lossy().contains('\0') {
                        return None;
                    }
                    clean.push(seg);
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
            }
        }
        let joined = root.join(clean);
        let canonical = joined.canonicalize().ok()?;
        if !canonical.starts_with(&root) || !canonical.is_file() {
            return None;
        }
        Some(canonical)
    }

    fn resolve_public_key(&self) -> Option<String> {
        for var in ["HBBS_KEY", "WEB_CLIENT_KEY", "KEY"] {
            if let Ok(val) = env::var(var) {
                if let Some(valid) = validate_pubkey(&val) {
                    return Some(valid);
                }
            }
        }
        let mut search_dirs: Vec<PathBuf> = vec![PathBuf::from(".")];
        if let Some(ref dir) = self.db_dir {
            search_dirs.push(dir.clone());
        }
        if let Ok(exe) = env::current_exe() {
            if let Some(dir) = exe.parent() {
                search_dirs.push(dir.to_path_buf());
            }
        }
        for dir in search_dirs {
            let candidate = dir.join("id_ed25519.pub");
            if let Ok(content) = std::fs::read_to_string(&candidate) {
                if let Some(valid) = validate_pubkey(&content) {
                    return Some(valid);
                }
            }
        }
        None
    }
}

pub(crate) fn validate_pubkey(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.len() != 44 || !trimmed.ends_with('=') {
        return None;
    }
    let decoded = BASE64_STANDARD.decode(trimmed).ok()?;
    (decoded.len() == 32).then(|| trimmed.to_string())
}

struct RequestHeaders(HashMap<String, String>);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for RequestHeaders {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let mut map = HashMap::new();
        for h in request.headers().iter() {
            map.insert(
                h.name().as_str().to_ascii_lowercase(),
                h.value().to_string(),
            );
        }
        Outcome::Success(RequestHeaders(map))
    }
}

struct WebAssetResponse {
    bytes: Vec<u8>,
    content_type: ContentType,
    cache_control: &'static str,
}

impl<'r> Responder<'r, 'static> for WebAssetResponse {
    fn respond_to(self, _: &'r Request<'_>) -> rocket::response::Result<'static> {
        Response::build()
            .header(self.content_type)
            .header(Header::new("Cache-Control", self.cache_control))
            .sized_body(self.bytes.len(), Cursor::new(self.bytes))
            .ok()
    }
}

fn content_type_for_path(path: &Path) -> ContentType {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") | Some("htm") => {
            ContentType::new("text", "html").with_params([("charset", "utf-8")])
        }
        Some("js") | Some("mjs") => {
            ContentType::new("text", "javascript").with_params([("charset", "utf-8")])
        }
        Some("wasm") => ContentType::new("application", "wasm"),
        Some("json") => ContentType::new("application", "json").with_params([("charset", "utf-8")]),
        Some("css") => ContentType::new("text", "css").with_params([("charset", "utf-8")]),
        Some("svg") => ContentType::new("image", "svg+xml"),
        Some("png") => ContentType::PNG,
        Some("jpg") | Some("jpeg") => ContentType::JPEG,
        Some("webp") => ContentType::WEBP,
        Some("ico") => ContentType::Icon,
        Some("ttf") => ContentType::new("font", "ttf"),
        Some("otf") => ContentType::new("font", "otf"),
        Some("woff") => ContentType::WOFF,
        Some("woff2") => ContentType::WOFF2,
        Some("txt") => ContentType::Plain,
        _ => ContentType::Binary,
    }
}

fn cache_control_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") | Some("htm") | Some("json") => "no-cache",
        _ => "public, max-age=86400",
    }
}

pub(crate) fn mount(rocket: Rocket<Build>, host: WebClientHost) -> Rocket<Build> {
    rocket.manage(host).mount(
        "/webui",
        routes![webui_index, webui_network_json, webui_asset,],
    )
}

#[get("/")]
async fn webui_index(host: &State<WebClientHost>) -> Result<WebAssetResponse, Status> {
    let path = host
        .resolve_asset(Path::new("index.html"))
        .ok_or(Status::NotFound)?;
    let bytes = tokio::fs::read(&path).await.map_err(|_| Status::NotFound)?;
    Ok(WebAssetResponse {
        bytes,
        content_type: content_type_for_path(&path),
        cache_control: "no-cache",
    })
}

/// Serves static `/webui/network.json` when it contains non-empty configuration keys;
/// otherwise dynamically generates connection defaults from the server origin and public key.
#[get("/network.json", rank = 1)]
async fn webui_network_json(
    host: &State<WebClientHost>,
    headers: RequestHeaders,
) -> Result<WebAssetResponse, Status> {
    if !host.has_index() {
        return Err(Status::NotFound);
    }
    if let Some(static_path) = host.resolve_asset(Path::new("network.json")) {
        if let Ok(raw) = tokio::fs::read(&static_path).await {
            if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(&raw) {
                if !map.is_empty() {
                    return Ok(WebAssetResponse {
                        bytes: raw,
                        content_type: ContentType::new("application", "json")
                            .with_params([("charset", "utf-8")]),
                        cache_control: "no-store",
                    });
                }
            }
        }
    }

    let mut payload = Map::new();
    let origin = get_host(headers.0);
    let parsed_origin = trusted_browser_url(&origin);
    let api_server = env::var("WEB_CLIENT_API_SERVER")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            parsed_origin
                .as_ref()
                .map(|u| u.origin().ascii_serialization())
        });

    if let Some(api) = api_server.clone() {
        payload.insert("api-server".to_string(), Value::String(api));
    }

    if let Some(key) = host.resolve_public_key() {
        let ws_scheme = parsed_origin
            .as_ref()
            .map(|u| if u.scheme() == "https" { "wss" } else { "ws" })
            .unwrap_or("wss");
        let host_port = parsed_origin.as_ref().and_then(|u| {
            let h = u.host_str()?;
            Some(match u.port() {
                Some(p) => format!("{h}:{p}"),
                None => h.to_string(),
            })
        });

        let id_server = env::var("WEB_CLIENT_ID_SERVER")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                host_port
                    .as_ref()
                    .map(|hp| format!("{ws_scheme}://{hp}/ws/id"))
            });
        let relay_server = env::var("WEB_CLIENT_RELAY_SERVER")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                host_port
                    .as_ref()
                    .map(|hp| format!("{ws_scheme}://{hp}/ws/relay"))
            });

        if let Some(id_ws) = id_server {
            payload.insert("custom-rendezvous-server".to_string(), Value::String(id_ws));
        }
        if let Some(relay_ws) = relay_server {
            payload.insert("relay-server".to_string(), Value::String(relay_ws));
        }
        payload.insert("key".to_string(), Value::String(key));
        if let Ok(port) = env::var("WEB_CLIENT_WS_PORT") {
            let trimmed = port.trim();
            if !trimmed.is_empty() {
                payload.insert(
                    "websocket-port".to_string(),
                    Value::String(trimmed.to_string()),
                );
            }
        }
    }

    let bytes = serde_json::to_vec(&Value::Object(payload)).unwrap_or_else(|_| b"{}".to_vec());
    Ok(WebAssetResponse {
        bytes,
        content_type: ContentType::new("application", "json").with_params([("charset", "utf-8")]),
        cache_control: "no-store",
    })
}

#[get("/<path..>", rank = 2)]
async fn webui_asset(
    host: &State<WebClientHost>,
    path: PathBuf,
) -> Result<WebAssetResponse, Status> {
    let file_path = host.resolve_asset(&path).ok_or(Status::NotFound)?;
    let bytes = tokio::fs::read(&file_path)
        .await
        .map_err(|_| Status::NotFound)?;
    Ok(WebAssetResponse {
        bytes,
        content_type: content_type_for_path(&file_path),
        cache_control: cache_control_for_path(&file_path),
    })
}

/// Computes the web client URL for `GET /api/webclient`:
/// 1. Explicit validated `WEB_CLIENT_URL` env override.
/// 2. Self-hosted `<origin>/webui/` (or `/webui/`) when `webui/index.html` is present.
/// 3. `None` otherwise.
pub(crate) fn resolve_webclient_url(
    host: &WebClientHost,
    headers: &HashMap<String, String>,
) -> Option<String> {
    if let Some(explicit) = crate::configured_web_client() {
        return Some(explicit);
    }
    if !host.has_index() {
        return None;
    }
    let origin = get_host(headers.clone());
    if let Some(valid) = trusted_browser_url(&origin) {
        return Some(format!("{}/webui/", valid.origin().ascii_serialization()));
    }
    Some("/webui/".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rocket::{http::Header, local::asynchronous::Client};
    use uuid::Uuid;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("tcdesk-webui-{label}-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[rocket::async_test]
    async fn serves_assets_mime_types_dynamic_network_json_and_blocks_escapes() {
        let dir = TempDir::new("host");
        let webui = dir.0.join("webui");
        std::fs::create_dir_all(webui.join("js")).unwrap();
        std::fs::write(
            webui.join("index.html"),
            "<!doctype html><title>TcDesk Web</title>",
        )
        .unwrap();
        std::fs::write(webui.join("js/app.mjs"), "export const ok = true;").unwrap();
        std::fs::write(webui.join("codec.wasm"), [0x00, 0x61, 0x73, 0x6d]).unwrap();
        // Ship empty {} network.json just like Flutter's default checkout.
        std::fs::write(webui.join("network.json"), "{}").unwrap();
        // Seed a valid 32-byte base64 Ed25519 public key in db_dir.
        let fake_key = BASE64_STANDARD.encode([7u8; 32]);
        std::fs::write(dir.0.join("id_ed25519.pub"), &fake_key).unwrap();
        // Outside file that symlink escape must never read.
        let secret_file = dir.0.join("secret.txt");
        std::fs::write(&secret_file, "top-secret").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&secret_file, webui.join("escape.txt")).unwrap();

        let host = WebClientHost::from_dir(webui.clone(), Some(dir.0.clone()));
        assert!(host.has_index());
        let client = Client::tracked(mount(rocket::build(), host)).await.unwrap();

        // /webui serves index.html (both /webui and /webui/ work cleanly)
        let res = client.get("/webui/").dispatch().await;
        assert_eq!(res.status(), Status::Ok);
        assert_eq!(res.headers().get_one("Cache-Control"), Some("no-cache"));
        assert!(res.into_string().await.unwrap().contains("TcDesk Web"));

        // MIME types for .mjs and .wasm
        let res = client.get("/webui/js/app.mjs").dispatch().await;
        assert_eq!(res.status(), Status::Ok);
        assert!(res
            .headers()
            .get_one("Content-Type")
            .unwrap()
            .starts_with("text/javascript"));

        let res = client.get("/webui/codec.wasm").dispatch().await;
        assert_eq!(res.status(), Status::Ok);
        assert_eq!(
            res.headers().get_one("Content-Type"),
            Some("application/wasm")
        );

        // Missing asset returns 404 (not index.html)
        let res = client.get("/webui/missing.js").dispatch().await;
        assert_eq!(res.status(), Status::NotFound);

        // Symlink escape returns 404
        #[cfg(unix)]
        {
            let res = client.get("/webui/escape.txt").dispatch().await;
            assert_eq!(res.status(), Status::NotFound);
        }

        // Dynamic network.json overrides empty {} using origin + id_ed25519.pub
        let res = client
            .get("/webui/network.json")
            .header(Header::new("Host", "rd.tonycloud.org:21111"))
            .header(Header::new("X-Forwarded-Proto", "https"))
            .dispatch()
            .await;
        assert_eq!(res.status(), Status::Ok);
        assert_eq!(res.headers().get_one("Cache-Control"), Some("no-store"));
        let net: Value = serde_json::from_str(&res.into_string().await.unwrap()).unwrap();
        assert_eq!(net["api-server"], "https://rd.tonycloud.org:21111");
        assert_eq!(
            net["custom-rendezvous-server"],
            "wss://rd.tonycloud.org:21111/ws/id"
        );
        assert_eq!(net["relay-server"], "wss://rd.tonycloud.org:21111/ws/relay");
        assert_eq!(net["key"], fake_key);

        // Non-empty static network.json takes precedence.
        std::fs::write(
            webui.join("network.json"),
            r#"{"api-server":"https://custom.example"}"#,
        )
        .unwrap();
        let res = client.get("/webui/network.json").dispatch().await;
        let net: Value = serde_json::from_str(&res.into_string().await.unwrap()).unwrap();
        assert_eq!(net["api-server"], "https://custom.example");
        assert!(net.get("key").is_none());
    }
}
