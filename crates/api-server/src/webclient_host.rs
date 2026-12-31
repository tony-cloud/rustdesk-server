//! Self-hosted TcDesk Flutter Web client serving (`/webui/`) and dynamic `/webui/network.json`.

use crate::{trusted_browser_url, AuthenticatedAdmin, AuthenticatedUser};
use base64::prelude::{Engine as _, BASE64_STANDARD};
use flate2::read::GzDecoder;
use rocket::{
    data::{Data, ToByteUnit},
    delete, get,
    http::{ContentType, Header, Status},
    post,
    request::{FromRequest, Outcome, Request},
    response::{status::Custom, Responder},
    routes,
    serde::json::Json,
    Build, Response, Rocket, State,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use state::ApiState;
use std::collections::HashMap;
use std::env;
use std::io::Cursor;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tar::Archive;
use utils::{get_host::get_host, Token};
use uuid::Uuid;

const MAX_WEBCLIENT_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;
const MAX_WEBCLIENT_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024;
const MAX_WEBCLIENT_FILES: usize = 16384;
const HANDOFF_TTL: Duration = Duration::from_secs(60);
const MAX_PENDING_HANDOFFS: usize = 1024;

#[derive(Clone, Debug, Serialize)]
struct WebClientNetworkInfo {
    issuer: Option<String>,
    rendezvous: Option<String>,
    relay: Option<String>,
    key: Option<String>,
    ws_port: Option<String>,
}

struct HandoffEntry {
    access_token: String,
    user: Value,
    network: WebClientNetworkInfo,
    expires_at: Instant,
}

#[derive(Default)]
struct HandoffStore {
    entries: Mutex<HashMap<String, HandoffEntry>>,
}

impl HandoffStore {
    fn issue(&self, entry: HandoffEntry) -> String {
        let code = Token::new_random().to_base64();
        let now = Instant::now();
        if let Ok(mut map) = self.entries.lock() {
            map.retain(|_, v| v.expires_at > now);
            if map.len() >= MAX_PENDING_HANDOFFS {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest_key);
                }
            }
            map.insert(code.clone(), entry);
        }
        code
    }

    fn redeem(&self, code: &str) -> Option<HandoffEntry> {
        let now = Instant::now();
        let mut map = self.entries.lock().ok()?;
        map.retain(|_, v| v.expires_at > now);
        map.remove(code).filter(|entry| entry.expires_at > now)
    }
}

#[derive(Clone, Debug)]
pub(crate) struct WebClientHost {
    root: Arc<RwLock<Option<PathBuf>>>,
    install_target: PathBuf,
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
                let root = canonical
                    .clone()
                    .filter(|p| p.join("index.html").is_file())
                    .or_else(|| {
                        candidate
                            .join("index.html")
                            .is_file()
                            .then(|| candidate.clone())
                    });
                return Self {
                    root: Arc::new(RwLock::new(root)),
                    install_target: candidate,
                    db_dir,
                };
            }
        }

        let install_target = db_dir
            .as_ref()
            .map(|dir| dir.join("webui"))
            .unwrap_or_else(|| PathBuf::from("webui"));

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

        Self {
            root: Arc::new(RwLock::new(root)),
            install_target,
            db_dir,
        }
    }

    #[cfg(test)]
    pub(crate) fn from_dir(root: PathBuf, db_dir: Option<PathBuf>) -> Self {
        let resolved = root.canonicalize().ok().or_else(|| Some(root.clone()));
        Self {
            root: Arc::new(RwLock::new(resolved)),
            install_target: root,
            db_dir,
        }
    }

    fn current_root(&self) -> Option<PathBuf> {
        self.root.read().ok().and_then(|g| g.clone())
    }

    pub(crate) fn has_index(&self) -> bool {
        self.current_root()
            .is_some_and(|dir| dir.join("index.html").is_file())
    }

    /// Resolve a request path strictly inside `self.root`, rejecting traversal and symlink escapes.
    fn resolve_asset(&self, rel: &Path) -> Option<PathBuf> {
        let root = self.current_root()?.canonicalize().ok()?;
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

    async fn hosted_build(&self) -> Option<WebClientBuild> {
        use tokio::io::AsyncReadExt;

        if !self.has_index() {
            return None;
        }
        let path = self.resolve_asset(Path::new("version.json"))?;
        let file = tokio::fs::File::open(path).await.ok()?;
        let mut bytes = Vec::new();
        file.take(4097).read_to_end(&mut bytes).await.ok()?;
        if bytes.len() > 4096 {
            return None;
        }
        let mut build: WebClientBuild = serde_json::from_slice(&bytes).ok()?;
        let version = &build.version;
        let core = version.split(['-', '+']).next()?;
        if version.len() > 64
            || !version
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b))
            || core.split('.').count() != 3
            || !core.split('.').all(|part| part.parse::<u32>().is_ok())
        {
            return None;
        }
        build.build_id = build
            .build_id
            .filter(|id| id.len() == 12 && id.bytes().all(|b| b.is_ascii_hexdigit()));
        build.matches_baseline = version == crate::CLIENT_RELEASE_VERSION;
        Some(build)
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

    fn install_tar_gz(&self, archive_bytes: &[u8]) -> Result<usize, (Status, &'static str)> {
        if archive_bytes.is_empty() {
            return Err((Status::BadRequest, "empty_archive"));
        }
        if archive_bytes.len() > MAX_WEBCLIENT_ARCHIVE_BYTES {
            return Err((Status::PayloadTooLarge, "payload_too_large"));
        }

        let parent = self
            .install_target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)
            .map_err(|_| (Status::InternalServerError, "storage_unavailable"))?;

        let stage_dir = parent.join(format!(".webui-stage-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&stage_dir)
            .map_err(|_| (Status::InternalServerError, "storage_unavailable"))?;

        let extract_result = (|| -> Result<usize, (Status, &'static str)> {
            let decoder = GzDecoder::new(Cursor::new(archive_bytes));
            let mut archive = Archive::new(decoder);
            let entries = archive
                .entries()
                .map_err(|_| (Status::BadRequest, "invalid_archive"))?;

            let mut files: Vec<(PathBuf, Vec<u8>)> = Vec::new();
            let mut total_bytes: u64 = 0;

            for entry in entries {
                let mut entry = entry.map_err(|_| (Status::BadRequest, "invalid_archive"))?;
                let etype = entry.header().entry_type();
                if etype.is_dir()
                    || etype.is_pax_global_extensions()
                    || etype.is_pax_local_extensions()
                    || etype.is_gnu_longname()
                {
                    continue;
                }
                if !etype.is_file() {
                    return Err((Status::BadRequest, "unsupported_entry_type"));
                }
                let raw_path = entry
                    .path()
                    .map_err(|_| (Status::BadRequest, "invalid_archive"))?;
                let mut clean = PathBuf::new();
                for comp in raw_path.components() {
                    match comp {
                        Component::Normal(seg) => {
                            let s = seg.to_string_lossy();
                            if s.contains('\0') {
                                return Err((Status::BadRequest, "invalid_path"));
                            }
                            clean.push(seg);
                        }
                        Component::CurDir => {}
                        Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                            return Err((Status::BadRequest, "invalid_path"));
                        }
                    }
                }
                if clean.as_os_str().is_empty() {
                    continue;
                }
                if files.len() >= MAX_WEBCLIENT_FILES {
                    return Err((Status::BadRequest, "too_many_files"));
                }
                let size = entry.size();
                total_bytes = total_bytes.saturating_add(size);
                if total_bytes > MAX_WEBCLIENT_EXTRACTED_BYTES {
                    return Err((Status::PayloadTooLarge, "extracted_too_large"));
                }
                let mut data = Vec::with_capacity(size.min(4 * 1024 * 1024) as usize);
                std::io::Read::read_to_end(&mut entry, &mut data)
                    .map_err(|_| (Status::BadRequest, "invalid_archive"))?;
                files.push((clean, data));
            }

            if files.is_empty() {
                return Err((Status::BadRequest, "empty_archive"));
            }

            let has_root_index = files.iter().any(|(p, _)| p == Path::new("index.html"));
            let strip_prefix: Option<PathBuf> = if !has_root_index {
                let first_top = files[0]
                    .0
                    .components()
                    .next()
                    .map(|c| PathBuf::from(c.as_os_str()));
                if let Some(ref top) = first_top {
                    let all_under_top = files.iter().all(|(p, _)| p.starts_with(top) && p != top);
                    let has_nested_index = files.iter().any(|(p, _)| p == &top.join("index.html"));
                    if all_under_top && has_nested_index {
                        Some(top.clone())
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            let mut has_index = false;
            let mut written = 0usize;
            for (path, data) in files {
                let rel = match &strip_prefix {
                    Some(prefix) => path
                        .strip_prefix(prefix)
                        .map(Path::to_path_buf)
                        .map_err(|_| (Status::BadRequest, "invalid_path"))?,
                    None => path,
                };
                if rel == Path::new("index.html") {
                    has_index = true;
                }
                let dest = stage_dir.join(&rel);
                if let Some(p) = dest.parent() {
                    std::fs::create_dir_all(p)
                        .map_err(|_| (Status::InternalServerError, "storage_unavailable"))?;
                }
                std::fs::write(&dest, &data)
                    .map_err(|_| (Status::InternalServerError, "storage_unavailable"))?;
                written += 1;
            }

            if !has_index {
                return Err((Status::BadRequest, "missing_index_html"));
            }

            let target = &self.install_target;
            let backup = parent.join(format!(".webui-old-{}", Uuid::new_v4()));
            let had_old = target.exists();
            if had_old {
                std::fs::rename(target, &backup)
                    .map_err(|_| (Status::InternalServerError, "swap_failed"))?;
            }
            if std::fs::rename(&stage_dir, target).is_err() {
                if had_old {
                    let _ = std::fs::rename(&backup, target);
                }
                return Err((Status::InternalServerError, "swap_failed"));
            }
            if had_old {
                let _ = std::fs::remove_dir_all(&backup);
            }
            let canonical = target.canonicalize().ok().or_else(|| Some(target.clone()));
            if let Ok(mut guard) = self.root.write() {
                *guard = canonical;
            }
            Ok(written)
        })();

        if extract_result.is_err() {
            let _ = std::fs::remove_dir_all(&stage_dir);
        }
        extract_result
    }

    fn remove_installed(&self) -> Result<(), (Status, &'static str)> {
        if self.install_target.exists() {
            std::fs::remove_dir_all(&self.install_target)
                .map_err(|_| (Status::InternalServerError, "remove_failed"))?;
        }
        if let Ok(mut guard) = self.root.write() {
            *guard = None;
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
struct WebClientBuild {
    version: String,
    build_id: Option<String>,
    #[serde(skip_deserializing)]
    matches_baseline: bool,
}

#[derive(Serialize)]
struct WebClientStatusResponse {
    baseline_version: &'static str,
    hosted_build: Option<WebClientBuild>,
    hosted: bool,
    external_url: Option<String>,
    active_url: Option<String>,
    has_public_key: bool,
}

#[get("/status")]
async fn admin_webclient_status(
    _admin: AuthenticatedAdmin,
    host: &State<WebClientHost>,
    headers: RequestHeaders,
) -> Json<WebClientStatusResponse> {
    let external_url = crate::configured_web_client();
    let hosted = host.has_index();
    let active_url = resolve_webclient_url(host, &headers.0);
    Json(WebClientStatusResponse {
        baseline_version: crate::CLIENT_RELEASE_VERSION,
        hosted_build: host.hosted_build().await,
        hosted,
        external_url,
        active_url,
        has_public_key: host.resolve_public_key().is_some(),
    })
}

#[post("/upload", data = "<data>")]
async fn admin_webclient_upload(
    _admin: AuthenticatedAdmin,
    host: &State<WebClientHost>,
    headers: RequestHeaders,
    data: Data<'_>,
) -> Result<Json<Value>, Custom<Json<Value>>> {
    let stream = data.open((MAX_WEBCLIENT_ARCHIVE_BYTES + 1).bytes());
    let bytes = stream.into_bytes().await.map_err(|_| {
        Custom(
            Status::BadRequest,
            Json(json!({ "error": "Failed to read upload body.", "code": "read_failed" })),
        )
    })?;
    if !bytes.is_complete() || bytes.len() > MAX_WEBCLIENT_ARCHIVE_BYTES {
        return Err(Custom(
            Status::PayloadTooLarge,
            Json(
                json!({ "error": "Web client archive exceeds 128 MiB limit.", "code": "payload_too_large" }),
            ),
        ));
    }
    let host_clone = host.inner().clone();
    let raw = bytes.into_inner();
    let files_written = tokio::task::spawn_blocking(move || host_clone.install_tar_gz(&raw))
        .await
        .map_err(|_| {
            Custom(
                Status::InternalServerError,
                Json(json!({ "error": "Upload task failed.", "code": "internal_error" })),
            )
        })?
        .map_err(|(status, code)| {
            Custom(
                status,
                Json(json!({ "error": format!("Web client upload failed: {code}"), "code": code })),
            )
        })?;

    Ok(Json(json!({
        "hosted": true,
        "files": files_written,
        "baseline_version": crate::CLIENT_RELEASE_VERSION,
        "hosted_build": host.hosted_build().await,
        "active_url": resolve_webclient_url(host, &headers.0),
    })))
}

#[delete("/")]
async fn admin_webclient_delete(
    _admin: AuthenticatedAdmin,
    host: &State<WebClientHost>,
    headers: RequestHeaders,
) -> Result<Json<Value>, Custom<Json<Value>>> {
    let host_clone = host.inner().clone();
    tokio::task::spawn_blocking(move || host_clone.remove_installed())
        .await
        .map_err(|_| {
            Custom(
                Status::InternalServerError,
                Json(json!({ "error": "Delete task failed.", "code": "internal_error" })),
            )
        })?
        .map_err(|(status, code)| {
            Custom(
                status,
                Json(json!({ "error": format!("Failed to remove web client: {code}"), "code": code })),
            )
        })?;
    Ok(Json(json!({
        "hosted": host.has_index(),
        "active_url": resolve_webclient_url(host, &headers.0),
    })))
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
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        if matches!(
            name,
            "flutter_service_worker.js" | "flutter_bootstrap.js" | "sw_cleanup.js" | "version.json"
        ) {
            return "no-cache";
        }
    }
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
    rocket
        .manage(host)
        .manage(HandoffStore::default())
        .mount(
            "/webui",
            routes![webui_index, webui_network_json, webui_asset,],
        )
        .mount(
            "/api/admin/webclient",
            routes![
                admin_webclient_status,
                admin_webclient_upload,
                admin_webclient_delete,
            ],
        )
        .mount(
            "/api/webclient",
            routes![
                webclient_handoff_info,
                webclient_handoff_issue,
                webclient_handoff_redeem,
            ],
        )
}

fn resolve_webclient_network(
    host: &WebClientHost,
    headers: &HashMap<String, String>,
) -> WebClientNetworkInfo {
    let origin = get_host(headers.clone());
    let parsed_origin = trusted_browser_url(&origin);
    let issuer = env::var("WEB_CLIENT_API_SERVER")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            parsed_origin
                .as_ref()
                .map(|u| u.origin().ascii_serialization())
        });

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

    let rendezvous = env::var("WEB_CLIENT_ID_SERVER")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            host_port
                .as_ref()
                .map(|hp| format!("{ws_scheme}://{hp}/ws/id"))
        });
    let relay = env::var("WEB_CLIENT_RELAY_SERVER")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            host_port
                .as_ref()
                .map(|hp| format!("{ws_scheme}://{hp}/ws/relay"))
        });
    let key = host.resolve_public_key();
    let ws_port = env::var("WEB_CLIENT_WS_PORT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    WebClientNetworkInfo {
        issuer,
        rendezvous,
        relay,
        key,
        ws_port,
    }
}

#[get("/handoff-info")]
async fn webclient_handoff_info(
    _user: AuthenticatedUser,
    host: &State<WebClientHost>,
    headers: RequestHeaders,
) -> Json<Value> {
    let network = resolve_webclient_network(host, &headers.0);
    let webclient_url = resolve_webclient_url(host, &headers.0);
    Json(json!({
        "issuer": network.issuer,
        "rendezvous": network.rendezvous,
        "relay": network.relay,
        "key": network.key,
        "webclient_url": webclient_url,
    }))
}

#[post("/handoff")]
async fn webclient_handoff_issue(
    user: AuthenticatedUser,
    state: &State<ApiState>,
    host: &State<WebClientHost>,
    handoffs: &State<HandoffStore>,
    headers: RequestHeaders,
) -> Result<Json<Value>, Custom<Json<Value>>> {
    if !user.info.is_interactive() {
        return Err(Custom(
            Status::Forbidden,
            Json(json!({ "error": "Interactive session required for web client handoff." })),
        ));
    }
    let network = resolve_webclient_network(host, &headers.0);
    let webclient_url = resolve_webclient_url(host, &headers.0);
    let profile = state.user_profile(&user.info.user_id).await;
    let user_payload = json!({
        "name": user.info.username,
        "email": profile.as_ref().map(|p| p.email.clone()).unwrap_or_default(),
        "status": 1,
        "is_admin": user.info.admin,
    });
    let code = handoffs.issue(HandoffEntry {
        access_token: user.info.access_token.to_base64(),
        user: user_payload,
        network: network.clone(),
        expires_at: Instant::now() + HANDOFF_TTL,
    });
    Ok(Json(json!({
        "code": code,
        "expires_in": HANDOFF_TTL.as_secs(),
        "issuer": network.issuer,
        "rendezvous": network.rendezvous,
        "relay": network.relay,
        "key": network.key,
        "webclient_url": webclient_url,
    })))
}

#[derive(Deserialize)]
struct HandoffRedeemRequest {
    code: String,
}

#[post("/handoff/redeem", format = "json", data = "<request>")]
async fn webclient_handoff_redeem(
    handoffs: &State<HandoffStore>,
    request: Json<HandoffRedeemRequest>,
) -> Result<WebAssetResponse, Custom<Json<Value>>> {
    let code = request.code.trim();
    if code.is_empty() || code.len() > 256 {
        return Err(Custom(
            Status::Unauthorized,
            Json(json!({ "error": "Invalid or expired handoff code." })),
        ));
    }
    let Some(entry) = handoffs.redeem(code) else {
        return Err(Custom(
            Status::Unauthorized,
            Json(json!({ "error": "Invalid or expired handoff code." })),
        ));
    };
    let payload = json!({
        "access_token": entry.access_token,
        "user": entry.user,
        "issuer": entry.network.issuer,
        "rendezvous": entry.network.rendezvous,
        "relay": entry.network.relay,
        "key": entry.network.key,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
    Ok(WebAssetResponse {
        bytes,
        content_type: ContentType::new("application", "json").with_params([("charset", "utf-8")]),
        cache_control: "no-store",
    })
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
    let network = resolve_webclient_network(host, &headers.0);

    if let Some(api) = network.issuer {
        payload.insert("api-server".to_string(), Value::String(api));
    }

    if let Some(key) = network.key {
        if let Some(id_ws) = network.rendezvous {
            payload.insert("custom-rendezvous-server".to_string(), Value::String(id_ws));
        }
        if let Some(relay_ws) = network.relay {
            payload.insert("relay-server".to_string(), Value::String(relay_ws));
        }
        payload.insert("key".to_string(), Value::String(key));
        if let Some(port) = network.ws_port {
            payload.insert("websocket-port".to_string(), Value::String(port));
        }
    }

    let bytes = serde_json::to_vec(&Value::Object(payload)).unwrap_or_else(|_| b"{}".to_vec());
    Ok(WebAssetResponse {
        bytes,
        content_type: ContentType::new("application", "json").with_params([("charset", "utf-8")]),
        cache_control: "no-store",
    })
}

struct AcceptsGzip(bool);

#[rocket::async_trait]
impl<'r> FromRequest<'r> for AcceptsGzip {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let mut gzip = None;
        let mut wildcard = None;
        let mut identity = None;
        for item in request
            .headers()
            .get("Accept-Encoding")
            .flat_map(|h| h.split(','))
        {
            let (coding, weight) = item.split_once(';').map_or((item, 1.0), |(coding, param)| {
                let weight = param
                    .split_once('=')
                    .filter(|(name, _)| name.trim().eq_ignore_ascii_case("q"))
                    .and_then(|(_, value)| value.trim().parse::<f32>().ok())
                    .filter(|q| (0.0..=1.0).contains(q))
                    .unwrap_or(0.0);
                (coding, weight)
            });
            let coding = coding.trim();
            if coding.eq_ignore_ascii_case("gzip") {
                gzip = Some(weight);
            } else if coding == "*" {
                wildcard = Some(weight);
            } else if coding.eq_ignore_ascii_case("identity") {
                identity = Some(weight);
            }
        }
        let quality = gzip.or(wildcard).unwrap_or(0.0);
        Outcome::Success(Self(quality > 0.0 && quality >= identity.unwrap_or(0.0)))
    }
}

struct StaticAsset {
    asset: WebAssetResponse,
    vary_encoding: bool,
    gzip: bool,
}

impl<'r> Responder<'r, 'static> for StaticAsset {
    fn respond_to(self, request: &'r Request<'_>) -> rocket::response::Result<'static> {
        let mut response = self.asset.respond_to(request)?;
        if self.vary_encoding {
            response.adjoin_header(Header::new("Vary", "Accept-Encoding"));
        }
        if self.gzip {
            response.set_header(Header::new("Content-Encoding", "gzip"));
        }
        Ok(response)
    }
}

#[get("/<path..>", rank = 2)]
async fn webui_asset(
    host: &State<WebClientHost>,
    path: PathBuf,
    accepts: AcceptsGzip,
) -> Result<StaticAsset, Status> {
    let file_path = host.resolve_asset(&path).ok_or(Status::NotFound)?;
    let vary_encoding = match path.extension().and_then(|ext| ext.to_str()) {
        Some("js" | "mjs" | "wasm" | "ttf" | "otf") => true,
        Some("json") => path.parent() == Some(Path::new("js/dist/locales")),
        _ => false,
    };
    let mut compressed = None;
    if vary_encoding && accepts.0 {
        let mut sidecar = path.into_os_string();
        sidecar.push(".gz");
        if let Some(file) = host.resolve_asset(Path::new(&sidecar)) {
            compressed = tokio::fs::read(file)
                .await
                .ok()
                .filter(|bytes| bytes.starts_with(&[0x1f, 0x8b, 0x08]));
        }
    }
    let gzip = compressed.is_some();
    let bytes = match compressed {
        Some(bytes) => bytes,
        None => tokio::fs::read(&file_path)
            .await
            .map_err(|_| Status::NotFound)?,
    };
    Ok(StaticAsset {
        asset: WebAssetResponse {
            bytes,
            content_type: content_type_for_path(&file_path),
            cache_control: cache_control_for_path(&file_path),
        },
        vary_encoding,
        gzip,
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
        let api_state = ApiState::new_with_db(dir.0.join("db.sqlite3")).await;
        let client = Client::tracked(mount(rocket::build().manage(api_state), host))
            .await
            .unwrap();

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

    #[rocket::async_test]
    async fn negotiates_precompressed_assets_and_falls_back_to_identity() {
        use flate2::{read::GzEncoder, Compression};
        use std::io::Read;

        let dir = TempDir::new("gzip");
        let raw = b"console.log('hello')";
        let mut encoded = Vec::new();
        GzEncoder::new(&raw[..], Compression::default())
            .read_to_end(&mut encoded)
            .unwrap();
        std::fs::write(dir.0.join("flutter_bootstrap.js"), raw).unwrap();
        let sidecar = dir.0.join("flutter_bootstrap.js.gz");
        std::fs::write(&sidecar, &encoded).unwrap();
        let host = WebClientHost::from_dir(dir.0.clone(), None);
        let server = rocket::build()
            .manage(host)
            .mount("/webui", routes![webui_asset]);
        let client = Client::tracked(server).await.unwrap();
        let url = "/webui/flutter_bootstrap.js";
        for (headers, gzip) in [
            (vec![], false),
            (vec!["br", "GZip; q=0.5"], true),
            (vec!["*"], true),
            (vec!["gzip;q=0", "*;q=1"], false),
            (vec!["identity;q=1, gzip;q=0.1"], false),
        ] {
            let mut request = client.get(url);
            for header in headers {
                request = request.header(Header::new("Accept-Encoding", header));
            }
            let res = request.dispatch().await;
            assert_eq!(res.status(), Status::Ok);
            assert_eq!(res.headers().get_one("Vary"), Some("Accept-Encoding"));
            assert_eq!(res.headers().get_one("Cache-Control"), Some("no-cache"));
            let mime = res.headers().get_one("Content-Type").unwrap();
            assert!(mime.starts_with("text/javascript"));
            assert_eq!(
                res.headers().get_one("Content-Encoding"),
                gzip.then_some("gzip")
            );
            let bytes = res.into_bytes().await.unwrap();
            if gzip {
                let mut decoded = Vec::new();
                GzDecoder::new(&bytes[..])
                    .read_to_end(&mut decoded)
                    .unwrap();
                assert_eq!(decoded, &raw[..]);
            } else {
                assert_eq!(bytes, &raw[..]);
            }
        }
        std::fs::remove_file(sidecar).unwrap();
        let res = client
            .get(url)
            .header(Header::new("Accept-Encoding", "gzip"))
            .dispatch()
            .await;
        assert!(res.headers().get_one("Content-Encoding").is_none());
        assert_eq!(res.into_bytes().await.unwrap(), &raw[..]);
    }

    #[rocket::async_test]
    async fn install_tar_gz_strips_top_dir_blocks_missing_index_and_removes_cleanly() {
        use flate2::{write::GzEncoder, Compression};
        use tar::{Builder, Header as TarHeader};

        fn make_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
            let mut enc = GzEncoder::new(Vec::new(), Compression::default());
            {
                let mut builder = Builder::new(&mut enc);
                for (path, bytes) in entries {
                    let mut header = TarHeader::new_gnu();
                    header.set_size(bytes.len() as u64);
                    header.set_mode(0o644);
                    header.set_cksum();
                    builder.append_data(&mut header, *path, *bytes).unwrap();
                }
                builder.finish().unwrap();
            }
            enc.finish().unwrap()
        }

        let dir = TempDir::new("upload");
        let target = dir.0.join("webui");
        let host = WebClientHost {
            root: Arc::new(RwLock::new(None)),
            install_target: target.clone(),
            db_dir: Some(dir.0.clone()),
        };
        assert!(!host.has_index());

        // Reject archive without index.html.
        let no_index = make_tar_gz(&[("app.js", b"console.log(1)")]);
        assert_eq!(
            host.install_tar_gz(&no_index),
            Err((Status::BadRequest, "missing_index_html"))
        );
        assert!(!host.has_index());

        // Accept archive with single top-level directory and serve immediately.
        let valid = make_tar_gz(&[
            (
                "tcdesk-web/index.html",
                b"<!doctype html><title>Uploaded</title>",
            ),
            ("tcdesk-web/main.dart.js", b"// bundle"),
        ]);
        assert_eq!(host.install_tar_gz(&valid), Ok(2));
        assert!(host.has_index());
        assert!(host.resolve_asset(Path::new("index.html")).is_some());
        assert!(host.resolve_asset(Path::new("main.dart.js")).is_some());

        assert!(host.hosted_build().await.is_none());
        let metadata = json!({
            "version": crate::CLIENT_RELEASE_VERSION,
            "build_id": "012345abcdef",
        });
        let matching = make_tar_gz(&[
            ("web/index.html", b"index"),
            ("web/version.json", metadata.to_string().as_bytes()),
        ]);
        host.install_tar_gz(&matching).unwrap();
        let build = host.hosted_build().await.unwrap();
        assert_eq!(build.version, crate::CLIENT_RELEASE_VERSION);
        assert_eq!(build.build_id.as_deref(), Some("012345abcdef"));
        assert!(build.matches_baseline);

        let older = make_tar_gz(&[
            ("index.html", b"index"),
            (
                "version.json",
                br#"{"version":"1.5.4","matches_baseline":true}"#,
            ),
        ]);
        host.install_tar_gz(&older).unwrap();
        let build = host.hosted_build().await.unwrap();
        assert_eq!(build.version, "1.5.4");
        assert!(!build.matches_baseline);
        std::fs::write(target.join("version.json"), b"{}").unwrap();
        assert!(host.hosted_build().await.is_none());

        // Removal clears the bundle immediately.
        assert_eq!(host.remove_installed(), Ok(()));
        assert!(!host.has_index());
        assert!(host.hosted_build().await.is_none());
    }

    #[test]
    fn handoff_store_codes_are_single_use_and_expire() {
        let store = HandoffStore::default();
        let network = WebClientNetworkInfo {
            issuer: Some("https://rd.example.com:21111".into()),
            rendezvous: Some("wss://rd.example.com:21111/ws/id".into()),
            relay: Some("wss://rd.example.com:21111/ws/relay".into()),
            key: Some("fake-key".into()),
            ws_port: None,
        };
        let code = store.issue(HandoffEntry {
            access_token: "tok-123".into(),
            user: json!({ "name": "tony", "is_admin": true }),
            network: network.clone(),
            expires_at: Instant::now() + HANDOFF_TTL,
        });
        let redeemed = store.redeem(&code).expect("first redeem succeeds");
        assert_eq!(redeemed.access_token, "tok-123");
        assert_eq!(redeemed.user["name"], "tony");
        assert!(store.redeem(&code).is_none(), "second redeem must fail");

        let expired = store.issue(HandoffEntry {
            access_token: "tok-old".into(),
            user: json!({ "name": "tony" }),
            network,
            expires_at: Instant::now() - Duration::from_secs(1),
        });
        assert!(store.redeem(&expired).is_none(), "expired code must fail");
    }
}
