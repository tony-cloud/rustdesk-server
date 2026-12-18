//! Administrator-only server self-update API (`/api/admin/server/update`).

use crate::AuthenticatedAdmin;
use rocket::{
    data::{Data, ToByteUnit},
    fairing::{AdHoc, Fairing, Info, Kind},
    get,
    http::{Header, Status},
    post, put,
    request::Request,
    response::status::Custom,
    routes,
    serde::json::Json,
    Build, Response, Rocket, State,
};
use self_update::{
    manifest::{bundle_asset_name, current_target, MAX_ZIP_BYTES},
    service::{Status as UpdateStatus, UpdateService},
};
use serde::Deserialize;
use serde_json::{json, Value};
use state::ApiState;
use std::sync::Arc;

pub(crate) struct UpdaterState {
    service: Option<Arc<UpdateService>>,
}

impl UpdaterState {
    fn require(&self) -> Result<&Arc<UpdateService>, Custom<Json<Value>>> {
        self.service.as_ref().ok_or_else(|| {
            Custom(
                Status::ServiceUnavailable,
                Json(json!({ "code": "update_unavailable" })),
            )
        })
    }
}

struct NoCache;

#[rocket::async_trait]
impl Fairing for NoCache {
    fn info(&self) -> Info {
        Info {
            name: "Server update cache control",
            kind: Kind::Response,
        }
    }

    async fn on_response<'r>(&self, request: &'r Request<'_>, response: &mut Response<'r>) {
        if request
            .uri()
            .path()
            .as_str()
            .starts_with("/api/admin/server/update")
        {
            response.set_header(Header::new("Cache-Control", "no-store"));
        }
    }
}

pub(crate) fn configure() -> Option<Arc<UpdateService>> {
    let version = std::env::var("MAIN_PKG_VERSION")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());
    match self_update::configure_from_env(&version) {
        Ok(service) => service,
        Err(err) => {
            log::error!("Server self-update unavailable: {err}");
            None
        }
    }
}

pub(crate) fn mount(rocket: Rocket<Build>, service: Option<Arc<UpdateService>>) -> Rocket<Build> {
    let scheduler_service = service.clone();
    rocket
        .manage(UpdaterState { service })
        .attach(NoCache)
        .attach(AdHoc::on_liftoff("Server update scheduler", move |_| {
            let svc = scheduler_service.clone();
            Box::pin(async move {
                if let Some(service) = svc {
                    drop(service.start_scheduler());
                }
            })
        }))
        .mount(
            "/api/admin/server/update",
            routes![
                get_status,
                put_settings,
                post_check,
                post_install,
                post_upload,
                post_rollback,
            ],
        )
}

fn map_update_error(code: &str) -> Custom<Json<Value>> {
    let status = match code {
        "invalid_interval" | "invalid_config" | "invalid_channel" | "invalid_zip"
        | "signature_invalid" | "manifest_invalid" | "target_mismatch" | "version_mismatch"
        | "hash_mismatch" | "unsupported_target" => Status::BadRequest,
        "payload_too_large" => Status::PayloadTooLarge,
        "config_write_failed" | "rollback_failed" => Status::InternalServerError,
        _ => Status::Conflict,
    };
    Custom(status, Json(json!({ "code": code })))
}

#[get("/")]
async fn get_status(
    _admin: AuthenticatedAdmin,
    updater: &State<UpdaterState>,
) -> Result<Json<UpdateStatus>, Custom<Json<Value>>> {
    // Unsupported platforms fail during updater initialization.
    let service = updater
        .require()
        .map_err(|Custom(status, Json(mut body))| {
            body["server_os"] = json!(std::env::consts::OS);
            body["server_arch"] = json!(std::env::consts::ARCH);
            let target = current_target().ok();
            body["update_target"] = json!(target);
            body["update_package"] = json!(target.map(bundle_asset_name));
            Custom(status, Json(body))
        })?;
    Ok(Json(service.status()))
}

#[derive(Deserialize)]
struct UpdateSettingsRequest {
    channel: Option<String>,
    use_mirror: Option<bool>,
    auto_update: Option<bool>,
    check_interval_seconds: Option<u64>,
}

#[put("/", format = "application/json", data = "<req>")]
async fn put_settings(
    admin: AuthenticatedAdmin,
    updater: &State<UpdaterState>,
    req: Json<UpdateSettingsRequest>,
) -> Result<Json<UpdateStatus>, Custom<Json<Value>>> {
    let service = updater.require()?;
    let (Some(auto_update), Some(check_interval_seconds)) =
        (req.auto_update, req.check_interval_seconds)
    else {
        return Err(Custom(
            Status::BadRequest,
            Json(json!({ "code": "invalid_config" })),
        ));
    };
    let mut settings = service.status().settings;
    settings.auto_update = auto_update;
    settings.check_interval_seconds = check_interval_seconds;
    if let Some(channel) = &req.channel {
        settings.channel = channel.clone();
    }
    if let Some(use_mirror) = req.use_mirror {
        settings.use_mirror = use_mirror;
    }
    let status = service.configure(settings).map_err(map_update_error)?;
    log::info!(
        "audit=server.update.configure actor={} channel={} use_mirror={} auto_update={} interval={}",
        admin.username,
        status.settings.channel,
        status.settings.use_mirror,
        status.settings.auto_update,
        status.settings.check_interval_seconds
    );
    Ok(Json(status))
}

#[post("/check")]
async fn post_check(
    admin: AuthenticatedAdmin,
    updater: &State<UpdaterState>,
) -> Result<Custom<Json<UpdateStatus>>, Custom<Json<Value>>> {
    let service = updater.require()?;
    let status = service.check().map_err(map_update_error)?;
    log::info!("audit=server.update.check actor={}", admin.username);
    Ok(Custom(Status::Accepted, Json(status)))
}

#[derive(Deserialize)]
struct InstallRequest {
    version: String,
}

#[post("/install", format = "application/json", data = "<req>")]
async fn post_install(
    admin: AuthenticatedAdmin,
    updater: &State<UpdaterState>,
    req: Json<InstallRequest>,
) -> Result<Custom<Json<UpdateStatus>>, Custom<Json<Value>>> {
    let service = updater.require()?;
    if req.version.trim().is_empty() {
        return Err(map_update_error("check_required"));
    }
    let status = service.install(&req.version).map_err(map_update_error)?;
    log::info!(
        "audit=server.update.install actor={} version={}",
        admin.username,
        req.version
    );
    Ok(Custom(Status::Accepted, Json(status)))
}

#[post("/upload", data = "<data>")]
async fn post_upload(
    admin: AuthenticatedAdmin,
    updater: &State<UpdaterState>,
    data: Data<'_>,
) -> Result<Custom<Json<UpdateStatus>>, Custom<Json<Value>>> {
    let service = updater.require()?;
    let result = async {
        let upload = service.begin_upload()?;
        let bytes = data
            .open(MAX_ZIP_BYTES.bytes())
            .into_bytes()
            .await
            .map_err(|_| "invalid_zip")?;
        if !bytes.is_complete() {
            return Err("payload_too_large");
        }
        tokio::task::spawn_blocking(move || upload.install(&bytes))
            .await
            .map_err(|_| "install_failed")?
    }
    .await;
    match result {
        Ok(status) => {
            log::info!(
                "audit=server.update.upload actor={} available_version={}",
                admin.username,
                status.available_version.as_deref().unwrap_or("")
            );
            Ok(Custom(Status::Accepted, Json(status)))
        }
        Err(code) => {
            log::warn!(
                "audit=server.update.upload actor={} result={}",
                admin.username,
                code
            );
            Err(map_update_error(code))
        }
    }
}

#[derive(Deserialize)]
struct RollbackRequest {
    current_password: String,
    current_version: String,
    rollback_version: String,
}

fn invalid_rollback_password(username: &str) -> Custom<Json<Value>> {
    log::warn!("audit=server.update.rollback actor={username} result=invalid_password");
    Custom(
        Status::Forbidden,
        Json(json!({ "code": "invalid_password" })),
    )
}

#[post("/rollback", format = "application/json", data = "<req>")]
async fn post_rollback(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    updater: &State<UpdaterState>,
    req: Json<RollbackRequest>,
) -> Result<Custom<Json<UpdateStatus>>, Custom<Json<Value>>> {
    let service = updater.require()?;
    if req.current_password.is_empty() {
        return Err(invalid_rollback_password(&admin.username));
    }
    if req.current_version.trim().is_empty() || req.rollback_version.trim().is_empty() {
        return Err(Custom(
            Status::BadRequest,
            Json(json!({ "code": "invalid_request" })),
        ));
    }
    service
        .rollback_ready(&req.current_version, &req.rollback_version)
        .map_err(map_update_error)?;

    match state
        .verify_user_password(&admin.info.user_id, &req.current_password)
        .await
    {
        Ok(true) => {}
        Ok(false) => return Err(invalid_rollback_password(&admin.username)),
        Err(_) => {
            return Err(Custom(
                Status::ServiceUnavailable,
                Json(json!({ "code": "verification_unavailable" })),
            ));
        }
    }

    match service.rollback(&req.current_version, &req.rollback_version) {
        Ok(status) => {
            log::info!(
                "audit=server.update.rollback actor={} from={} to={}",
                admin.username,
                req.current_version,
                req.rollback_version
            );
            Ok(Custom(Status::Accepted, Json(status)))
        }
        Err(code) => {
            log::warn!(
                "audit=server.update.rollback actor={} from={} to={} result={}",
                admin.username,
                req.current_version,
                req.rollback_version,
                code
            );
            Err(map_update_error(code))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rocket::{
        http::{ContentType, Header},
        local::asynchronous::Client,
    };
    use self_update::{
        github::{BoxFuture, ReleaseSource},
        install::FileInstaller,
        manifest::{Release, VerifiedBundle},
        settings::Settings,
        transaction::{file_hash, save_transaction, BinaryTransaction, Transaction},
    };
    use sqlx::{sqlite::SqliteConnectOptions, Connection, SqliteConnection};
    use std::sync::atomic::{AtomicBool, Ordering};
    use utils::{AddUserRequest, Token};
    use uuid::Uuid;

    struct NoopSource;

    impl ReleaseSource for NoopSource {
        fn latest<'a>(
            &'a self,
            _current: &'a str,
            _settings: &'a Settings,
        ) -> BoxFuture<'a, Result<Option<Release>, &'static str>> {
            Box::pin(async { Ok(None) })
        }

        fn download_bundle<'a>(
            &'a self,
            _release: &'a Release,
            _settings: &'a Settings,
        ) -> BoxFuture<'a, Result<VerifiedBundle, &'static str>> {
            Box::pin(async { Err("download_failed") })
        }
    }

    struct TestDir(std::path::PathBuf);
    impl TestDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("server-update-api-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn create_account(state: &ApiState, name: &str, is_admin: bool) -> Token {
        state
            .add_user(AddUserRequest {
                name: name.into(),
                password: "admin-password".into(),
                confirm_password: "admin-password".into(),
                email: format!("{name}@example.invalid"),
                is_admin,
                group_name: "Default".into(),
                role: None,
                team_guid: None,
            })
            .await
            .unwrap();
        state
            .user_login(
                &name.to_string(),
                state::UserPasswordInfo::from_password("admin-password"),
                is_admin,
            )
            .await
            .unwrap()
            .1
    }

    fn assert_server_platform(status: &Value) {
        assert_eq!(status["server_os"], std::env::consts::OS);
        assert_eq!(status["server_arch"], std::env::consts::ARCH);
        let target = current_target().ok();
        assert_eq!(status["update_target"], json!(target));
        assert_eq!(
            status["update_package"],
            json!(target.map(|t| format!("rustdesk-server-update-{t}.zip")))
        );
    }

    #[rocket::async_test]
    async fn unavailable_updater_still_reports_server_platform() {
        let dir = TestDir::new();
        let state = ApiState::new_with_db(&dir.0.join("db.sqlite3")).await;
        let token = create_account(&state, "alice", true).await;
        let client = Client::untracked(mount(rocket::build().manage(state), None))
            .await
            .unwrap();
        let response = client
            .get("/api/admin/server/update")
            .header(Header::new(
                "Authorization",
                format!("Bearer {}", token.to_base64()),
            ))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::ServiceUnavailable);
        let body = response.into_json::<Value>().await.unwrap();
        assert_eq!(body["code"], "update_unavailable");
        assert_server_platform(&body);
    }

    #[rocket::async_test]
    async fn admin_update_routes_enforce_auth_settings_upload_and_rollback() {
        let dir = TestDir::new();
        let db = dir.0.join("db.sqlite3");
        let state = ApiState::new_with_db(&db).await;
        let admin_token = create_account(&state, "alice", true).await;
        let user_token = create_account(&state, "bob", false).await;
        let oauth_token = create_account(&state, "oauth-admin", true).await;
        let mut conn = SqliteConnection::connect_with(&SqliteConnectOptions::new().filename(&db))
            .await
            .unwrap();
        let token_hash: Vec<u8> = sqlx::query_scalar(
            r#"SELECT token_hash FROM api_session JOIN "user" ON guid = api_session.user
               WHERE name = 'oauth-admin'"#,
        )
        .fetch_one(&mut conn)
        .await
        .unwrap();
        sqlx::query(r#"UPDATE "user" SET password = '' WHERE name = 'oauth-admin'"#)
            .execute(&mut conn)
            .await
            .unwrap();
        // Password changes revoke sessions. Seed the new session an OAuth2 login would create.
        sqlx::query(
            r#"INSERT INTO api_session (token_hash, user)
               SELECT ?, guid FROM "user" WHERE name = 'oauth-admin'"#,
        )
        .bind(token_hash)
        .execute(&mut conn)
        .await
        .unwrap();
        conn.close().await.unwrap();

        let hbbs = dir.0.join("hbbs");
        let prev_name = "hbbs.previous-42";
        let prev = dir.0.join(prev_name);
        std::fs::write(&hbbs, b"v2-binary").unwrap();
        std::fs::write(&prev, b"v1-binary").unwrap();
        let txn = Transaction {
            state: "healthy".to_string(),
            old_version: "v1.1.16-tony.1".to_string(),
            new_version: "v1.1.16-tony.2".to_string(),
            manual: false,
            quarantined_versions: Vec::new(),
            binaries: vec![BinaryTransaction {
                name: "hbbs".to_string(),
                previous: prev_name.to_string(),
                old_hash: file_hash(&prev).unwrap(),
                new_hash: file_hash(&hbbs).unwrap(),
            }],
        };
        save_transaction(&hbbs, &txn).unwrap();

        let restarted = Arc::new(AtomicBool::new(false));
        let restarted_cb = Arc::clone(&restarted);
        let mut installer = FileInstaller::new(hbbs.clone(), "v1.1.16-tony.2");
        installer.probe_binaries = false;
        let service = UpdateService::new(
            dir.0.join("server-update.json"),
            "1.1.16-tony.2",
            Arc::new(NoopSource),
            installer,
            Arc::new(move || restarted_cb.store(true, Ordering::SeqCst)),
        )
        .unwrap();

        let rocket = mount(rocket::build().manage(state), Some(service));
        let client = Client::untracked(rocket).await.unwrap();

        // Non-admin is refused
        let resp = client
            .get("/api/admin/server/update")
            .header(Header::new(
                "Authorization",
                format!("Bearer {}", user_token.to_base64()),
            ))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Unauthorized);

        // Admin GET succeeds with Cache-Control: no-store and rollback_version
        let resp = client
            .get("/api/admin/server/update")
            .header(Header::new(
                "Authorization",
                format!("Bearer {}", admin_token.to_base64()),
            ))
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        assert_eq!(resp.headers().get_one("Cache-Control"), Some("no-store"));
        let status: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
        assert_eq!(status["current_version"], "v1.1.16-tony.2");
        assert_server_platform(&status);
        assert_eq!(status["rollback_version"], "v1.1.16-tony.1");
        assert_eq!(status["channel"], "stable");

        // Upload on stable channel returns 409 dev_channel_required
        let resp = client
            .post("/api/admin/server/update/upload")
            .header(Header::new(
                "Authorization",
                format!("Bearer {}", admin_token.to_base64()),
            ))
            .header(ContentType::ZIP)
            .body(b"not-a-zip".as_slice())
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Conflict);
        let body: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
        assert_eq!(body["code"], "dev_channel_required");

        // PUT settings switches to dev + mirror
        let resp = client
            .put("/api/admin/server/update")
            .header(Header::new(
                "Authorization",
                format!("Bearer {}", admin_token.to_base64()),
            ))
            .header(ContentType::JSON)
            .body(
                json!({
                    "channel": "dev",
                    "use_mirror": true,
                    "auto_update": false,
                    "check_interval_seconds": 3600
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Ok);
        let body: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
        assert_eq!(body["channel"], "dev");
        assert_eq!(body["use_mirror"], true);

        let resp = client
            .post("/api/admin/server/update/upload")
            .header(Header::new(
                "Authorization",
                format!("Bearer {}", admin_token.to_base64()),
            ))
            .header(ContentType::ZIP)
            .body(b"not-a-zip".as_slice())
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::BadRequest);
        assert_eq!(
            resp.into_json::<Value>().await.unwrap()["code"],
            "invalid_zip"
        );

        for password in ["", "admin-password"] {
            let resp = client
                .post("/api/admin/server/update/rollback")
                .header(Header::new(
                    "Authorization",
                    format!("Bearer {}", oauth_token.to_base64()),
                ))
                .header(ContentType::JSON)
                .body(
                    json!({
                        "current_password": password,
                        "current_version": "v1.1.16-tony.2",
                        "rollback_version": "v1.1.16-tony.1"
                    })
                    .to_string(),
                )
                .dispatch()
                .await;
            assert_eq!(resp.status(), Status::Forbidden);
            assert_eq!(
                resp.into_json::<Value>().await.unwrap()["code"],
                "invalid_password"
            );
            assert_eq!(std::fs::read(&hbbs).unwrap(), b"v2-binary");
        }

        // Rollback with mismatched versions fails with 409 rollback_conflict before password check
        let resp = client
            .post("/api/admin/server/update/rollback")
            .header(Header::new(
                "Authorization",
                format!("Bearer {}", admin_token.to_base64()),
            ))
            .header(ContentType::JSON)
            .body(
                json!({
                    "current_password": "wrong",
                    "current_version": "v1.1.16-tony.2",
                    "rollback_version": "v1.1.16-tony.99"
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Conflict);
        let body: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
        assert_eq!(body["code"], "rollback_conflict");

        // Rollback with wrong password returns 403 invalid_password
        let resp = client
            .post("/api/admin/server/update/rollback")
            .header(Header::new(
                "Authorization",
                format!("Bearer {}", admin_token.to_base64()),
            ))
            .header(ContentType::JSON)
            .body(
                json!({
                    "current_password": "wrong-password",
                    "current_version": "v1.1.16-tony.2",
                    "rollback_version": "v1.1.16-tony.1"
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Forbidden);
        let body: Value = serde_json::from_str(&resp.into_string().await.unwrap()).unwrap();
        assert_eq!(body["code"], "invalid_password");

        // Rollback with right password succeeds and restores v1-binary
        let resp = client
            .post("/api/admin/server/update/rollback")
            .header(Header::new(
                "Authorization",
                format!("Bearer {}", admin_token.to_base64()),
            ))
            .header(ContentType::JSON)
            .body(
                json!({
                    "current_password": "admin-password",
                    "current_version": "v1.1.16-tony.2",
                    "rollback_version": "v1.1.16-tony.1"
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(resp.status(), Status::Accepted);
        assert_eq!(std::fs::read(&hbbs).unwrap(), b"v1-binary");
        for _ in 0..30 {
            if restarted.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(restarted.load(Ordering::SeqCst));
    }
}
