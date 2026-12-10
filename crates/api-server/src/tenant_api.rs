//! Multi-tenant management, explicit device grants, programmatic API keys,
//! and role-scoped dashboard summary routes.

use crate::{AuthenticatedAdmin, AuthenticatedTenantAdmin, AuthenticatedUser};
use rocket::{
    delete, get,
    http::{Header, Status},
    post, put,
    response::status::Custom,
    routes,
    serde::json::Json,
    Build, Responder, Rocket, State,
};
use serde_json::{json, Value};
use state::ApiState;
use utils::{
    ApiKeyCreateRequest, ApiKeyCreateResponse, ApiKeysResponse, DashboardSummary, ErrorBody,
    PeerAssignTenantRequest, PeerGrantCreateRequest, PeerGrantItem, PeerGrantsResponse,
    TenantCreateRequest, TenantItem, TenantUpdateRequest, TenantsResponse,
};

#[derive(Responder)]
struct NoStoreJson<T> {
    inner: Json<T>,
    cache_control: Header<'static>,
}

fn no_store<T>(value: T) -> NoStoreJson<T> {
    NoStoreJson {
        inner: Json(value),
        cache_control: Header::new("Cache-Control", "no-store"),
    }
}

fn err_status(code: u16, msg: String) -> Custom<Json<ErrorBody>> {
    let status = Status::from_code(code).unwrap_or(Status::InternalServerError);
    Custom(status, Json(ErrorBody { error: msg }))
}

pub(crate) fn mount(rocket: Rocket<Build>) -> Rocket<Build> {
    rocket.mount(
        "/api",
        routes![
            dashboard_summary,
            tenants_list,
            tenants_create,
            tenants_update,
            tenants_delete,
            peer_grants_list,
            peer_grants_add,
            peer_grants_delete,
            peer_assign_tenant,
            api_keys_list,
            api_keys_create,
            api_keys_revoke,
            admin_api_keys_list,
            admin_api_keys_create,
            admin_api_keys_revoke,
        ],
    )
}

#[get("/dashboard/summary", format = "application/json")]
async fn dashboard_summary(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<DashboardSummary>, Custom<Json<ErrorBody>>> {
    if !user.info.has_scope("dashboard:read") {
        return Err(err_status(
            403,
            "API key lacks 'dashboard:read' scope.".into(),
        ));
    }
    state
        .dashboard_summary(&user.info)
        .await
        .map(Json)
        .map_err(|err| {
            log::error!("Failed to build dashboard summary: {err}");
            err_status(500, "Failed to load dashboard summary.".into())
        })
}

#[get("/admin/tenants", format = "application/json")]
async fn tenants_list(
    state: &State<ApiState>,
    admin: AuthenticatedAdmin,
) -> Result<Json<TenantsResponse>, Custom<Json<ErrorBody>>> {
    if !admin.info.has_scope("tenants:read") {
        return Err(err_status(
            403,
            "API key lacks 'tenants:read' scope.".into(),
        ));
    }
    let data = state.list_tenants().await.map_err(|err| {
        log::error!("Failed to list tenants: {err}");
        err_status(500, "Failed to list tenants.".into())
    })?;
    Ok(Json(TenantsResponse {
        total: data.len() as u32,
        data,
    }))
}

#[post("/admin/tenants", format = "application/json", data = "<request>")]
async fn tenants_create(
    state: &State<ApiState>,
    admin: AuthenticatedAdmin,
    request: Json<TenantCreateRequest>,
) -> Result<Json<TenantItem>, Custom<Json<ErrorBody>>> {
    if !admin.info.is_interactive() && !admin.info.has_scope("tenants:write") {
        return Err(err_status(
            403,
            "API key lacks 'tenants:write' scope.".into(),
        ));
    }
    state
        .create_tenant(&request)
        .await
        .map(Json)
        .map_err(|(c, m)| err_status(c, m))
}

#[put(
    "/admin/tenants/<guid>",
    format = "application/json",
    data = "<request>"
)]
async fn tenants_update(
    state: &State<ApiState>,
    admin: AuthenticatedAdmin,
    guid: &str,
    request: Json<TenantUpdateRequest>,
) -> Result<Json<TenantItem>, Custom<Json<ErrorBody>>> {
    if !admin.info.is_interactive() && !admin.info.has_scope("tenants:write") {
        return Err(err_status(
            403,
            "API key lacks 'tenants:write' scope.".into(),
        ));
    }
    state
        .update_tenant(guid, &request)
        .await
        .map(Json)
        .map_err(|(c, m)| err_status(c, m))
}

#[delete("/admin/tenants/<guid>")]
async fn tenants_delete(
    state: &State<ApiState>,
    admin: AuthenticatedAdmin,
    guid: &str,
) -> Result<Json<Value>, Custom<Json<ErrorBody>>> {
    if !admin.info.is_interactive() && !admin.info.has_scope("tenants:write") {
        return Err(err_status(
            403,
            "API key lacks 'tenants:write' scope.".into(),
        ));
    }
    state
        .delete_tenant(guid)
        .await
        .map(|()| Json(json!({ "ok": true })))
        .map_err(|(c, m)| err_status(c, m))
}

#[get("/admin/peers/<guid>/grants", format = "application/json")]
async fn peer_grants_list(
    state: &State<ApiState>,
    admin: AuthenticatedTenantAdmin,
    guid: &str,
) -> Result<Json<PeerGrantsResponse>, Custom<Json<ErrorBody>>> {
    if !admin.info.has_scope("peers:read") {
        return Err(err_status(403, "API key lacks 'peers:read' scope.".into()));
    }
    state
        .list_peer_grants(&admin.info, guid)
        .await
        .map(|data| Json(PeerGrantsResponse { data }))
        .map_err(|(c, m)| err_status(c, m))
}

#[post(
    "/admin/peers/<guid>/grants",
    format = "application/json",
    data = "<request>"
)]
async fn peer_grants_add(
    state: &State<ApiState>,
    admin: AuthenticatedTenantAdmin,
    guid: &str,
    request: Json<PeerGrantCreateRequest>,
) -> Result<Json<PeerGrantItem>, Custom<Json<ErrorBody>>> {
    if !admin.info.has_scope("peers:write") {
        return Err(err_status(403, "API key lacks 'peers:write' scope.".into()));
    }
    state
        .add_peer_grant(&admin.info, guid, &request)
        .await
        .map(Json)
        .map_err(|(c, m)| err_status(c, m))
}

#[delete("/admin/peers/<guid>/grants/<grant_id>")]
async fn peer_grants_delete(
    state: &State<ApiState>,
    admin: AuthenticatedTenantAdmin,
    guid: &str,
    grant_id: &str,
) -> Result<Json<Value>, Custom<Json<ErrorBody>>> {
    if !admin.info.has_scope("peers:write") {
        return Err(err_status(403, "API key lacks 'peers:write' scope.".into()));
    }
    state
        .delete_peer_grant(&admin.info, guid, grant_id)
        .await
        .map(|()| Json(json!({ "ok": true })))
        .map_err(|(c, m)| err_status(c, m))
}

#[put(
    "/admin/peers/<guid>/tenant",
    format = "application/json",
    data = "<request>"
)]
async fn peer_assign_tenant(
    state: &State<ApiState>,
    admin: AuthenticatedAdmin,
    guid: &str,
    request: Json<PeerAssignTenantRequest>,
) -> Result<Json<Value>, Custom<Json<ErrorBody>>> {
    if !admin.info.has_scope("peers:write") {
        return Err(err_status(403, "API key lacks 'peers:write' scope.".into()));
    }
    state
        .assign_peer_tenant(guid, request.team_guid.as_deref())
        .await
        .map(|()| Json(json!({ "ok": true })))
        .map_err(|(c, m)| err_status(c, m))
}

#[get("/api-keys", format = "application/json")]
async fn api_keys_list(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<ApiKeysResponse>, Custom<Json<ErrorBody>>> {
    if !user.info.is_interactive() {
        return Err(err_status(
            403,
            "API key management requires an interactive session.".into(),
        ));
    }
    state
        .list_api_keys(&user.info, false)
        .await
        .map(Json)
        .map_err(|m| err_status(500, m))
}

#[post("/api-keys", format = "application/json", data = "<request>")]
async fn api_keys_create(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<ApiKeyCreateRequest>,
) -> Result<NoStoreJson<ApiKeyCreateResponse>, Custom<Json<ErrorBody>>> {
    state
        .create_api_key(&user.info, &request, false)
        .await
        .map(no_store)
        .map_err(|(c, m)| err_status(c, m))
}

#[delete("/api-keys/<id>")]
async fn api_keys_revoke(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    id: &str,
) -> Result<Json<Value>, Custom<Json<ErrorBody>>> {
    state
        .revoke_api_key(&user.info, id, false)
        .await
        .map(|revoked| Json(json!({ "ok": true, "revoked": revoked })))
        .map_err(|(c, m)| err_status(c, m))
}

#[get("/admin/api-keys", format = "application/json")]
async fn admin_api_keys_list(
    state: &State<ApiState>,
    admin: AuthenticatedTenantAdmin,
) -> Result<Json<ApiKeysResponse>, Custom<Json<ErrorBody>>> {
    if !admin.info.is_interactive() {
        return Err(err_status(
            403,
            "API key management requires an interactive session.".into(),
        ));
    }
    state
        .list_api_keys(&admin.info, true)
        .await
        .map(Json)
        .map_err(|m| err_status(500, m))
}

#[post("/admin/api-keys", format = "application/json", data = "<request>")]
async fn admin_api_keys_create(
    state: &State<ApiState>,
    admin: AuthenticatedTenantAdmin,
    request: Json<ApiKeyCreateRequest>,
) -> Result<NoStoreJson<ApiKeyCreateResponse>, Custom<Json<ErrorBody>>> {
    state
        .create_api_key(&admin.info, &request, true)
        .await
        .map(no_store)
        .map_err(|(c, m)| err_status(c, m))
}

#[delete("/admin/api-keys/<id>")]
async fn admin_api_keys_revoke(
    state: &State<ApiState>,
    admin: AuthenticatedTenantAdmin,
    id: &str,
) -> Result<Json<Value>, Custom<Json<ErrorBody>>> {
    state
        .revoke_api_key(&admin.info, id, true)
        .await
        .map(|revoked| Json(json!({ "ok": true, "revoked": revoked })))
        .map_err(|(c, m)| err_status(c, m))
}

#[cfg(test)]
mod tests {
    use super::mount;
    use crate::{login, peers, user_add, users};
    use rocket::{
        http::{ContentType, Header, Status},
        local::asynchronous::Client,
        routes,
    };
    use serde_json::{json, Value};
    use state::ApiState;
    use std::path::PathBuf;
    use uuid::Uuid;

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(label: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("tcdesk-{label}-{}", Uuid::new_v4()));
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
    async fn tenants_roles_external_isolation_api_keys_and_dashboard_summary() {
        let dir = TempDir::new("tenant-api");
        let db_path = dir.0.join("db.sqlite3");
        let state = ApiState::new_with_db(&db_path).await;

        // Bootstrap system admin
        let admin_guid = Uuid::new_v4().as_bytes().to_vec();
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", db_path.display()))
            .await
            .unwrap();
        let admin_hash = state::UserPasswordInfo::hash_password("SuperSecretPass123!");
        sqlx::query(
            "INSERT INTO user (guid, name, email, password, status, grp, team, role)
             VALUES (?, 'sysadmin', 'sys@example.org', ?, 1,
                     (SELECT guid FROM grp WHERE name = 'Default' LIMIT 1),
                     (SELECT guid FROM team WHERE name = 'Default' LIMIT 1), 1)",
        )
        .bind(&admin_guid)
        .bind(&admin_hash)
        .execute(&pool)
        .await
        .unwrap();
        let admin_token = state
            .user_login(
                &"sysadmin".to_string(),
                state::UserPasswordInfo::from_password("SuperSecretPass123!"),
                true,
            )
            .await
            .unwrap()
            .1
            .to_base64();

        let rocket =
            mount(rocket::build().manage(state)).mount("/", routes![login, peers, user_add, users]);
        let client = Client::tracked(rocket).await.unwrap();

        // 1. System Admin creates a second tenant "Acme Corp".
        let res = client
            .post("/api/admin/tenants")
            .header(Header::new(
                "Authorization",
                format!("Bearer {admin_token}"),
            ))
            .header(ContentType::JSON)
            .body(json!({ "name": "Acme Corp", "email": "ops@acme.test" }).to_string())
            .dispatch()
            .await;
        assert_eq!(res.status(), Status::Ok);
        let acme: Value = serde_json::from_str(&res.into_string().await.unwrap()).unwrap();
        let acme_guid = acme["guid"].as_str().unwrap().to_string();

        // 2. Create Tenant Admin (role=2) and External User (role=3) inside Acme Corp.
        let res = client
            .post("/api/user")
            .header(Header::new(
                "Authorization",
                format!("Bearer {admin_token}"),
            ))
            .header(ContentType::JSON)
            .body(
                json!({
                    "name": "acme-admin",
                    "password": "Password123!",
                    "confirm-password": "Password123!",
                    "email": "admin@acme.test",
                    "is_admin": false,
                    "role": 2,
                    "team_guid": acme_guid,
                    "group_name": "Default"
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(res.status(), Status::Ok);

        let res = client
            .post("/api/user")
            .header(Header::new(
                "Authorization",
                format!("Bearer {admin_token}"),
            ))
            .header(ContentType::JSON)
            .body(
                json!({
                    "name": "acme-guest",
                    "password": "Password123!",
                    "confirm-password": "Password123!",
                    "email": "guest@acme.test",
                    "is_admin": false,
                    "role": 3,
                    "team_guid": acme_guid,
                    "group_name": "Default"
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(res.status(), Status::Ok);

        // Log in as acme-admin and acme-guest.
        let login = |username: &'static str| {
            let client = &client;
            async move {
                let r = client
                    .post("/api/login")
                    .header(ContentType::JSON)
                    .body(
                        json!({
                            "username": username,
                            "password": "Password123!",
                            "id": "",
                            "uuid": "dGVzdA=="
                        })
                        .to_string(),
                    )
                    .dispatch()
                    .await;
                assert_eq!(r.status(), Status::Ok);
                let body: Value = serde_json::from_str(&r.into_string().await.unwrap()).unwrap();
                body["access_token"].as_str().unwrap().to_string()
            }
        };
        let ta_token = login("acme-admin").await;
        let ext_token = login("acme-guest").await;

        // 3. Tenant Admin cannot list tenants (system admin only).
        let res = client
            .get("/api/admin/tenants")
            .header(Header::new("Authorization", format!("Bearer {ta_token}")))
            .dispatch()
            .await;
        assert_eq!(res.status(), Status::Unauthorized);

        // 4. Seed two peers: one in Default tenant, one in Acme tenant (online, Ubuntu Linux).
        let default_peer_guid = Uuid::new_v4();
        let acme_peer_guid = Uuid::new_v4();
        let acme_team_bytes = utils::uuid_into_guid(&acme_guid).unwrap();
        let now_str = sqlx::types::chrono::Utc::now()
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();
        sqlx::query(
            "INSERT INTO peer (guid, id, uuid, pk, status, info, last_online, team_guid)
             VALUES (?, '100000001', randomblob(16), randomblob(32), 1,
                     '{\"os\":\"Windows 11\",\"version\":\"1.4.0\"}', '2011-11-16 11:55:19',
                     X'018f255622f77778a006702ca5c23714')",
        )
        .bind(default_peer_guid.as_bytes().as_slice())
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO peer (guid, id, uuid, pk, status, info, last_online, team_guid)
             VALUES (?, '200000002', randomblob(16), randomblob(32), 1,
                     '{\"os\":\"Ubuntu 24.04\",\"version\":\"1.4.2\"}', ?, ?)",
        )
        .bind(acme_peer_guid.as_bytes().as_slice())
        .bind(&now_str)
        .bind(&acme_team_bytes)
        .execute(&pool)
        .await
        .unwrap();

        // Tenant Admin sees ONLY Acme peer (online = true), not Default peer.
        let res = client
            .get("/api/peers")
            .header(Header::new("Authorization", format!("Bearer {ta_token}")))
            .dispatch()
            .await;
        assert_eq!(res.status(), Status::Ok);
        let ta_peers: Value = serde_json::from_str(&res.into_string().await.unwrap()).unwrap();
        assert_eq!(ta_peers["total"], 1);
        assert_eq!(ta_peers["data"][0]["id"], "200000002");
        assert_eq!(ta_peers["data"][0]["online"], true);

        // External user initially sees 0 peers and 0 shared address books!
        let res = client
            .get("/api/peers")
            .header(Header::new("Authorization", format!("Bearer {ext_token}")))
            .dispatch()
            .await;
        assert_eq!(res.status(), Status::Ok);
        let ext_peers: Value = serde_json::from_str(&res.into_string().await.unwrap()).unwrap();
        assert_eq!(ext_peers["total"], 0);

        // Tenant Admin grants Acme peer explicitly to External User.
        let ext_users_res = client
            .get("/api/user-list?current=1&pageSize=20")
            .header(Header::new("Authorization", format!("Bearer {ta_token}")))
            .dispatch()
            .await;
        assert_eq!(ext_users_res.status(), Status::Ok);
        let ta_users: Value =
            serde_json::from_str(&ext_users_res.into_string().await.unwrap()).unwrap();
        let guest_guid = ta_users["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["name"] == "acme-guest")
            .unwrap()["guid"]
            .as_str()
            .unwrap()
            .to_string();

        let grant_res = client
            .post(format!("/api/admin/peers/{}/grants", acme_peer_guid))
            .header(Header::new("Authorization", format!("Bearer {ta_token}")))
            .header(ContentType::JSON)
            .body(json!({ "user_guid": guest_guid }).to_string())
            .dispatch()
            .await;
        assert_eq!(grant_res.status(), Status::Ok);

        // Now External User sees the granted peer!
        let res = client
            .get("/api/peers")
            .header(Header::new("Authorization", format!("Bearer {ext_token}")))
            .dispatch()
            .await;
        let ext_peers: Value = serde_json::from_str(&res.into_string().await.unwrap()).unwrap();
        assert_eq!(ext_peers["total"], 1);
        assert_eq!(ext_peers["data"][0]["id"], "200000002");

        // 5. Programmatic API key creation, X-API-Key usage, scope enforcement, and revocation.
        let key_res = client
            .post("/api/api-keys")
            .header(Header::new("Authorization", format!("Bearer {ta_token}")))
            .header(ContentType::JSON)
            .body(
                json!({
                    "name": "CI Monitor",
                    "scopes": ["peers:read", "dashboard:read"],
                    "expires_in_days": 30
                })
                .to_string(),
            )
            .dispatch()
            .await;
        assert_eq!(key_res.status(), Status::Ok);
        let key_body: Value = serde_json::from_str(&key_res.into_string().await.unwrap()).unwrap();
        let secret = key_body["secret"].as_str().unwrap().to_string();
        let key_id = key_body["key"]["id"].as_str().unwrap().to_string();
        assert!(secret.starts_with("tcdk_"));
        assert_eq!(secret.len(), 48);

        // Read-only API key works with X-API-Key on /api/peers and /api/dashboard/summary...
        let res = client
            .get("/api/dashboard/summary")
            .header(Header::new("X-API-Key", secret.clone()))
            .dispatch()
            .await;
        assert_eq!(res.status(), Status::Ok);
        let summary: Value = serde_json::from_str(&res.into_string().await.unwrap()).unwrap();
        assert_eq!(summary["devices"]["total"], 1);
        assert_eq!(summary["devices"]["online"], 1);
        assert_eq!(summary["os"][0]["label"], "Linux");
        assert_eq!(summary["connections"].as_array().unwrap().len(), 14);

        // ...but cannot mutate users (lacks users:write scope -> 403) or mint API keys (interactive only -> 403)!
        let res = client
            .post("/api/api-keys")
            .header(Header::new("Authorization", format!("Bearer {secret}")))
            .header(ContentType::JSON)
            .body(json!({ "name": "nested", "scopes": ["peers:read"] }).to_string())
            .dispatch()
            .await;
        assert_eq!(res.status(), Status::Forbidden);

        // Revoking the key takes effect immediately.
        let res = client
            .delete(format!("/api/api-keys/{key_id}"))
            .header(Header::new("Authorization", format!("Bearer {ta_token}")))
            .dispatch()
            .await;
        assert_eq!(res.status(), Status::Ok);

        let res = client
            .get("/api/peers")
            .header(Header::new("X-API-Key", secret))
            .dispatch()
            .await;
        assert_eq!(res.status(), Status::Unauthorized);
    }
}
