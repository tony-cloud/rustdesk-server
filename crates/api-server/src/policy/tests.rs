use super::*;
use rocket::{
    http::{ContentType, Header, Method},
    local::asynchronous::Client,
};
use utils::{AddUserRequest, Token};
use uuid::Uuid;

const ROOT: &str = "/api/policy/v1";

struct Sandbox(std::path::PathBuf);

impl Sandbox {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("policy-api-{}", Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn account(state: &ApiState, name: &str, is_admin: bool) -> Token {
    state
        .add_user(AddUserRequest {
            name: name.into(),
            password: "test-password".into(),
            confirm_password: "test-password".into(),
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
            state::UserPasswordInfo::from_password("test-password"),
            is_admin,
        )
        .await
        .unwrap()
        .1
}

async fn call(
    client: &Client,
    token: &Token,
    method: Method,
    path: &str,
    body: Value,
    status: Status,
) -> Value {
    let url = format!("{ROOT}{path}");
    let request = client.req(method, &url).header(Header::new(
        "Authorization",
        format!("Bearer {}", token.to_base64()),
    ));
    let response = if body.is_null() {
        request.dispatch().await
    } else {
        request
            .header(ContentType::JSON)
            .body(body.to_string())
            .dispatch()
            .await
    };
    assert_eq!(response.status(), status, "{path}");
    assert_eq!(
        response.headers().get_one("Cache-Control"),
        Some("no-store")
    );
    response.into_json().await.unwrap_or(Value::Null)
}

#[rocket::async_test]
async fn policy_console_authorization_and_precedence() {
    let temp = Sandbox::new();
    let state = ApiState::new_with_db(temp.0.join("db.sqlite3")).await;
    state.policy().initialize_catalog().await.unwrap();
    let admin = account(&state, "policy-admin", true).await;
    let regular = account(&state, "policy-user", false).await;
    let client = Client::tracked(mount(rocket::build().manage(state), None))
        .await
        .unwrap();

    call(
        &client,
        &regular,
        Method::Get,
        "/catalog",
        Value::Null,
        Status::Unauthorized,
    )
    .await;
    call(
        &client,
        &regular,
        Method::Post,
        "/devices/YQ%3D%3D/bootstrap",
        json!({"base_revision":"0", "request_id":Uuid::new_v4().to_string(),
               "platform":"linux", "fingerprint":"00".repeat(32)}),
        Status::Unauthorized,
    )
    .await;
    let route = "/scopes/global/all";
    call(
        &client,
        &regular,
        Method::Put,
        route,
        json!({
            "base_revision":"0", "rules":{"defaults":{},"enforced":{}}
        }),
        Status::Unauthorized,
    )
    .await;

    let catalog = call(
        &client,
        &admin,
        Method::Get,
        "/catalog",
        Value::Null,
        Status::Ok,
    )
    .await;
    assert!(catalog["catalog"]["entries"].as_array().unwrap().len() >= 149);
    for invalid in [
        json!({"defaults":{"app-name":"New name"},"enforced":{}}),
        json!({"defaults":{"approve-mode":"invalid-mode"},"enforced":{}}),
        json!({"defaults":{"unknown":false},"enforced":{}}),
        json!({"defaults":{"enable-confirm-closing-tabs":"N"},"enforced":{}}),
        json!({"defaults":{},"enforced":{"enable-clipboard":true}}),
    ] {
        call(
            &client,
            &admin,
            Method::Put,
            route,
            json!({"base_revision":"0","rules":invalid}),
            Status::UnprocessableEntity,
        )
        .await;
    }
    let global = call(&client, &admin, Method::Put, route, json!({
        "base_revision":"0", "rules":{"defaults":{"enable-confirm-closing-tabs":true},"enforced":{"enable-clipboard":false}}
    }), Status::Ok).await;
    assert_eq!(global["revision"], "1");
    let conflict = call(
        &client,
        &admin,
        Method::Put,
        route,
        json!({
            "base_revision":"0", "rules":{"defaults":{},"enforced":{}}
        }),
        Status::Conflict,
    )
    .await;
    assert_eq!(conflict["current_revision"], "1");

    let group = call(
        &client,
        &admin,
        Method::Post,
        "/groups",
        json!({"base_revision":"1","name":"Office"}),
        Status::Ok,
    )
    .await;
    let group_id = group["id"].as_str().unwrap();
    let group_route = format!("/scopes/group/{group_id}");
    call(&client, &admin, Method::Put, &group_route, json!({
        "base_revision":"2", "rules":{"defaults":{"enable-confirm-closing-tabs":false},"enforced":{}}
    }), Status::Ok).await;
    let guid = "%2F%2F8%3D";
    call(
        &client,
        &admin,
        Method::Put,
        &format!("/devices/{guid}/group"),
        json!({
            "base_revision":"3", "group_id":group_id
        }),
        Status::Ok,
    )
    .await;
    let device_route = format!("/scopes/device/{guid}");
    call(&client, &admin, Method::Put, &device_route, json!({
        "base_revision":"4", "rules":{"defaults":{"enable-confirm-closing-tabs":true},"enforced":{}}
    }), Status::Ok).await;
    let device = call(
        &client,
        &admin,
        Method::Get,
        &device_route,
        Value::Null,
        Status::Ok,
    )
    .await;
    assert_eq!(device["scope"]["id"], "//8=");
    assert_eq!(
        device["rules"]["defaults"]["enable-confirm-closing-tabs"],
        true
    );
    assert_eq!(
        device["inherited"]["defaults"]["enable-confirm-closing-tabs"]["scope"]["id"],
        group_id
    );
    assert_eq!(
        device["inherited"]["enforced"]["enable-clipboard"]["scope"]["kind"],
        "global"
    );
    call(
        &client,
        &admin,
        Method::Put,
        &device_route,
        json!({
            "base_revision":"5", "rollback_revision":"0"
        }),
        Status::Ok,
    )
    .await;
    let device = call(
        &client,
        &admin,
        Method::Get,
        &device_route,
        Value::Null,
        Status::Ok,
    )
    .await;
    assert_eq!(device["revision"], "6");
    assert_eq!(device["rules"]["defaults"], json!({}));
    let delete = call(
        &client,
        &admin,
        Method::Delete,
        &format!("/groups/{group_id}"),
        json!({"base_revision":"6"}),
        Status::Ok,
    )
    .await;
    assert_eq!(delete["revision"], "7");
    let device = call(
        &client,
        &admin,
        Method::Get,
        &device_route,
        Value::Null,
        Status::Ok,
    )
    .await;
    assert!(device["group_id"].is_null());
    assert_eq!(
        device["inherited"]["defaults"]["enable-confirm-closing-tabs"]["scope"]["kind"],
        "global"
    );

    let audit = call(
        &client,
        &admin,
        Method::Get,
        "/audit",
        Value::Null,
        Status::Ok,
    )
    .await;
    let first = &audit["events"][0];
    assert_eq!(first["actor"], "policy-admin");
    assert_eq!(first["action"], "group_delete");
    assert_eq!(first["revision"], "7");
}

#[rocket::async_test]
async fn policy_templates_default_assignment_cloning_and_precedence() {
    let temp = Sandbox::new();
    let state = ApiState::new_with_db(temp.0.join("db.sqlite3")).await;
    state.policy().initialize_catalog().await.unwrap();
    let admin = account(&state, "template-admin", true).await;

    // Seed two registered peers with distinct machine UUIDs to verify Devices view mapping.
    let guid_a_raw = b"client-machine-alpha";
    let guid_b_raw = b"client-machine-beta";
    let guid_a = base64::prelude::Engine::encode(&base64::prelude::BASE64_STANDARD, guid_a_raw);
    let guid_b = base64::prelude::Engine::encode(&base64::prelude::BASE64_STANDARD, guid_b_raw);
    let pool = sqlx::SqlitePool::connect_with(
        sqlx::sqlite::SqliteConnectOptions::new().filename(temp.0.join("db.sqlite3")),
    )
    .await
    .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, info) VALUES (randomblob(16), '100001', ?, randomblob(32), '{\"hostname\":\"kiosk-01\"}')")
        .bind(&guid_a_raw[..])
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk, info) VALUES (randomblob(16), '100002', ?, randomblob(32), '{\"hostname\":\"staff-02\"}')")
        .bind(&guid_b_raw[..])
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;

    let client = Client::tracked(mount(rocket::build().manage(state), None))
        .await
        .unwrap();

    // Server boots with a built-in Default config template.
    let initial = call(
        &client,
        &admin,
        Method::Get,
        "/templates",
        Value::Null,
        Status::Ok,
    )
    .await;
    let default_id = initial["default_template_id"].as_str().unwrap().to_owned();
    assert_eq!(initial["templates"].as_array().unwrap().len(), 1);
    assert_eq!(initial["templates"][0]["name"], "Default");
    assert_eq!(initial["templates"][0]["is_default"], true);
    let mut rev = initial["revision"].as_str().unwrap().to_owned();

    // Configure formerly build-only & local-admin-only settings on the Default template.
    let published = call(
        &client,
        &admin,
        Method::Put,
        &format!("/scopes/template/{default_id}"),
        json!({
            "base_revision": rev,
            "rules": {
                "defaults": {
                    "allow-hide-cm": true,
                    "hide-recording-button": true,
                    "whitelist": "10.0.0.0/8"
                },
                "enforced": {
                    "hide-stop-service": true,
                    "hide-tray": false,
                    "access-mode": "full"
                }
            }
        }),
        Status::Ok,
    )
    .await;
    rev = published["revision"].as_str().unwrap().to_owned();

    // Unassigned clients automatically inherit the Default template.
    let scope_a = call(
        &client,
        &admin,
        Method::Get,
        &format!("/scopes/device/{}", urlencoding::encode(&guid_a)),
        Value::Null,
        Status::Ok,
    )
    .await;
    assert!(scope_a["template_id"].is_null());
    assert_eq!(scope_a["effective_template_id"], default_id);
    assert_eq!(
        scope_a["inherited"]["defaults"]["allow-hide-cm"]["value"],
        true
    );
    assert_eq!(
        scope_a["inherited"]["defaults"]["allow-hide-cm"]["scope"]["kind"],
        "template"
    );
    assert_eq!(
        scope_a["inherited"]["enforced"]["hide-stop-service"]["value"],
        true
    );

    // Clone Default into a specialized "Kiosk" template and customize it.
    let created = call(
        &client,
        &admin,
        Method::Post,
        "/templates",
        json!({
            "base_revision": rev,
            "name": "Kiosk",
            "description": "Locked-down unattended kiosks",
            "clone_from_id": default_id
        }),
        Status::Ok,
    )
    .await;
    let kiosk_id = created["id"].as_str().unwrap().to_owned();
    rev = created["revision"].as_str().unwrap().to_owned();

    let kiosk_scope = call(
        &client,
        &admin,
        Method::Get,
        &format!("/scopes/template/{kiosk_id}"),
        Value::Null,
        Status::Ok,
    )
    .await;
    assert_eq!(
        kiosk_scope["rules"]["defaults"]["hide-recording-button"],
        true
    );
    assert_eq!(kiosk_scope["rules"]["enforced"]["hide-stop-service"], true);

    let updated_kiosk = call(
        &client,
        &admin,
        Method::Put,
        &format!("/scopes/template/{kiosk_id}"),
        json!({
            "base_revision": rev,
            "rules": {
                "defaults": {},
                "enforced": {
                    "hide-stop-service": true,
                    "hide-tray": true,
                    "disable-settings": true,
                    "conn-type": "incoming"
                }
            }
        }),
        Status::Ok,
    )
    .await;
    rev = updated_kiosk["revision"].as_str().unwrap().to_owned();

    // Assign client A to Kiosk while client B stays on Default.
    let assigned = call(
        &client,
        &admin,
        Method::Put,
        &format!("/devices/{}/template", urlencoding::encode(&guid_a)),
        json!({ "base_revision": rev, "template_id": kiosk_id }),
        Status::Ok,
    )
    .await;
    rev = assigned["revision"].as_str().unwrap().to_owned();

    let scope_a = call(
        &client,
        &admin,
        Method::Get,
        &format!("/scopes/device/{}", urlencoding::encode(&guid_a)),
        Value::Null,
        Status::Ok,
    )
    .await;
    assert_eq!(scope_a["template_id"], kiosk_id);
    assert_eq!(scope_a["effective_template_id"], kiosk_id);
    assert_eq!(scope_a["inherited"]["enforced"]["hide-tray"]["value"], true);
    assert_eq!(
        scope_a["inherited"]["enforced"]["disable-settings"]["value"],
        true
    );
    assert!(scope_a["inherited"]["defaults"].get("whitelist").is_none());

    let scope_b = call(
        &client,
        &admin,
        Method::Get,
        &format!("/scopes/device/{}", urlencoding::encode(&guid_b)),
        Value::Null,
        Status::Ok,
    )
    .await;
    assert!(scope_b["template_id"].is_null());
    assert_eq!(scope_b["effective_template_id"], default_id);
    assert_eq!(
        scope_b["inherited"]["enforced"]["hide-tray"]["value"],
        false
    );
    assert_eq!(
        scope_b["inherited"]["defaults"]["whitelist"]["value"],
        "10.0.0.0/8"
    );

    // GET /devices maps registered peers with friendly hostnames and template assignments.
    let devices_reply = call(
        &client,
        &admin,
        Method::Get,
        "/devices",
        Value::Null,
        Status::Ok,
    )
    .await;
    let devices = devices_reply["devices"].as_array().unwrap();
    let dev_a = devices.iter().find(|d| d["guid"] == guid_a).unwrap();
    assert_eq!(dev_a["peer_id"], "100001");
    assert_eq!(dev_a["hostname"], "kiosk-01");
    assert_eq!(dev_a["template_id"], kiosk_id);
    let dev_b = devices.iter().find(|d| d["guid"] == guid_b).unwrap();
    assert_eq!(dev_b["peer_id"], "100002");
    assert_eq!(dev_b["hostname"], "staff-02");
    assert!(dev_b["template_id"].is_null());
    assert_eq!(dev_b["effective_template_id"], default_id);

    // Deleting the active default template is rejected.
    call(
        &client,
        &admin,
        Method::Delete,
        &format!("/templates/{default_id}"),
        json!({ "base_revision": rev }),
        Status::UnprocessableEntity,
    )
    .await;

    // Switching default template to Kiosk updates unassigned client B automatically.
    let switched = call(
        &client,
        &admin,
        Method::Put,
        &format!("/templates/{kiosk_id}/default"),
        json!({ "base_revision": rev }),
        Status::Ok,
    )
    .await;
    rev = switched["revision"].as_str().unwrap().to_owned();

    let scope_b_after = call(
        &client,
        &admin,
        Method::Get,
        &format!("/scopes/device/{}", urlencoding::encode(&guid_b)),
        Value::Null,
        Status::Ok,
    )
    .await;
    assert_eq!(scope_b_after["effective_template_id"], kiosk_id);
    assert_eq!(
        scope_b_after["inherited"]["enforced"]["disable-settings"]["value"],
        true
    );

    // Deleting the old non-default template succeeds cleanly.
    let deleted = call(
        &client,
        &admin,
        Method::Delete,
        &format!("/templates/{default_id}"),
        json!({ "base_revision": rev }),
        Status::Ok,
    )
    .await;
    assert_ne!(deleted["revision"], rev);
}

#[rocket::async_test]
async fn enrollment_settings_require_interactive_admin_and_current_revision() {
    let temp = Sandbox::new();
    let state = ApiState::new_with_db(temp.0.join("db.sqlite3")).await;
    state.policy().initialize_catalog().await.unwrap();
    let admin = account(&state, "policy-admin", true).await;
    let regular = account(&state, "policy-user", false).await;
    let key = state
        .create_api_key(
            &state.find_session(&admin).await.unwrap(),
            &serde_json::from_value(json!({"name":"test","scopes":["policy:read","policy:write"]}))
                .unwrap(),
            false,
        )
        .await
        .unwrap();
    let client = Client::tracked(mount(rocket::build().manage(state), None))
        .await
        .unwrap();
    let path = "/enrollment-settings";
    let change = json!({"base_revision":"0","auto_approve_verified":true});
    for (method, body) in [(Method::Get, Value::Null), (Method::Put, change.clone())] {
        call(
            &client,
            &regular,
            method,
            path,
            body.clone(),
            Status::Unauthorized,
        )
        .await;
        let request = client
            .req(method, format!("{ROOT}{path}"))
            .header(Header::new("X-API-Key", key.secret.clone()));
        let response = if body.is_null() {
            request.dispatch().await
        } else {
            request.json(&body).dispatch().await
        };
        assert_eq!(response.status(), Status::Unauthorized);
    }
    let initial = call(&client, &admin, Method::Get, path, Value::Null, Status::Ok).await;
    assert_eq!(
        initial,
        json!({"revision":"0","auto_approve_verified":false})
    );
    call(
        &client,
        &admin,
        Method::Put,
        path,
        json!({"base_revision":"0","auto_approve_verified":true,"extra":true}),
        Status::UnprocessableEntity,
    )
    .await;
    let saved = call(&client, &admin, Method::Put, path, change, Status::Ok).await;
    assert_eq!(saved, json!({"revision":"1","auto_approve_verified":true}));
    let conflict = call(
        &client,
        &admin,
        Method::Put,
        path,
        json!({"base_revision":"0","auto_approve_verified":false}),
        Status::Conflict,
    )
    .await;
    assert_eq!(conflict["current_revision"], "1");
    assert_eq!(
        call(&client, &admin, Method::Get, path, Value::Null, Status::Ok).await,
        saved
    );
}

#[rocket::async_test]
async fn policy_password_reveal_rejects_regular_users_and_programmatic_keys() {
    let temp = Sandbox::new();
    let state = ApiState::new_with_db(temp.0.join("db.sqlite3")).await;
    let admin = account(&state, "interactive-admin", true).await;
    let regular = account(&state, "regular-peer", false).await;
    let key = state
        .create_api_key(
            &state.find_session(&admin).await.unwrap(),
            &serde_json::from_value(json!({"name":"test","scopes":["peers:read"]})).unwrap(),
            false,
        )
        .await
        .unwrap();
    let client = Client::tracked(mount(rocket::build().manage(state), None))
        .await
        .unwrap();
    let path = "/device-password/reveal";
    let body = json!({"peer_guid":Uuid::new_v4().to_string()});
    call(
        &client,
        &regular,
        Method::Post,
        path,
        body.clone(),
        Status::Unauthorized,
    )
    .await;
    let denied = client
        .post(format!("{ROOT}{path}"))
        .header(Header::new("X-API-Key", key.secret))
        .header(ContentType::JSON)
        .body(body.to_string())
        .dispatch()
        .await;
    assert_eq!(denied.status(), Status::Forbidden);
    assert_eq!(denied.headers().get_one("Cache-Control"), Some("no-store"));
    call(
        &client,
        &admin,
        Method::Post,
        path,
        body,
        Status::ServiceUnavailable,
    )
    .await;
}

#[cfg(unix)]
#[rocket::async_test]
async fn policy_branding_requires_device_proof_and_disables_caching() {
    let temp = Sandbox::new();
    let state = ApiState::new_with_db(temp.0.join("db.sqlite3")).await;
    let signer = Signer::open("https://policy.example.invalid", &temp.0.join("key"), true).unwrap();
    let client = Client::tracked(mount(rocket::build().manage(state), Some(signer)))
        .await
        .unwrap();
    let response = client
        .post(format!("{ROOT}/branding?logo_sha256={}", "0".repeat(64)))
        .header(ContentType::JSON)
        .body(r#"{"payload":"","signature":"","challenge":{"payload":"","signature":""}}"#)
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Unauthorized);
    assert_eq!(
        response.headers().get_one("Cache-Control"),
        Some("no-store")
    );
}
