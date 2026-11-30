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
        std::fs::remove_dir_all(&self.0).unwrap();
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
        json!({"defaults":{"approve-mode":"password"},"enforced":{}}),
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
