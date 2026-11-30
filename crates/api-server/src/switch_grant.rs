use rocket::{http::Status, post, serde::json::Json, State};
use serde_json::{json, Value};
use state::{
    switch_grant::{Registration, RegistrationResult},
    ApiState,
};

#[post("/api/switch-grant", data = "<request>")]
pub async fn register(
    state: &State<ApiState>,
    request: Json<Registration>,
) -> Result<Json<Value>, Status> {
    let result = state.register_switch_grant(&request).await.map_err(|err| {
        log::error!("Failed to store switch grant: {err}");
        Status::ServiceUnavailable
    })?;
    Ok(Json(match result {
        RegistrationResult::Accepted => json!({"accepted": true}),
        RegistrationResult::Rejected => json!({"accepted": false}),
        RegistrationResult::ClockSkew(now) => json!({"accepted": false, "server_time": now}),
    }))
}
