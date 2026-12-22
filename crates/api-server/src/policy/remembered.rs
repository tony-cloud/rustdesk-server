use super::{error_response, Delivery, Reply};
use crate::{AuthenticatedAdmin, AuthenticatedUser};
use rocket::{get, http::Status, post, response::status::Custom, routes, serde::json::Json, State};
use serde_json::{json, Value};
use state::{
    policy::{PolicyError, RememberAccount, RememberSelector, Signed},
    ApiState,
};

pub(super) fn routes() -> Vec<rocket::Route> {
    routes![host, account, forget, tokens, preview, revoke]
}

fn reply(result: Result<Value, PolicyError>) -> Reply {
    match result {
        Ok(v) => Ok(Json(v)),
        Err(PolicyError::Forbidden) => Err(Custom(
            Status::Forbidden,
            Json(json!({"error":"Remembered access denied"})),
        )),
        Err(e) => Err(error_response(e)),
    }
}

#[post("/remembered/host", format = "json", data = "<body>")]
async fn host(
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    body: Json<Signed>,
) -> Result<Custom<Json<Signed>>, Custom<Json<Value>>> {
    let signer = delivery.signer().map_err(error_response)?;
    let (allowed, signed) = state
        .policy()
        .remember_host(signer, body.into_inner())
        .await
        .map_err(|e| match e {
            PolicyError::Storage(_) => error_response(PolicyError::Unavailable),
            PolicyError::Forbidden => {
                Custom(Status::Forbidden, Json(json!({"error":"Invalid request"})))
            }
            _ => error_response(e),
        })?;
    Ok(Custom(
        if allowed {
            Status::Ok
        } else {
            Status::Forbidden
        },
        Json(signed),
    ))
}

#[post("/remembered/account", format = "json", data = "<body>")]
async fn account(
    user: AuthenticatedUser,
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    body: Json<RememberAccount>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .remember_account(signer, &user.info, body.into_inner())
            .await,
    )
}

#[post("/remembered/forget", format = "json", data = "<body>")]
async fn forget(state: &State<ApiState>, delivery: &State<Delivery>, body: Json<Signed>) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .remember_forget(signer, body.into_inner())
            .await,
    )
}

#[get("/remembered/tokens")]
async fn tokens(admin: AuthenticatedAdmin, state: &State<ApiState>) -> Reply {
    reply(state.policy().remember_tokens(&admin.info).await)
}

#[post("/remembered/preview", format = "json", data = "<body>")]
async fn preview(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    body: Json<RememberSelector>,
) -> Reply {
    reply(
        state
            .policy()
            .remember_revoke(&admin.info, body.into_inner(), false)
            .await,
    )
}

#[post("/remembered/revoke", format = "json", data = "<body>")]
async fn revoke(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    body: Json<RememberSelector>,
) -> Reply {
    reply(
        state
            .policy()
            .remember_revoke(&admin.info, body.into_inner(), true)
            .await,
    )
}
