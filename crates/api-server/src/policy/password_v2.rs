use super::*;
use state::policy::{OwnerConfirmation, PasswordChange, PasswordRotation};

pub(super) fn routes() -> Vec<rocket::Route> {
    routes![
        device_password,
        inventory,
        preview,
        apply,
        rotate,
        reveal,
        reveal_offered,
        owner
    ]
}

pub(super) fn scheduler() -> rocket::fairing::AdHoc {
    rocket::fairing::AdHoc::on_liftoff("Managed password rotation", |rocket| {
        Box::pin(async move {
            let Some(state) = rocket.state::<ApiState>() else {
                return;
            };
            let Some(signer) = rocket.state::<Delivery>().and_then(|d| d.signer.as_ref()) else {
                return;
            };
            let rotation = state.policy().password_rotation_task(signer);
            let shutdown = rocket.shutdown();
            rocket::tokio::spawn(async move {
                rocket::tokio::select! {
                    _ = shutdown => (),
                    _ = rotation => (),
                }
            });
        })
    })
}

#[post("/device-password", format = "json", data = "<request>")]
async fn device_password(
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    request: Json<DeviceRequest>,
) -> Reply<Signed> {
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .device_password_v2(signer, request.into_inner())
            .await,
    )
}

#[get("/passwords")]
async fn inventory(
    admin: AuthenticatedTenantAdmin,
    state: &State<ApiState>,
    delivery: &State<Delivery>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(state.policy().password_inventory(signer, &admin.info).await)
}

#[post("/passwords/preview", format = "json", data = "<request>")]
async fn preview(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    request: Json<PasswordChange>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .change_password_policy(signer, &admin.info, request.into_inner(), false)
            .await,
    )
}

#[post("/passwords/apply", format = "json", data = "<request>")]
async fn apply(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    request: Json<PasswordChange>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .change_password_policy(signer, &admin.info, request.into_inner(), true)
            .await,
    )
}

#[post("/passwords/rotate", format = "json", data = "<request>")]
async fn rotate(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    request: Json<PasswordRotation>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .rotate_password(signer, &admin.info, request.into_inner())
            .await,
    )
}

#[post("/passwords/reveal", format = "json", data = "<request>")]
async fn reveal(
    admin: AuthenticatedTenantAdmin,
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    request: Json<PasswordReveal>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .reveal_password_v2(signer, &admin.info, &request)
            .await,
    )
}

#[post("/passwords/reveal-offered", format = "json", data = "<request>")]
async fn reveal_offered(
    admin: AuthenticatedTenantAdmin,
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    request: Json<PasswordReveal>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .reveal_offered_password_v2(signer, &admin.info, &request)
            .await,
    )
}

#[post("/passwords/owner", format = "json", data = "<request>")]
async fn owner(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    request: Json<OwnerConfirmation>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .confirm_password_owner(signer, &admin.info, request.into_inner())
            .await,
    )
}
