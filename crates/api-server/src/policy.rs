use crate::{AuthenticatedAdmin, AuthenticatedTenantAdmin};
use rocket::{
    delete,
    fairing::{Fairing, Info, Kind},
    get,
    http::{Header, Status},
    post, put,
    request::Request,
    response::status::Custom,
    routes,
    serde::json::Json,
    Build, Response, Rocket, State,
};
use serde_json::{json, Value};
use state::{
    policy::{
        self, Assignment, BootstrapApproval, ChallengeRequest, DeviceRequest, EnrollmentRequest,
        GroupChange, HostVerification, PasswordReveal, PolicyError, RecoveryDecision,
        RevisionChange, Scope, ScopeChange, Signed, Signer, TemplateAssignment, TemplateChange,
        TicketRequest,
    },
    ApiState,
};
use std::path::Path;

mod password_v2;
mod remembered;

struct Delivery {
    signer: Option<Signer>,
}

impl Delivery {
    fn signer(&self) -> Result<&Signer, PolicyError> {
        self.signer.as_ref().ok_or(PolicyError::Unavailable)
    }
}

pub(crate) fn mount(rocket: Rocket<Build>, signer: Option<Signer>) -> Rocket<Build> {
    let mut v2 = password_v2::routes();
    v2.extend(remembered::routes());
    let rocket = rocket
        .attach(password_v2::scheduler())
        .mount("/api/policy/v2", v2);
    rocket.manage(Delivery { signer }).attach(NoCache).mount(
        "/api/policy/v1",
        routes![
            get_catalog,
            get_enrollment_settings,
            put_enrollment_settings,
            get_scope,
            put_scope,
            get_groups,
            post_group,
            put_group,
            delete_group,
            get_templates,
            post_template,
            put_template,
            delete_template,
            put_default_template,
            devices,
            assign,
            assign_template,
            approve_bootstrap,
            decide_recovery,
            verify_host,
            recover,
            ticket,
            revoke,
            request_restart,
            device_status,
            audit,
            challenge,
            bootstrap,
            enroll,
            sync,
            branding,
            device_password,
            reveal_device_password,
        ],
    )
}

pub(crate) async fn configure(state: &ApiState, database: &Path) -> Option<Signer> {
    if let Err(error) = state.policy().initialize_catalog().await {
        log::error!("Cannot initialize managed settings catalog: {error:?}");
        return None;
    }
    let authority = std::env::var("POLICY_AUTHORITY")
        .ok()
        .filter(|value| !value.is_empty())?;
    let create = match state.policy().requires_signer().await {
        Ok(required) => !required,
        Err(error) => {
            log::error!("Cannot check managed settings key requirement: {error:?}");
            return None;
        }
    };
    let path = database.with_file_name("policy_ed25519");
    match rocket::tokio::task::spawn_blocking(move || Signer::open(&authority, &path, create)).await
    {
        Ok(Ok(mut signer)) => {
            let path = database.with_file_name("policy_device_password_key");
            if let Err(error) = state
                .policy()
                .configure_password_key(&mut signer, &path)
                .await
            {
                log::error!("Managed device passwords unavailable: {error:?}");
            }
            Some(signer)
        }
        Ok(Err(error)) => {
            log::error!("Managed settings delivery unavailable: {error}");
            None
        }
        Err(error) => {
            log::error!("Managed settings key initialization failed: {error}");
            None
        }
    }
}

struct NoCache;

#[rocket::async_trait]
impl Fairing for NoCache {
    fn info(&self) -> Info {
        Info {
            name: "Managed settings cache control",
            kind: Kind::Response,
        }
    }

    async fn on_response<'r>(&self, request: &'r Request<'_>, response: &mut Response<'r>) {
        if request.uri().path().as_str().starts_with("/api/policy/") {
            response.set_header(Header::new("Cache-Control", "no-store"));
        }
    }
}

type Reply<T = Value> = Result<Json<T>, Custom<Json<Value>>>;

fn error_response(error: PolicyError) -> Custom<Json<Value>> {
    let (status, error) = match error {
        PolicyError::Forbidden => (
            Status::Unauthorized,
            "Managed settings authorization failed".into(),
        ),
        PolicyError::NotFound => (
            Status::NotFound,
            "Policy target or revision not found".into(),
        ),
        PolicyError::Invalid(reason) => (Status::UnprocessableEntity, reason),
        PolicyError::Conflict(revision) => {
            return Custom(
                Status::Conflict,
                Json(json!({
                    "error": "The policy changed. Refresh and review the current revision.",
                    "current_revision": revision.to_string()
                })),
            )
        }
        PolicyError::RecoveryNeeded => {
            return Custom(Status::Conflict, Json(json!({"code": "recovery_needed"})))
        }
        PolicyError::InstanceConflict => {
            return Custom(Status::Conflict, Json(json!({"code": "instance_conflict"})))
        }
        PolicyError::CatalogMismatch => {
            return Custom(
                Status::Conflict,
                Json(json!({
                    "error": "The device catalog and policy publication are incompatible.",
                    "code": "catalog_mismatch"
                })),
            )
        }
        PolicyError::Unavailable => (
            Status::ServiceUnavailable,
            "Managed settings delivery is unavailable".into(),
        ),
        PolicyError::Storage(error) => {
            log::error!("Managed settings database operation failed: {error}");
            (
                Status::InternalServerError,
                "Managed settings database operation failed".into(),
            )
        }
    };
    Custom(status, Json(json!({ "error": error })))
}

fn reply<T>(result: Result<T, PolicyError>) -> Reply<T> {
    result.map(Json).map_err(error_response)
}

#[get("/catalog")]
fn get_catalog(_admin: AuthenticatedAdmin, delivery: &State<Delivery>) -> Reply {
    let catalog = policy::catalog().map_err(error_response)?;
    Ok(Json(json!({
        "catalog": catalog,
        "delivery": delivery.signer.as_ref().map(Signer::identity),
    })))
}

#[get("/enrollment-settings")]
async fn get_enrollment_settings(admin: AuthenticatedAdmin, state: &State<ApiState>) -> Reply {
    reply(state.policy().enrollment_settings(&admin.info).await)
}

#[put("/enrollment-settings", format = "json", data = "<change>")]
async fn put_enrollment_settings(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    change: Json<policy::settings::EnrollmentSettingsChange>,
) -> Reply {
    reply(
        state
            .policy()
            .set_enrollment_settings(&admin.info, change.into_inner())
            .await,
    )
}

#[get("/scopes/<kind>/<id>")]
async fn get_scope(
    _admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    kind: &str,
    id: &str,
) -> Reply {
    let scope = Scope::parse(kind, id).map_err(error_response)?;
    reply(state.policy().scope(scope).await)
}

#[put("/scopes/<kind>/<id>", format = "json", data = "<change>")]
async fn put_scope(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    kind: &str,
    id: &str,
    change: Json<ScopeChange>,
) -> Reply {
    let scope = Scope::parse(kind, id).map_err(error_response)?;
    reply(
        state
            .policy()
            .publish(&admin.info, scope, change.into_inner())
            .await,
    )
}

#[get("/groups")]
async fn get_groups(_admin: AuthenticatedAdmin, state: &State<ApiState>) -> Reply {
    reply(state.policy().groups().await)
}

#[post("/groups", format = "json", data = "<change>")]
async fn post_group(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    change: Json<GroupChange>,
) -> Reply {
    reply(
        state
            .policy()
            .save_group(&admin.info, None, change.into_inner())
            .await,
    )
}

#[put("/groups/<id>", format = "json", data = "<change>")]
async fn put_group(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    id: &str,
    change: Json<GroupChange>,
) -> Reply {
    reply(
        state
            .policy()
            .save_group(&admin.info, Some(id), change.into_inner())
            .await,
    )
}

#[delete("/groups/<id>", format = "json", data = "<change>")]
async fn delete_group(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    id: &str,
    change: Json<RevisionChange>,
) -> Reply {
    reply(
        state
            .policy()
            .delete_group(&admin.info, id, change.into_inner())
            .await,
    )
}

#[get("/templates")]
async fn get_templates(_admin: AuthenticatedAdmin, state: &State<ApiState>) -> Reply {
    reply(state.policy().templates().await)
}

#[post("/templates", format = "json", data = "<change>")]
async fn post_template(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    change: Json<TemplateChange>,
) -> Reply {
    reply(
        state
            .policy()
            .save_template(&admin.info, None, change.into_inner())
            .await,
    )
}

#[put("/templates/<id>", format = "json", data = "<change>")]
async fn put_template(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    id: &str,
    change: Json<TemplateChange>,
) -> Reply {
    reply(
        state
            .policy()
            .save_template(&admin.info, Some(id), change.into_inner())
            .await,
    )
}

#[delete("/templates/<id>", format = "json", data = "<change>")]
async fn delete_template(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    id: &str,
    change: Json<RevisionChange>,
) -> Reply {
    reply(
        state
            .policy()
            .delete_template(&admin.info, id, change.into_inner())
            .await,
    )
}

#[put("/templates/<id>/default", format = "json", data = "<change>")]
async fn put_default_template(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    id: &str,
    change: Json<RevisionChange>,
) -> Reply {
    reply(
        state
            .policy()
            .set_default_template(&admin.info, id, change.into_inner())
            .await,
    )
}

#[get("/devices")]
async fn devices(admin: AuthenticatedAdmin, state: &State<ApiState>) -> Reply {
    let mut result = state.policy().devices().await.map_err(error_response)?;
    if !admin.info.is_interactive() {
        if let Some(devices) = result["devices"].as_array_mut() {
            for device in devices.iter_mut().filter_map(Value::as_object_mut) {
                device.remove("aliases");
                device.remove("pending_approval");
                device.remove("pending_peer_ids");
                device.remove("pending_shared");
            }
        }
    }
    Ok(Json(result))
}

#[put("/devices/<guid>/group", format = "json", data = "<change>")]
async fn assign(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    guid: &str,
    change: Json<Assignment>,
) -> Reply {
    reply(
        state
            .policy()
            .assign(&admin.info, guid, change.into_inner())
            .await,
    )
}

#[put("/devices/<guid>/template", format = "json", data = "<change>")]
async fn assign_template(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    guid: &str,
    change: Json<TemplateAssignment>,
) -> Reply {
    reply(
        state
            .policy()
            .assign_template(&admin.info, guid, change.into_inner())
            .await,
    )
}

#[post("/devices/<guid>/bootstrap", format = "json", data = "<request>")]
async fn approve_bootstrap(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    guid: &str,
    request: Json<BootstrapApproval>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .approve_bootstrap(&admin.info, signer, guid, request.into_inner())
            .await,
    )
}

#[post("/devices/<guid>/enrollment", format = "json", data = "<request>")]
async fn ticket(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    guid: &str,
    request: Json<TicketRequest>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .ticket(&admin.info, signer, guid, request.into_inner())
            .await,
    )
}

#[delete("/devices/<guid>/enrollment", format = "json", data = "<change>")]
async fn revoke(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    guid: &str,
    change: Json<RevisionChange>,
) -> Reply {
    reply(
        state
            .policy()
            .revoke(&admin.info, guid, change.into_inner())
            .await,
    )
}

#[post("/devices/<guid>/restart", format = "json", data = "<change>")]
async fn request_restart(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    guid: &str,
    change: Json<RevisionChange>,
) -> Reply {
    reply(
        state
            .policy()
            .request_restart(&admin.info, guid, change.into_inner())
            .await,
    )
}

#[get("/devices/<guid>/status")]
async fn device_status(admin: AuthenticatedAdmin, state: &State<ApiState>, guid: &str) -> Reply {
    let mut result = state.policy().status(guid).await.map_err(error_response)?;
    if !admin.info.is_interactive() || !admin.info.is_system_admin() {
        if let Some(status) = result.as_object_mut() {
            status.remove("registrations");
            status.remove("recovery_requests");
            status.remove("host_verification");
        }
        if let Some(requests) = result["bootstrap_requests"].as_array_mut() {
            requests.retain(|request| {
                request.get("verified_peer_id").is_none()
                    && (request["requires_peer"] != true || request["approved"] == true)
            });
            for request in requests.iter_mut().filter_map(Value::as_object_mut) {
                request.remove("requires_peer");
            }
        }
    }
    Ok(Json(result))
}

#[get("/audit")]
async fn audit(_admin: AuthenticatedAdmin, state: &State<ApiState>) -> Reply {
    reply(state.policy().audit_log().await)
}

#[post("/challenge", format = "json", data = "<request>")]
async fn challenge(
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    request: Json<ChallengeRequest>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(state.policy().challenge(signer, request.into_inner()).await)
}

#[post("/bootstrap", format = "json", data = "<request>")]
async fn bootstrap(
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    request: Json<DeviceRequest>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(state.policy().bootstrap(signer, request.into_inner()).await)
}

#[post("/recover", format = "json", data = "<request>")]
async fn recover(
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    request: Json<DeviceRequest>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(state.policy().recover(signer, request.into_inner()).await)
}

#[post("/devices/<guid>/verify-host", format = "json", data = "<request>")]
async fn verify_host(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    guid: &str,
    request: Json<HostVerification>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .verify_host(&admin.info, signer, guid, request.into_inner())
            .await,
    )
}

#[post("/devices/<guid>/recovery", format = "json", data = "<request>")]
async fn decide_recovery(
    admin: AuthenticatedAdmin,
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    guid: &str,
    request: Json<RecoveryDecision>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .decide_recovery(&admin.info, signer, guid, request.into_inner())
            .await,
    )
}

#[post("/enroll", format = "json", data = "<request>")]
async fn enroll(
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    request: Json<EnrollmentRequest>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(state.policy().enroll(signer, request.into_inner()).await)
}

#[post("/sync", format = "json", data = "<request>")]
async fn sync(
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    request: Json<DeviceRequest>,
) -> Reply<Signed> {
    let signer = delivery.signer().map_err(error_response)?;
    reply(state.policy().sync(signer, request.into_inner()).await)
}

#[post("/branding?<logo_sha256>", format = "json", data = "<request>")]
async fn branding(
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    request: Json<DeviceRequest>,
    logo_sha256: Option<&str>,
) -> Reply {
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .branding(signer, request.into_inner(), logo_sha256)
            .await,
    )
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
            .device_password(signer, request.into_inner())
            .await,
    )
}

#[post("/device-password/reveal", format = "json", data = "<request>")]
async fn reveal_device_password(
    admin: AuthenticatedTenantAdmin,
    state: &State<ApiState>,
    delivery: &State<Delivery>,
    request: Json<PasswordReveal>,
) -> Reply {
    if !admin.info.is_interactive() {
        return Err(Custom(
            Status::Forbidden,
            Json(json!({"error": "Interactive session required"})),
        ));
    }
    let signer = delivery.signer().map_err(error_response)?;
    reply(
        state
            .policy()
            .reveal_device_password(signer, &admin.info, request.into_inner())
            .await,
    )
}

#[cfg(test)]
mod tests;
