// Copyright (c) 2024 Ronan LE MEILLAT for SCTG Development
//
// This file is part of the SCTGDesk project.
//
// SCTGDesk is free software: you can redistribute it and/or modify
// it under the terms of the Affero General Public License version 3 as
// published by the Free Software Foundation.
//
// SCTGDesk is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// Affero General Public License for more details.
//
// You should have received a copy of the Affero General Public License
// along with SCTGDesk. If not, see <https://www.gnu.org/licenses/agpl-3.0.html>.
mod api;
mod backup;
mod branding;
mod extended_json;
mod extended_request;
mod ip_geo;
mod policy;
mod secret_key;
mod server_update;
mod switch_grant;
mod tenant_api;
mod webclient_host;

use std::collections::HashMap;
use std::env;
use std::io::{Cursor, Read};
use std::path::PathBuf;
use std::sync::Arc;

use api::{ActionResponse, UnauthorizedError};
use extended_json::ExtendedJson;
use extended_request::ExtendedRequest;
use oauth2::oauth_provider::OAuthProvider;
use rocket::fairing::{Fairing, Info, Kind};
use rocket::form::validate::Len;
use rocket::http::{ContentType, Header, Status};
use rocket::response::{Redirect, Responder};
use rocket::{async_trait, delete, options, put, routes, uri};
use rocket::{Request, Response};

use s3software::{get_latest_signed_release_url, get_s3_config_file};

use state::{self};

#[cfg(feature = "ui")]
use ui;
use utils::guid_into_uuid;
use utils::AbProfile;
use utils::AbRule;
use utils::AbRuleAddRequest;
use utils::AbRuleDeleteRequest;
use utils::AbRulesResponse;
use utils::AbSharedAddRequest;
use utils::AbSharedNameRequest;
use utils::AddGoupRequest;
use utils::CpuCount;
use utils::PeersCountResponse;
use utils::Platform;
use utils::UpdateGoupRequest;
use utils::{
    self, get_host::get_host, AbPeer, AbPeersResponse, AbPersonal, AbSettingsResponse,
    AbSharedProfilesResponse, AbTag, BearerAuthToken, OidcAuthRequest, OidcAuthUrl, OidcResponse,
    OidcState, OidcUser, OidcUserInfo, OidcUserStatus,
};
use utils::{
    AuditConnDeleteRequest, AuditConnDeleteResponse, ChangePasswordRequest, ConfigCheckItem,
    ConfigCheckResponse, ConfigFileRequest, ConfigFileResponse, ConfigValidation, ErrorBody,
    Oauth2OptionsResponse, Oauth2OptionsUpdate, OauthIdentityItem, OauthIdentityLinkRequest,
    OauthIdentityUnlinkRequest, SessionSettingsResponse, SessionSettingsUpdate, UserProfile,
    UserProfileUpdate, WebClientResponse,
};
use utils::{AuditConnEvent, AuditConnList, AuditNoteRequest};
use utils::{DeviceGroupPayload, DeviceGroupsResponse};

use base64::prelude::{Engine as _, BASE64_STANDARD};
use rocket::{
    self, figment::Figment, get, post, response::status, serde::json::Json, Build, Rocket, State,
};
pub use secret_key::rocket_secret_key;
pub use state::switch_grant::redeem_switch_grant;
pub use state::{ApiState, UserPasswordInfo};
use utils::{
    include_png_as_base64, unwrap_or_return, uuid_into_guid, AbTagRenameRequest, AddUserRequest,
    AddressBook, DeleteUserRequest, EnableUserRequest, GroupsResponse, OidcSettingsResponse,
    PeersResponse, SoftwareResponse, SoftwareVersionResponse, UpdateUserRequest, UserList,
};
use utils::{
    AbGetResponse, AbRequest, AuditRequest, CurrentUserRequest, CurrentUserResponse,
    HeartbeatRequest, LoginReply, LoginRequest, LogoutReply, UserInfo, UsersResponse,
};

type AuthenticatedUser = state::AuthenticatedUser<BearerAuthToken>;
type AuthenticatedAdmin = state::AuthenticatedAdmin<BearerAuthToken>;
type AuthenticatedTenantAdmin = state::AuthenticatedTenantAdmin<BearerAuthToken>;

use rocket_okapi::{
    openapi, openapi_get_routes_spec,
    rapidoc::*,
    settings::{OpenApiSettings, UrlObject},
};
use uuid::Uuid;

use include_dir::{include_dir, Dir};

struct BrowserCors {
    allowed_origins: Vec<String>,
}

impl BrowserCors {
    fn configured() -> Self {
        let additional_origins = env::var("API_CORS_ALLOWED_ORIGINS").unwrap_or_default();
        let mut allowed_origins: Vec<String> = additional_origins
            .split(',')
            .filter_map(|value| trusted_browser_url(value.trim()))
            .filter(|url| url.path() == "/" && url.query().is_none() && url.fragment().is_none())
            .map(|url| url.origin().ascii_serialization())
            .collect();
        if let Some(url) = configured_web_client().and_then(|value| web_client_location(&value)) {
            allowed_origins.push(url.origin().ascii_serialization());
        }
        Self { allowed_origins }
    }
}

#[rocket::async_trait]
impl Fairing for BrowserCors {
    fn info(&self) -> Info {
        Info {
            name: "Allow configured browser origins",
            kind: Kind::Response,
        }
    }

    async fn on_response<'r>(&self, request: &'r Request<'_>, response: &mut Response<'r>) {
        response.adjoin_header(Header::new("Vary", "Origin"));
        let Some(origin) = request.headers().get_one("Origin") else {
            return;
        };
        if !self.allowed_origins.iter().any(|allowed| allowed == origin) {
            return;
        }
        response.set_header(Header::new(
            "Access-Control-Allow-Origin",
            origin.to_owned(),
        ));
        response.set_header(Header::new(
            "Access-Control-Allow-Methods",
            "POST, GET, PUT, DELETE, OPTIONS",
        ));
        response.set_header(Header::new(
            "Access-Control-Allow-Headers",
            "Authorization, Content-Type",
        ));
    }
}

/// # Answers to OPTIONS requests
#[openapi(tag = "Cors")]
#[options("/<_path..>")]
async fn options(_path: PathBuf) -> Result<(), std::io::Error> {
    Ok(())
}

pub fn database_path() -> PathBuf {
    env::var_os("DB_URL")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("db_v2.sqlite3"))
}

pub async fn build_rocket(figment: Figment) -> Rocket<Build> {
    let database = database_path();
    let state = ApiState::new_with_db(&database).await;
    let policy_signer = policy::configure(&state, &database).await;

    let rocket = rocket::custom(figment)
        .attach(BrowserCors::configured())
        .mount("/", {
            let settings = OpenApiSettings::new();
            let (mut routes, mut spec) = openapi_get_routes_spec![settings:
                options,
                login,
                audit_conn,
                audit_conn_active,
                audit_note,
                audit_conn_list,
                audit_conn_delete,
                peer_delete,
                config_file_get,
                config_file_validate,
                config_file_check,
                config_file_save,
                user_profile_get,
                user_profile_put,
                user_password_put,
                webclient,
                backup_download,
                login_options,
                ab_get,
                ab_post,
                ab,
                current_user,
                audit,
                logout,
                logout_all,
                heartbeat,
                sysinfo,
                groups,
                group_get,
                group_add,
                group_delete,
                group_update,
                users,
                users_client,
                user_add,
                user_delete,
                user_enable,
                sign_out_everywhere,
                user_update,
                peers,
                peers_count,
                peers_cpus,
                strategies,
                oidc_auth,
                oidc_state,
                oidc_callback,
                oidc_add,
                oidc_get,
                oauth2_options_get,
                oauth2_options_put,
                session_settings_get,
                session_settings_put,
                me_oauth_identities_get,
                me_oauth_identities_link,
                me_oauth_identities_link_status,
                me_oauth_identities_delete,
                admin_user_oauth_identities_get,
                admin_user_oauth_identities_delete,
                ab_peer_add,
                ab_peer_update,
                ab_peer_delete,
                ab_peers,
                ab_personal,
                ab_tags,
                ab_tag_add,
                ab_tag_update,
                ab_tag_rename,
                ab_tag_delete,
                ab_shared,
                ab_shared_add,
                ab_shared_delete,
                ab_shared_name,
                ab_settings,
                ab_rules,
                ab_rule_add,
                ab_rule_delete,
                software,
                software_version,
                software_releases_latest,
                software_version_latest,
                software_download,
                software_download_client,
                device_group_accessible,
                software_releases_tag,
                webconsole_index,
                webconsole_index_html,
                // webconsole_assets,
            ];
            spec.info.title = "TcDesk Server API".to_owned();
            routes.push(rocket_okapi::get_openapi_route(spec, &settings));
            routes
        })
        .mount("/",routes![
            livez,
            readyz,
            favicon,
            webconsole_vue,
            openapi_snippet,
            switch_grant::register,
        ])
        .mount(
            "/api/doc/",
            make_rapidoc(&RapiDocConfig {
                title: Some("TcDesk Server API".to_owned()),
                custom_html: Some(include_str!("../../../web/rapidoc/index.html").to_owned()),
                slots: SlotsConfig{
                    logo: Some(include_png_as_base64!("../../../web/console/public/tcdesk.png")),
                    footer: Some(r#"<a href="https://github.com/tony-cloud/rustdesk-server/releases">TcDesk Server releases</a>"#.to_owned()),
                    ..Default::default()
                },
                general: GeneralConfig {
                    spec_urls: vec![UrlObject::new("General", "../../openapi.json")],
                    ..Default::default()
                },
                hide_show: HideShowConfig {
                    allow_spec_url_load: false,
                    allow_spec_file_load: false,
                    allow_spec_file_download: true,
                    show_curl_before_try: true,
                    ..Default::default()
                },
                ..Default::default()
            }),
        )
        .manage(state);
    let db_path_str = env::var("DB_URL").unwrap_or_else(|_| "db_v2.sqlite3".to_string());
    let web_client_host =
        webclient_host::WebClientHost::resolve(Some(std::path::Path::new(&db_path_str)));
    let rocket = policy::mount(rocket, policy_signer);
    let rocket = server_update::mount(rocket, server_update::configure());
    let rocket = tenant_api::mount(rocket);
    let rocket = branding::mount(rocket);
    let rocket = ip_geo::mount(rocket);
    let rocket = webclient_host::mount(rocket, web_client_host);

    #[cfg(feature = "ui")]
    {
        rocket = ui::update_rocket(rocket);
    }

    rocket
}

async fn record_login(state: &ApiState, id: &str, uuid: &str, token: &utils::Token) {
    if let Err(err) = state.record_login_host(token, id, uuid).await {
        log::warn!("Could not record the login host: {err}");
    }
}

/// # User Login
///
/// This function is an API endpoint that allows a user to log in without oauth.
/// It is tagged with "login" for OpenAPI documentation. <br>
///
/// ## Parameters
///
/// - `request`: The request data, which includes the user's username and password.  <br>
///
/// ## Returns
///
/// If successful, this function returns a `Json<LoginReply>` object, which includes the user's information and access token.  <br>
/// If the user is not authorized, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the user is not authorized or if the system is in maintenance mode.
#[openapi(tag = "login")]
#[post("/api/login", format = "application/json", data = "<request>")]
async fn login(
    state: &State<ApiState>,
    request: Json<LoginRequest>,
) -> Result<Json<LoginReply>, UnauthorizedError> {
    let status_forbidden = || UnauthorizedError("Wrong username or password".to_string());

    let user_password_info = UserPasswordInfo::from_password(request.password.as_str());
    let (user, access_token) = state
        .user_login(&request.username, user_password_info, false)
        .await
        .ok_or_else(status_forbidden)?;

    let reply = LoginReply {
        response_type: "access_token".to_string(),
        user: user,
        access_token,
    };

    record_login(state, &request.id, &request.uuid, &access_token).await;

    state.check_maintenance().await;

    Ok(Json(reply))
}

/// # Get the User's Legacy Address Book
///
/// This function is an API endpoint that allows an authenticated user to retrieve their legacy address book. <br>
/// Earlier versions of TcDesk used the legacy address book. <br>
/// Rustdesk client uses the legacy address book if it cannot find the new one <br>
/// It is tagged with "address book legacy" for OpenAPI documentation.
///
/// ## Parameters
///
/// - none
///
/// ## Returns
///
/// If successful, this function returns a `Json<AbGetResponse>` object, which includes the legacy address book information.  <br>
/// If the user is not authorized, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the user is not authorized.
///
/// The answer to a request that the user is not allowed to make: 403, not 401, which clients take for an ended session.
fn forbidden() -> status::Custom<()> {
    status::Custom(Status::Forbidden, ())
}

#[openapi(tag = "address book legacy")]
#[get("/api/ab", format = "application/json")]
async fn ab_get(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<AbGetResponse>, status::Unauthorized<()>> {
    ab_get_handler(state, user).await
}

/// # Get the User's Address Book
///
/// This function is an API endpoint that allows an authenticated user to retrieve their address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - none
///
/// ## Returns
///
/// If successful, this function returns a `Json<AbGetResponse>` object, which includes the address book information.  <br>
/// If the user is not authorized, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the user is not authorized.
///
/// # Example
///
/// POST /api/ab/get
#[openapi(tag = "address book")]
#[post("/api/ab/get", format = "application/json")]
async fn ab_post(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<AbGetResponse>, status::Unauthorized<()>> {
    ab_get_handler(state, user).await
}

/// Common handler for the user's address book
///
/// # Arguments
///
/// * `state` - The API state
/// * `user` - The authenticated user supplied via a Bearer token
///
/// # Returns
///
/// The user's address book in JSON format
async fn ab_get_handler(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<AbGetResponse>, status::Unauthorized<()>> {
    log::debug!("ab get");

    // Get the user's address book from the state
    let abi = state
        .get_user_address_book(user.info.user_id)
        .await
        .unwrap_or_else(|| AddressBook::empty());

    let error = if abi.ab.is_empty() { Some(true) } else { None };
    // Create the reply with the address book and a timestamp
    let reply = AbGetResponse {
        error: error,
        updated_at: if error.is_some() {
            Some("now".to_string())
        } else {
            None
        },
        data: abi.ab,
    };

    // Check if the server is in maintenance mode
    state.check_maintenance().await;

    // Debug log the reply

    // Return the reply as JSON
    Ok(Json(reply))
}

/// Set the user's address book
#[openapi(tag = "address book legacy")]
#[post("/api/ab", format = "application/json", data = "<request>")]
async fn ab(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<AbRequest>,
) -> Result<(), status::Unauthorized<()>> {
    let ab = request.data.clone();

    let ab = AddressBook {
        ab,
        ..Default::default()
    };

    let _ = unwrap_or_return!(state
        .set_user_address_book(user.info.user_id, ab)
        .await
        .ok_or(Err(status::Unauthorized::<()>(()))));

    state.check_maintenance().await;

    Ok(())
}

/// # Get the Current User
///
/// This function is an API endpoint that allows an authenticated user to retrieve their current user information.
/// It is tagged with "user" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: The request data, which includes the current user information.  <br>
///
/// ## Returns
///
/// If successful, this function returns a `Json<CurrentUserResponse>` object, which includes the current user information.  <br>
/// If the user is not authorized, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the user is not authorized.
#[openapi(tag = "user")]
#[post("/api/currentUser", format = "application/json", data = "<request>")]
async fn current_user(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<CurrentUserRequest>,
) -> Result<Json<CurrentUserResponse>, status::Unauthorized<()>> {
    log::debug!("current_user authenticated request: {:?}", request);

    let username = unwrap_or_return!(state
        .get_current_user_name(&user.info)
        .await
        .ok_or(Err(status::Unauthorized::<()>(()))));

    let reply = CurrentUserResponse {
        data: UserInfo {
            name: username,
            ..Default::default()
        },
    };

    log::debug!("current_user reply: {:?}", reply);
    Ok(Json(reply))
}

/// Audit
#[openapi(tag = "todo")]
#[post("/api/audit", format = "application/json", data = "<request>")]
async fn audit(state: &State<ApiState>, request: Json<AuditRequest>) {
    log::debug!("audit: {:?}", request);
    state.check_maintenance().await;
}

/// # Log the User Out
///
/// This function is an API endpoint that allows an authenticated user to log out.
/// It is tagged with "login" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: The request data, which includes the current user information.  <br>
///
/// ## Returns
///
/// If successful, this function returns a `Json<LogoutReply>` object, which includes a success message.  <br>
/// If the user is not authorized, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the user is not authorized.
///
/// # Connection events, posted by the devices
///
/// The RustDesk clients post here, from the device that is controlled, when a connection opens, when its
/// authentication is known (who controls, and how) and when it closes; the controlling client may also post
/// the note of the session. The post is not authenticated (the clients do not send a token): events of devices
/// that did not register with the server are dropped, and a retried post (same `nonce`) is applied once.
#[openapi(tag = "audit")]
#[post("/api/audit/conn", format = "application/json", data = "<request>")]
async fn audit_conn(state: &State<ApiState>, request: Json<AuditConnEvent>) {
    log::debug!("audit conn: {:?}", request);
    state.audit_conn_event(&request).await;
    state.check_maintenance().await;
}

/// # The guid of the record of a session
///
/// The controlling client asks for it to set the note at the end of the connection (`PUT /api/audit`). Answers
/// `null` until the device has posted the connection. The record becomes the user's: the user then sees it in
/// its own history and may set its note.
#[openapi(tag = "audit")]
#[get("/api/audit/conn/active?<id>&<session_id>&<conn_type>")]
async fn audit_conn_active(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    id: &str,
    session_id: &str,
    #[allow(unused_variables)] conn_type: Option<u32>,
) -> Json<Option<String>> {
    Json(
        state
            .audit_conn_active_guid(&user.info.user_id, id, session_id)
            .await,
    )
}

/// # Purge the history of the connections
///
/// Administrators only. Deletes the listed records (`guids`), or every record when `all` is true.
#[openapi(tag = "audit")]
#[delete("/api/audit/conn", format = "application/json", data = "<request>")]
async fn audit_conn_delete(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<AuditConnDeleteRequest>,
) -> Result<Json<AuditConnDeleteResponse>, status::Custom<()>> {
    if !state
        .is_current_user_admin(&user.info)
        .await
        .unwrap_or(false)
    {
        return Err(forbidden());
    }
    let deleted = state.audit_conn_delete(&request.guids, request.all).await;
    Ok(Json(AuditConnDeleteResponse { deleted }))
}

/// # Delete a device
///
/// Administrators only. Removes the device `id` from the list of devices. The address books and the history
/// of connections are left alone, and a device that is still running registers itself again at its next
/// heartbeat. Answers 404 when no device has this id.
#[openapi(tag = "peer")]
// no `format`: Rocket checks the Content-Type of a DELETE, and a browser sends none when there is no body
#[delete("/api/peers/<id>")]
async fn peer_delete(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    id: &str,
) -> Result<Json<serde_json::Value>, status::Custom<()>> {
    if !state
        .is_current_user_admin(&user.info)
        .await
        .unwrap_or(false)
    {
        return Err(forbidden());
    }
    match state.delete_peer(id).await {
        Some(0) => Err(status::Custom(Status::NotFound, ())),
        Some(_) => Ok(Json(serde_json::json!({ "ok": true }))),
        None => Err(status::Custom(Status::InternalServerError, ())),
    }
}

/// Where the editable configuration file `name` lives, and the text to show when it does not exist yet.
/// `None` for a name that is not editable: only these two files are, never an arbitrary path.
fn config_file_target(name: &str) -> Option<(PathBuf, &'static str)> {
    match name {
        "s3" => Some((
            PathBuf::from(
                env::var("S3CONFIG_FILE").unwrap_or_else(|_| "s3config.toml".to_string()),
            ),
            s3software::CONFIG_TEMPLATE,
        )),
        "oauth2" => Some((
            PathBuf::from(oauth2::get_providers_config_file()),
            oauth2::CONFIG_TEMPLATE,
        )),
        _ => None,
    }
}

/// Runs the validator of the file `name` and wraps its answer.
fn validate_config_content(name: &str, content: &str) -> ConfigValidation {
    let (errors, warnings) = match name {
        "s3" => s3software::validate_config_toml(content),
        _ => oauth2::validate_config_toml(content),
    };
    ConfigValidation {
        valid: errors.is_empty(),
        errors,
        warnings,
    }
}

/// The body of a refusal of the settings endpoints, in the shape of a validation so the console has one
/// thing to display.
fn config_refusal(status: Status, message: &str) -> status::Custom<Json<ConfigValidation>> {
    status::Custom(
        status,
        Json(ConfigValidation {
            valid: false,
            errors: vec![message.to_string()],
            warnings: vec![],
        }),
    )
}

/// Checks the user is an administrator and the file name is editable.
async fn config_file_guard(
    state: &State<ApiState>,
    user: &AuthenticatedUser,
    name: &str,
) -> Result<(PathBuf, &'static str), status::Custom<Json<ConfigValidation>>> {
    if !state
        .is_current_user_admin(&user.info)
        .await
        .unwrap_or(false)
    {
        return Err(config_refusal(Status::Forbidden, "Administrators only."));
    }
    config_file_target(name)
        .ok_or_else(|| config_refusal(Status::NotFound, "Unknown configuration file."))
}

/// # Read a configuration file
///
/// Administrators only. `name` is `s3` or `oauth2`. The raw TOML is returned (secrets included: the
/// administrator is the one who edits them). A missing file gives `exists: false` and a commented template.
#[openapi(tag = "settings")]
#[get("/api/settings/config/<name>", format = "application/json")]
async fn config_file_get(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    name: &str,
) -> Result<Json<ConfigFileResponse>, status::Custom<Json<ConfigValidation>>> {
    let (path, template) = config_file_guard(state, &user, name).await?;
    let (exists, content) = match std::fs::read_to_string(&path) {
        Ok(c) => (true, c),
        Err(_) => (false, template.to_string()),
    };
    Ok(Json(ConfigFileResponse {
        name: name.to_string(),
        path: path.display().to_string(),
        exists,
        content,
    }))
}

/// # Validate a configuration file without saving it
///
/// Administrators only. Parses the text and checks the values (no network access).
#[openapi(tag = "settings")]
#[post(
    "/api/settings/config/<name>/validate",
    format = "application/json",
    data = "<request>"
)]
async fn config_file_validate(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    name: &str,
    request: Json<ConfigFileRequest>,
) -> Result<Json<ConfigValidation>, status::Custom<Json<ConfigValidation>>> {
    config_file_guard(state, &user, name).await?;
    Ok(Json(validate_config_content(name, &request.content)))
}

/// # Check a configuration file against the real services
///
/// Administrators only. Unlike `validate` this talks to the network, with the values of the text (saved or
/// not): for `s3`, the connection and the presence of each download file; for `oauth2`, whether each provider
/// recognises the application (`app_id` / `app_secret`) and its authorization page answers. It is slow (up to
/// a few seconds per provider or file), hence a separate endpoint. A real sign-in needs a person and is tested
/// from the console with the login flow.
#[openapi(tag = "settings")]
#[post(
    "/api/settings/config/<name>/check",
    format = "application/json",
    data = "<request>"
)]
async fn config_file_check(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    name: &str,
    request: ExtendedJson<ConfigFileRequest>,
) -> Result<Json<ConfigCheckResponse>, status::Custom<Json<ConfigValidation>>> {
    config_file_guard(state, &user, name).await?;
    // the redirect URI the server really gives to the providers (see `oidc_auth`)
    let callback_url = format!("{}/api/oidc/callback", get_host(request.headers()));
    let content = request.data.content;
    let checks: Vec<(String, &str, String)> = if name == "s3" {
        s3software::check_live(&content)
            .await
            .into_iter()
            .map(|c| (c.target, c.level, c.message))
            .collect()
    } else {
        oauth2::check_live(&content, &callback_url)
            .await
            .into_iter()
            .map(|c| (c.target, c.level, c.message))
            .collect()
    };
    Ok(Json(ConfigCheckResponse {
        checks: checks
            .into_iter()
            .map(|(target, level, message)| ConfigCheckItem {
                target,
                level: level.to_string(),
                message,
            })
            .collect(),
    }))
}

/// # Save a configuration file
///
/// Administrators only. The text is validated first (HTTP 422 with the validation if it is not valid). It is
/// then written atomically (temporary file, then rename), the previous file is kept as `<file>.bak`, and the
/// cached OAuth2 providers are dropped so the change applies without a restart.
#[openapi(tag = "settings")]
#[put(
    "/api/settings/config/<name>",
    format = "application/json",
    data = "<request>"
)]
async fn config_file_save(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    name: &str,
    request: Json<ConfigFileRequest>,
) -> Result<Json<ConfigValidation>, status::Custom<Json<ConfigValidation>>> {
    let (path, _) = config_file_guard(state, &user, name).await?;
    let validation = validate_config_content(name, &request.content);
    if !validation.valid {
        return Err(status::Custom(
            Status::UnprocessableEntity,
            Json(validation),
        ));
    }
    write_config_atomically(&path, &request.content).map_err(|e| {
        log::error!("cannot write {}: {}", path.display(), e);
        config_refusal(
            Status::InternalServerError,
            "The file could not be written.",
        )
    })?;
    if name == "oauth2" {
        state.invalidate_oauth2_config().await;
    }
    Ok(Json(validation))
}

/// Writes `content` to `path` so a crash never leaves a half-written file: the text goes to a sibling
/// temporary file which then replaces `path` with a rename (atomic on one filesystem). The previous file is
/// copied to `<path>.bak` first, and its permissions are kept (the files hold secrets).
fn write_config_atomically(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    let sibling = |suffix: &str| {
        let mut os = path.as_os_str().to_owned();
        os.push(suffix);
        PathBuf::from(os)
    };
    if path.exists() {
        std::fs::copy(path, sibling(".bak"))?;
    }
    let tmp = sibling(".tmp");
    std::fs::write(&tmp, content)?;
    if let Ok(meta) = std::fs::metadata(path) {
        std::fs::set_permissions(&tmp, meta.permissions())?;
    }
    std::fs::rename(&tmp, path)
}

/// Maps a [`state::ProfileError`] to its HTTP status and a message.
fn profile_error(e: state::ProfileError) -> status::Custom<Json<ErrorBody>> {
    use state::ProfileError::*;
    let (status, error) = match e {
        Invalid(m) => (Status::BadRequest, m),
        TooLarge => (
            Status::PayloadTooLarge,
            "The avatar is too large.".to_string(),
        ),
        WrongPassword => (
            Status::Forbidden,
            "The current password is wrong.".to_string(),
        ),
        Internal => (Status::InternalServerError, "Internal error.".to_string()),
    };
    status::Custom(status, Json(ErrorBody { error }))
}

/// # The profile of the current user
///
/// Name, email, rights, avatar (a data URL) and language.
#[openapi(tag = "user")]
#[get("/api/user/profile", format = "application/json")]
async fn user_profile_get(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<UserProfile>, status::Custom<Json<ErrorBody>>> {
    state
        .user_profile(&user.info.user_id)
        .await
        .map(Json)
        .ok_or_else(|| profile_error(state::ProfileError::Internal))
}

/// # Update the profile of the current user
///
/// A missing field is left unchanged; `avatar: null` removes the avatar. The avatar must be a png, jpeg, webp
/// or gif data URL of at most 256 KiB once decoded (413 otherwise).
#[openapi(tag = "user")]
#[put("/api/user/profile", format = "application/json", data = "<request>")]
async fn user_profile_put(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<UserProfileUpdate>,
) -> Result<Json<UserProfile>, status::Custom<Json<ErrorBody>>> {
    state
        .user_profile_update(&user.info.user_id, request.0)
        .await
        .map(Json)
        .map_err(profile_error)
}

/// # Change the password of the current user
///
/// The current password is checked (403 if wrong); the new one must have at least 8 characters (400).
#[openapi(tag = "user")]
#[put("/api/user/password", format = "application/json", data = "<request>")]
async fn user_password_put(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<ChangePasswordRequest>,
) -> Result<Json<serde_json::Value>, status::Custom<Json<ErrorBody>>> {
    state
        .user_change_password(
            &user.info.user_id,
            request.current_password.as_deref(),
            &request.new_password,
        )
        .await
        .map(|_| Json(serde_json::json!({ "ok": true })))
        .map_err(profile_error)
}

/// # Where the web client is
///
/// Public. The URL of the web client the console opens to control a device (`WEB_CLIENT_URL`), or `null`
/// when none is configured.
#[openapi(tag = "webconsole")]
#[get("/api/webclient", format = "application/json")]
async fn webclient(
    host: Option<&State<webclient_host::WebClientHost>>,
    request: ExtendedRequest,
) -> Json<WebClientResponse> {
    let url = match host {
        Some(h) => webclient_host::resolve_webclient_url(h, &request.headers),
        None => configured_web_client(),
    };
    Json(WebClientResponse { url })
}

fn configured_web_client() -> Option<String> {
    let value = env::var("WEB_CLIENT_URL").ok()?.trim().to_owned();
    web_client_location(&value)?;
    Some(value)
}

fn web_client_location(value: &str) -> Option<url::Url> {
    if value.contains("{token}") || value.contains("{user}") {
        return None;
    }
    trusted_browser_url(&value.replace("{id}", "id"))
}

fn trusted_browser_url(value: &str) -> Option<url::Url> {
    let url = url::Url::parse(value).ok()?;
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let loopback = match url.host()? {
        url::Host::Domain(host) => host == "localhost",
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
    };
    (url.scheme() == "https" || (url.scheme() == "http" && loopback)).then_some(url)
}

/// # Set the note of a connection
///
/// Allowed to the user of the connection and to the administrators.
#[openapi(tag = "audit")]
#[put("/api/audit", format = "application/json", data = "<request>")]
async fn audit_note(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<AuditNoteRequest>,
) -> Result<(), status::Custom<()>> {
    let is_admin = state
        .is_current_user_admin(&user.info)
        .await
        .unwrap_or(false);
    if state
        .audit_conn_set_note(&request.guid, &request.note, &user.info.user_id, is_admin)
        .await
    {
        Ok(())
    } else {
        Err(status::Custom(rocket::http::Status::Forbidden, ()))
    }
}

/// # The history of the connections
///
/// Newest first. The administrators get all the connections, the other users their own. `q` is searched in the
/// device (id and name), the controlling device, the account, the address and the note; `from` and `to` are days
/// (`YYYY-MM-DD`).
#[openapi(tag = "audit")]
#[get("/api/audit/conn?<current>&<pageSize>&<q>&<from>&<to>")]
async fn audit_conn_list(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    current: Option<u32>,
    #[allow(non_snake_case)] pageSize: Option<u32>,
    q: Option<&str>,
    from: Option<&str>,
    to: Option<&str>,
) -> Json<AuditConnList> {
    let is_admin = state
        .is_current_user_admin(&user.info)
        .await
        .unwrap_or(false);
    let page_size = pageSize.unwrap_or(50).clamp(1, 1000);
    let offset = (current.unwrap_or(1).max(1) - 1).saturating_mul(page_size);
    let only = if is_admin {
        None
    } else {
        Some(&user.info.user_id)
    };
    let (total, data) = state
        .audit_conn_list(only, q, from, to, offset, page_size)
        .await;
    Json(AuditConnList { total, data })
}

#[openapi(tag = "login")]
#[post("/api/logout", format = "application/json", data = "<request>")]
async fn logout(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<CurrentUserRequest>,
) -> Result<Json<LogoutReply>, status::Unauthorized<()>> {
    log::debug!("logout: {:?}", request);

    let _ = unwrap_or_return!(state
        .user_logout(&user.info)
        .await
        .ok_or(Err(status::Unauthorized::<()>(()))));

    let reply = LogoutReply {
        data: String::new(),
    };

    state.check_maintenance().await;

    Ok(Json(reply))
}

/// Revokes every session belonging to the authenticated account, including this one.
#[openapi(tag = "login")]
#[post("/api/logout-all")]
async fn logout_all(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<LogoutReply>, status::Custom<()>> {
    state
        .user_logout_all(&user.info)
        .await
        .ok_or(status::Custom(Status::InternalServerError, ()))?;
    Ok(Json(LogoutReply {
        data: String::new(),
    }))
}

/// # Heartbeat
///
/// This function is an API endpoint that is frequently hit by the client at the /api/heartbeat endpoint.
/// It updates the `last_online` field of the peer.
/// It is tagged with "peer" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: The request data, which includes the heartbeat information.  
///
/// ## Returns
///
/// This function always returns a `String` with the message "OK".  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode.
#[openapi(tag = "peer")]
#[post("/api/heartbeat", format = "application/json", data = "<request>")]
async fn heartbeat(state: &State<ApiState>, request: Json<HeartbeatRequest>) -> String {
    log::debug!("heartbeat: {:?}", request);
    let heartbeat = request.0;
    let res = state.update_heartbeat(heartbeat).await;
    log::debug!("res: {:?}", res);
    "OK".to_string()
}

/// # Set the System Info
///
/// This function is an API endpoint that allows a connected client to update its system information.
/// It is tagged with "peer" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: The request data, which includes the system information.  
///
/// ## Returns
///
/// If successful, this function returns a `String` with the message "SYSINFO_UPDATED".  <br>
/// If the system info is not found, this function returns a `String` with the message "ID_NOT_FOUND".  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the system info is not found.
///
#[openapi(tag = "peer")]
#[post("/api/sysinfo", format = "application/json", data = "<request>")]
async fn sysinfo(state: &State<ApiState>, request: Json<utils::SystemInfo>) -> String {
    let sysinfo = request.0;
    let res = state.update_systeminfo(sysinfo).await;

    if res.is_none() {
        return "ID_NOT_FOUND".to_string();
    } else {
        return "SYSINFO_UPDATED".to_string();
    }
}

/// # Get the List of Users
///
/// This function is an API endpoint that allows an authenticated admin to retrieve a paginated list of users.
/// It is tagged with "user" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `current`: The current page number.  
///
/// - `pageSize`: The number of users per page.  
///
/// - `email`: The email to filter the users by.  
///
/// - `name`: The name to filter the users by.  
///
/// ## Returns
///
/// If successful, this function returns a `Json<UserList>` object, which includes a success message, the total number of users, and the list of users.  <br>
/// If no users are found, this function returns a `status::NotFound` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if no users are found.
///
/// # Example
///
/// GET /api/user-list?current=1&pageSize=10&email=test@test.com&name=Test
#[openapi(tag = "user")]
#[get(
    "/api/user-list?<current>&<pageSize>&<email>&<name>",
    format = "application/json"
)]
async fn users(
    state: &State<ApiState>,
    user: AuthenticatedTenantAdmin,
    current: u32,
    #[allow(non_snake_case)] pageSize: u32,
    email: Option<&str>,
    name: Option<&str>,
) -> Result<Json<UserList>, status::Custom<()>> {
    log::debug!("users");
    if !user.info.has_scope("users:read") {
        return Err(status::Custom(Status::Forbidden, ()));
    }
    state.check_maintenance().await;

    let email_filter = email.filter(|s| !s.is_empty()).map(str::to_ascii_lowercase);
    let name_filter = name.filter(|s| !s.is_empty()).map(str::to_ascii_lowercase);
    let filtered: Vec<_> = state
        .get_scoped_users(&user.info)
        .await
        .into_iter()
        .filter(|u| {
            let name_ok = name_filter
                .as_deref()
                .map(|f| u.name.to_ascii_lowercase().contains(f))
                .unwrap_or(true);
            let email_ok = email_filter
                .as_deref()
                .map(|f| u.email.to_ascii_lowercase().contains(f))
                .unwrap_or(true);
            name_ok && email_ok
        })
        .collect();
    let total = filtered.len() as u32;
    let page_size = if pageSize < 1 {
        filtered.len().max(1)
    } else {
        pageSize as usize
    };
    let first = (current.max(1) as usize - 1).saturating_mul(page_size);
    let data: Vec<_> = filtered.into_iter().skip(first).take(page_size).collect();

    Ok(Json(UserList {
        msg: "success".to_string(),
        total,
        data,
    }))
}

/// # Get the List of Groups
///
/// This function is an API endpoint that allows an authenticated admin to retrieve a paginated list of groups.
/// It is tagged with "group" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `current`: The current page number.  
///
/// - `pageSize`: The number of groups per page.  
///
/// ## Returns
///
/// If successful, this function returns a `Json<GroupsResponse>` object, which includes a success message, the total number of groups, and the list of groups.  <br>
/// If no groups are found, this function returns a `status::NotFound` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if no groups are found.
///
/// # Example
///
/// GET /api/groups?current=1&pageSize=10
#[openapi(tag = "group")]
#[get("/api/groups?<current>&<pageSize>", format = "application/json")]
async fn groups(
    state: &State<ApiState>,
    user: AuthenticatedTenantAdmin,
    #[allow(unused_variables)] current: u32,
    #[allow(non_snake_case, unused_variables)] pageSize: u32,
) -> Result<Json<GroupsResponse>, status::Custom<()>> {
    log::debug!("groups");
    if !user.info.has_scope("groups:read") {
        return Err(status::Custom(Status::Forbidden, ()));
    }
    state.check_maintenance().await;
    let all_groups = state.get_scoped_groups(&user.info).await;
    let total = all_groups.len() as u32;
    let page_size = if pageSize < 1 {
        all_groups.len().max(1)
    } else {
        pageSize as usize
    };
    let offset = (current.max(1) as usize - 1).saturating_mul(page_size);
    let data: Vec<_> = all_groups
        .into_iter()
        .skip(offset)
        .take(page_size)
        .collect();
    let response = GroupsResponse {
        msg: "success".to_string(),
        total,
        data,
    };

    Ok(Json(response))
}

/// # Get a Group
///
/// This function is an API endpoint that allows an authenticated admin to retrieve a group.
/// It is tagged with "group" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `guid`: The GUID of the group to retrieve.
///
/// ## Returns
///
/// If successful, this function returns a `Json<Group>` object
/// If the group is not found, this function returns a `status::NotFound` error.
#[openapi(tag = "group")]
#[get("/api/group/<guid>", format = "application/json")]
async fn group_get(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    guid: String,
) -> Result<Json<utils::Group>, status::NotFound<()>> {
    log::debug!("group_get");
    state.check_maintenance().await;
    let group = state.get_group(guid.as_str()).await;
    if group.is_none() {
        return Err(status::NotFound::<()>(()));
    }
    Ok(Json(group.unwrap()))
}

/// # Add a Group
///
/// This function is an API endpoint that allows an authenticated admin to add a new group.
/// It is tagged with "group" for OpenAPI documentation..<br>
/// Todo allow to use different team
///
/// ## Parameters
///
/// - `request`: The request data, which includes the details of the group to be added.  <br>
///
/// ## Returns
///
/// If successful, this function returns a `Json<UsersResponse>` object, which includes a success message, the total number of groups, and the list of groups.  <br>
/// If the admin is not authorized, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the admin is not authorized.
///
/// # Example
///
/// POST /api/group
/// {"name":"new group","password":"string","confirm-password":"string","email":"string","is_admin":false,"group_name":"string"}
#[openapi(tag = "group")]
#[post("/api/group", format = "application/json", data = "<request>")]
async fn group_add(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    request: Json<AddGoupRequest>,
) -> Result<Json<UsersResponse>, status::Unauthorized<()>> {
    log::debug!("create_group");
    state.check_maintenance().await;

    let request = request.into_inner();
    let _res = state
        .create_group(request.name.as_str(), "Default", request.note.as_str()) // Todo allow to use different team
        .await;
    let _ = state
        .set_group_access(
            request.name.as_str(),
            &request.allowed_outgoings,
            &request.allowed_incomings,
        )
        .await;
    let response = UsersResponse {
        msg: "success".to_string(),
        total: 1,
        data: "[{}]".to_string(),
    };

    Ok(Json(response))
}

/// # Update a group
///
/// This function is an API endpoint that allows an authenticated admin to update a group.<br>
/// Todo allow to use different team
///
/// ## Parameters
///
/// - `guid`: The request data, which includes the details of the group to be updated.  <br>
///
/// ## Returns
///
/// If successful, this function returns a `Json<UsersResponse>` object, which includes a success message, the total number of groups, and the list of groups.  <br>
#[openapi(tag = "group")]
#[put("/api/group", format = "application/json", data = "<request>")]
async fn group_update(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    request: Json<UpdateGoupRequest>,
) -> Result<Json<UsersResponse>, status::Unauthorized<()>> {
    log::debug!("update_group");
    state.check_maintenance().await;

    let request = request.into_inner();
    let _res = state
        .update_group(
            request.guid.as_str(),
            request.name.as_str(),
            "Default", // Todo allow to use different team
            request.note.as_str(),
        )
        .await;
    let _ = state
        .set_group_access(
            request.guid.as_str(),
            &request.allowed_outgoings,
            &request.allowed_incomings,
        )
        .await;
    let response = UsersResponse {
        msg: "success".to_string(),
        total: 1,
        data: "[{}]".to_string(),
    };

    Ok(Json(response))
}

/// # Delete a group
///
/// This function is an API endpoint that allows an authenticated admin to delete a group.
/// It is tagged with "group" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `guid`: The GUID of the group to retrieve.
///
/// ## Returns
///
#[openapi(tag = "group")]
#[delete("/api/group/<guid>", format = "application/json", data = "<request>")]
async fn group_delete(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    request: Json<Vec<String>>,
    guid: &str,
) -> Result<(), status::Unauthorized<()>> {
    log::debug!("group_delete");
    state.check_maintenance().await;
    let _res = state.delete_group(guid).await;
    Ok(())
}

/// # Get Peers
///
/// This function is an API endpoint that retrieves the list of all peers in the network.
/// It is tagged with "peer" for OpenAPI documentation.
///
/// ## Parameters
///
/// - none
///
/// ## Returns
///
/// If successful, this function returns a `Json<PeersResponse>` object, which includes a success message, the total number of peers, and the list of peers.  <br>
/// If no peers are found, this function returns a `status::NotFound` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if no peers are found.
///
/// # Example
///
/// GET /api/peers
#[openapi(tag = "peer")]
#[get("/api/peers", format = "application/json")]
async fn peers(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<PeersResponse>, status::Custom<()>> {
    log::debug!("peers");
    if !user.info.has_scope("peers:read") {
        return Err(status::Custom(Status::Forbidden, ()));
    }
    state.check_maintenance().await;
    let data = state.get_scoped_peers(&user.info).await;
    Ok(Json(PeersResponse {
        msg: "success".to_string(),
        total: data.len() as u32,
        data,
    }))
}

/// # Count Peers per platform
///
/// This function is an API endpoint that retrieves the count of peers per platform.
/// It is tagged with "peer" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `platform`: The platform to filter the peers by (windows, macos, linux, android or all). <br>
///
/// ## Returns
///
/// If successful, this function returns a `Json<PeersCountResponse>` object, which includes the total number of peers for the specified platform.  <br>
///
#[openapi(tag = "peer")]
#[get("/api/peers/count/<platform>", format = "application/json")]
async fn peers_count(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    platform: String,
) -> Result<Json<PeersCountResponse>, status::NotFound<()>> {
    let count = match platform.to_lowercase().as_str() {
        "windows" => {
            let count = state.get_peers_count(Platform::Windows).await;
            log::debug!("peers_count: {:?}", count);
            count
        }
        "mac" | "macos" => {
            let count = state.get_peers_count(Platform::MacOS).await;
            log::debug!("peers_count: {:?}", count);
            count
        }
        "linux" => {
            let count = state.get_peers_count(Platform::Linux).await;
            log::debug!("peers_count: {:?}", count);
            count
        }
        "android" => {
            let count = state.get_peers_count(Platform::Android).await;
            log::debug!("peers_count: {:?}", count);
            count
        }
        "all" => {
            let count = state.get_peers_count(Platform::All).await;
            log::debug!("peers_count: {:?}", count);
            count
        }
        _ => 0,
    };
    return Ok(Json(PeersCountResponse { total: count }));
}

/// # Get the List of cpus used by the peers
///
/// This function is an API endpoint that retrieves the count of cpus used by the peers.
/// It is tagged with "peer" for OpenAPI documentation.
///
/// ## Parameters
///
/// ## Returns
///
/// If successful, this function returns a `Json<Vec<CpuCount>>` object, which includes the total number of cpus used by the peers.  <br>
#[openapi(tag = "peer")]
#[get("/api/peers/cpus", format = "application/json")]
async fn peers_cpus(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
) -> Result<Json<Vec<CpuCount>>, status::NotFound<()>> {
    let cpus = state.get_cpus_count().await;
    return Ok(Json(cpus));
}

/// # Login Options
///
/// This is called by the client for knowing the Oauth2 provider(s) available
/// You must provide a list of Oauth2 providers in the `oauth2.toml` config file
/// The config file can be overridden by the `OAUTH2_CONFIG_FILE` environment variable
///
/// This function is an API endpoint that is called by the client to get the list of available OAuth2 providers.
/// The list of providers is defined in the `oauth2.toml` config file, which can be overridden by the `OAUTH2_CONFIG_FILE` environment variable.
/// It is tagged with "login" for OpenAPI documentation.
///
/// ## Limitations
///
/// It needs to be completed for mapping the username and email from the OAuth2 provider to the TcDesk user.
///
/// ## Parameters
///
/// - none
///
/// ## Returns
///
/// If successful, this function returns a `Json<Vec<String>>` object, which includes the list of available OAuth2 providers.  <br>
/// If the config file is not found or cannot be read, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the config file is not found or cannot be read.
///
/// # Example
///
/// GET /api/login-options
#[openapi(tag = "login")]
#[get("/api/login-options", format = "application/json")]
async fn login_options(
    state: &State<ApiState>,
) -> Result<Json<Vec<String>>, status::Unauthorized<()>> {
    // No configured provider is a valid setup (password login only): answer with an empty list
    // instead of an error, otherwise the client cannot display the login page.
    let providers: Vec<String> = state
        .get_oauth2_config(oauth2::get_providers_config_file().as_str())
        .await
        .unwrap_or_default()
        .into_iter()
        .map(|p| p.op_auth_string)
        .collect();
    Ok(Json(providers))
}

/// OIDC Auth request
///
/// This entrypoint is called by the client for getting the authorization url for the Oauth2 provider he chooses
///
/// For testing you can generate a valid uuid field with the following command: `uuidgen | base64`
/// # OIDC Auth Request
///
/// This function is an API endpoint that is called by the client to get the authorization URL for the chosen OAuth2 provider.
/// It is tagged with "login" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: The request data, which includes the chosen OAuth2 provider and a UUID.  <br> For testing you can generate a valid uuid field with the following command: `uuidgen | base64`
///
/// ## Returns
///
/// If successful, this function returns a `Json<OidcAuthUrl>` object, which includes the authorization URL and a session code.  <br>
/// If the UUID is invalid or the OAuth2 provider is not found, this function returns an `OidcAuthUrl` object with an empty URL and an error code.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the UUID is invalid or the OAuth2 provider is not found.
///
/// # Example
///
/// POST /api/oidc/auth
/// {
///     "op": "github",
///     "uuid": "generated_uuid_base64_encoded"
/// }
#[openapi(tag = "login")]
#[post("/api/oidc/auth", format = "application/json", data = "<request>")]
async fn oidc_auth(
    state: &State<ApiState>,
    request: ExtendedJson<OidcAuthRequest>,
) -> Json<OidcAuthUrl> {
    let headers = request.headers();
    let request = request.data;

    let uuid_code = Uuid::new_v4().to_string();
    let uuid_decoded = BASE64_STANDARD.decode(request.uuid.clone());
    if uuid_decoded.is_err() {
        return Json(OidcAuthUrl {
            url: "".to_string(),
            code: "UUID_ERROR".to_string(),
        });
    }
    let callback_url = format!("{}/api/oidc/callback", get_host(headers.clone()));
    let providers_config = state
        .get_oauth2_config(oauth2::get_providers_config_file().as_str())
        .await;
    if providers_config.is_none() {
        return Json(OidcAuthUrl {
            url: "".to_string(),
            code: "".to_string(),
        });
    }
    let providers_config = providers_config.unwrap();
    let provider_config = providers_config
        .iter()
        .find(|config| config.op == request.op);

    if provider_config.is_none() {
        return Json(OidcAuthUrl {
            url: "".to_string(),
            code: "".to_string(),
        });
    }
    let provider_config = provider_config.unwrap();
    let provider_trait_object: Arc<dyn OAuthProvider> = {
        match provider_config.provider {
            oauth2::Provider::Github => Arc::new(oauth2::github_provider::GithubProvider::new(
                provider_config.clone(),
            )),
            oauth2::Provider::Dex => Arc::new(oauth2::dex_provider::DexProvider::new(
                provider_config.clone(),
            )),
            oauth2::Provider::Oauth2 => Arc::new(oauth2::oauth2_provider::Oauth2Provider::new(
                provider_config.clone(),
            )),
            _ => {
                return Json(OidcAuthUrl {
                    url: String::new(),
                    code: String::new(),
                })
            }
        }
    };

    let redirect_url =
        provider_trait_object.get_redirect_url(callback_url.as_str(), uuid_code.as_str());
    let _oidc_session = state
        .insert_oidc_session(
            uuid_code.clone(),
            OidcState {
                id: request.id.clone(),
                uuid: request.uuid,
                callback_url: Some(callback_url),
                provider: Some(provider_trait_object),
                identity: None,
                console: request.console,
                ..Default::default()
            },
        )
        .await;

    Json(OidcAuthUrl {
        url: redirect_url.clone(),
        code: uuid_code,
    })
}

/// # OIDC Auth Callback
///
/// This function is an API endpoint that serves as the OAuth2 callback.
/// It exchanges the authorization code for an access token and stores it in the state.
/// It is tagged with "login" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `code`: The authorization code received from the OIDC provider.  
///
/// - `state`: The state parameter received from the OIDC provider. This is the session code.  
///
/// ## Returns
///
/// If successful, this function returns "OK" (or, for a sign-in started by the web console in redirect mode, redirects to `/ui/login?oidc_code=<session code>`).  <br>
/// If the session does not exist or the code exchange fails, this function returns "ERROR".  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the session does not exist or the code exchange fails.
///
/// # Example
///
/// GET /api/oidc/callback?code=authorization_code&state=session_code
#[openapi(tag = "login")]
#[get("/api/oidc/callback?<code>&<state>&<error>&<error_description>")]
async fn oidc_callback(
    apistate: &State<ApiState>,
    code: Option<&str>,
    state: Option<&str>,
    error: Option<&str>,
    error_description: Option<&str>,
) -> Result<Redirect, String> {
    let Some(oidc_code) = state.filter(|s| !s.is_empty()) else {
        return Err("ERROR: missing OAuth2 state parameter.".to_string());
    };
    let is_console = apistate.oidc_session_is_console(oidc_code).await;

    if let Some(provider_err) = error.filter(|e| !e.is_empty()) {
        let message = match error_description.filter(|d| !d.is_empty()) {
            Some(desc) => format!("OAuth2 provider rejected sign-in: {provider_err} ({desc})"),
            None => format!("OAuth2 provider rejected sign-in: {provider_err}"),
        };
        log::warn!(
            "OAuth2 callback error for state '{}': {}",
            oidc_code,
            message
        );
        apistate
            .oidc_session_record_error(oidc_code, message.clone())
            .await;
        if is_console {
            let target = format!("/ui/login?oidc_code={}", urlencoding_code(oidc_code));
            return Ok(Redirect::to(target));
        }
        return Err(format!("ERROR: {message}"));
    }

    let Some(oidc_authorization_code) = code.filter(|c| !c.is_empty()) else {
        let message = "OAuth2 provider did not return an authorization code.".to_string();
        apistate
            .oidc_session_record_error(oidc_code, message.clone())
            .await;
        if is_console {
            let target = format!("/ui/login?oidc_code={}", urlencoding_code(oidc_code));
            return Ok(Redirect::to(target));
        }
        return Err(format!("ERROR: {message}"));
    };

    let exchange_result = apistate
        .oidc_session_exchange_code(oidc_authorization_code.to_string(), oidc_code.to_string())
        .await;
    if is_console {
        let target = format!("/ui/login?oidc_code={}", urlencoding_code(oidc_code));
        return Ok(Redirect::to(target));
    }
    match exchange_result {
        Ok(()) => Err("OK".to_string()),
        Err(reason) => Err(format!("ERROR: {reason}")),
    }
}

/// Keeps only the characters of a UUID, so the session code can be put in a URL without any escaping.
fn urlencoding_code(code: &str) -> String {
    code.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .collect()
}

/// # OIDC State
///
/// Polls the state of an OpenID Connect (OIDC) session.
/// Returns `null` while pending, `OidcResponse` when ready, or `{"error": "..."}` on terminal failure.
#[openapi(tag = "login")]
#[get("/api/oidc/auth-query?<code>&<id>&<uuid>")]
async fn oidc_state(
    state: &State<ApiState>,
    code: &str,
    id: &str,
    uuid: &str,
) -> Json<serde_json::Value> {
    match state.oidc_check_session(code, id, uuid).await {
        state::OidcPollOutcome::Pending => Json(serde_json::Value::Null),
        state::OidcPollOutcome::Failed(reason) => Json(serde_json::json!({ "error": reason })),
        state::OidcPollOutcome::Linked => Json(serde_json::json!({ "linked": true })),
        state::OidcPollOutcome::Ready {
            token,
            username,
            email,
            info: userinfo,
        } => {
            record_login(state, id, uuid, &token).await;
            let auth_response = OidcResponse {
                access_token: token.to_base64(),
                type_field: "access_token".to_string(),
                tfa_type: "".to_string(),
                secret: "".to_string(),
                user: OidcUser {
                    name: username,
                    email,
                    note: "".to_string(),
                    status: OidcUserStatus::Normal.into(),
                    info: OidcUserInfo {
                        email_verification: false,
                        email_alarm_notification: false,
                        login_device_whitelist: Vec::<String>::new(),
                        other: HashMap::<String, String>::new(),
                    },
                    is_admin: userinfo.admin,
                    third_auth_type: "Oauth2".to_string(),
                },
            };
            Json(serde_json::to_value(auth_response).unwrap_or(serde_json::Value::Null))
        }
    }
}

#[openapi(tag = "settings")]
#[get("/api/settings/oauth2-options", format = "application/json")]
async fn oauth2_options_get(
    state: &State<ApiState>,
    _admin: AuthenticatedAdmin,
) -> Result<Json<Oauth2OptionsResponse>, status::Custom<Json<ErrorBody>>> {
    let auto_link_by_email = state.oauth2_auto_link_by_email().await;
    match state.oauth2_auto_enable_config().await {
        Ok((auto_enable_new_users, env_override)) => Ok(Json(Oauth2OptionsResponse {
            auto_enable_new_users,
            env_override,
            auto_link_by_email,
        })),
        Err(error) => Err(status::Custom(
            Status::InternalServerError,
            Json(ErrorBody { error }),
        )),
    }
}

#[openapi(tag = "settings")]
#[put(
    "/api/settings/oauth2-options",
    format = "application/json",
    data = "<request>"
)]
async fn oauth2_options_put(
    state: &State<ApiState>,
    _admin: AuthenticatedAdmin,
    request: Json<Oauth2OptionsUpdate>,
) -> Result<Json<Oauth2OptionsResponse>, status::Custom<Json<ErrorBody>>> {
    state
        .set_oauth2_auto_enable(request.auto_enable_new_users)
        .await
        .map_err(|err| {
            log::error!("Failed to save oauth2_create_user setting: {err}");
            status::Custom(
                Status::InternalServerError,
                Json(ErrorBody {
                    error: "Failed to save OAuth2 option.".to_string(),
                }),
            )
        })?;
    if let Some(auto_link) = request.auto_link_by_email {
        state
            .set_oauth2_auto_link_by_email(auto_link)
            .await
            .map_err(|err| {
                log::error!("Failed to save oauth2_auto_link_by_email setting: {err}");
                status::Custom(
                    Status::InternalServerError,
                    Json(ErrorBody {
                        error: "Failed to save OAuth2 email auto-link option.".to_string(),
                    }),
                )
            })?;
    }
    let auto_link_by_email = state.oauth2_auto_link_by_email().await;
    match state.oauth2_auto_enable_config().await {
        Ok((auto_enable_new_users, env_override)) => Ok(Json(Oauth2OptionsResponse {
            auto_enable_new_users,
            env_override,
            auto_link_by_email,
        })),
        Err(error) => Err(status::Custom(
            Status::InternalServerError,
            Json(ErrorBody { error }),
        )),
    }
}

#[openapi(tag = "settings")]
#[get("/api/settings/session", format = "application/json")]
async fn session_settings_get(
    state: &State<ApiState>,
    _admin: AuthenticatedAdmin,
) -> Json<SessionSettingsResponse> {
    Json(SessionSettingsResponse {
        lifetime_hours: state.session_lifetime_hours().await,
        min_hours: ApiState::MIN_SESSION_LIFETIME_HOURS,
        max_hours: ApiState::MAX_SESSION_LIFETIME_HOURS,
    })
}

#[openapi(tag = "settings")]
#[put(
    "/api/settings/session",
    format = "application/json",
    data = "<request>"
)]
async fn session_settings_put(
    state: &State<ApiState>,
    _admin: AuthenticatedAdmin,
    request: Json<SessionSettingsUpdate>,
) -> Result<Json<SessionSettingsResponse>, status::Custom<Json<ErrorBody>>> {
    let lifetime_hours = state
        .set_session_lifetime_hours(request.lifetime_hours)
        .await
        .map_err(|error| status::Custom(Status::BadRequest, Json(ErrorBody { error })))?;
    Ok(Json(SessionSettingsResponse {
        lifetime_hours,
        min_hours: ApiState::MIN_SESSION_LIFETIME_HOURS,
        max_hours: ApiState::MAX_SESSION_LIFETIME_HOURS,
    }))
}

#[openapi(tag = "profile")]
#[get("/api/me/oauth-identities", format = "application/json")]
async fn me_oauth_identities_get(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<Vec<OauthIdentityItem>>, status::Custom<Json<ErrorBody>>> {
    state
        .list_oauth_identities(&user.info.user_id)
        .await
        .map(Json)
        .map_err(|err| {
            log::error!("Failed to list OAuth identities: {err}");
            status::Custom(
                Status::InternalServerError,
                Json(ErrorBody {
                    error: "Failed to list OAuth2 identities.".to_string(),
                }),
            )
        })
}

#[openapi(tag = "profile")]
#[post(
    "/api/me/oauth-identities/link",
    format = "application/json",
    data = "<request>"
)]
async fn me_oauth_identities_link(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: ExtendedJson<OauthIdentityLinkRequest>,
) -> Result<Json<OidcAuthUrl>, status::Custom<Json<ErrorBody>>> {
    let headers = request.headers();
    let op = request.data.op;
    let providers_config = state
        .get_oauth2_config(oauth2::get_providers_config_file().as_str())
        .await
        .unwrap_or_default();
    let Some(provider_config) = providers_config.iter().find(|c| c.op == op) else {
        return Err(status::Custom(
            Status::BadRequest,
            Json(ErrorBody {
                error: format!("Unknown OAuth2 provider '{op}'."),
            }),
        ));
    };
    let provider_trait_object: Arc<dyn OAuthProvider> = match provider_config.provider {
        oauth2::Provider::Github => Arc::new(oauth2::github_provider::GithubProvider::new(
            provider_config.clone(),
        )),
        oauth2::Provider::Dex => Arc::new(oauth2::dex_provider::DexProvider::new(
            provider_config.clone(),
        )),
        oauth2::Provider::Oauth2 => Arc::new(oauth2::oauth2_provider::Oauth2Provider::new(
            provider_config.clone(),
        )),
        _ => {
            return Err(status::Custom(
                Status::BadRequest,
                Json(ErrorBody {
                    error: "Unsupported OAuth2 provider type.".to_string(),
                }),
            ));
        }
    };
    let uuid_code = Uuid::new_v4().to_string();
    let callback_url = format!("{}/api/oidc/callback", get_host(headers));
    let redirect_url = provider_trait_object.get_redirect_url(&callback_url, &uuid_code);
    let link_id = format!("link:{}", Uuid::new_v4());
    let link_uuid = BASE64_STANDARD.encode(user.info.user_id.as_slice());
    state
        .insert_oidc_session(
            uuid_code.clone(),
            OidcState {
                id: link_id,
                uuid: link_uuid,
                callback_url: Some(callback_url),
                provider: Some(provider_trait_object),
                link_target_user: Some(user.info.user_id.clone()),
                ..Default::default()
            },
        )
        .await;
    Ok(Json(OidcAuthUrl {
        code: uuid_code,
        url: redirect_url,
    }))
}

#[openapi(tag = "profile")]
#[get("/api/me/oauth-identities/link-status?<code>")]
async fn me_oauth_identities_link_status(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    code: &str,
) -> Json<serde_json::Value> {
    match state
        .oidc_check_link_session(code, &user.info.user_id)
        .await
    {
        state::OidcPollOutcome::Pending => Json(serde_json::json!({ "status": "pending" })),
        state::OidcPollOutcome::Linked => {
            Json(serde_json::json!({ "status": "linked", "linked": true }))
        }
        state::OidcPollOutcome::Failed(error) => {
            Json(serde_json::json!({ "status": "failed", "error": error }))
        }
        state::OidcPollOutcome::Ready { .. } => {
            Json(serde_json::json!({ "status": "linked", "linked": true }))
        }
    }
}

#[openapi(tag = "profile")]
#[delete(
    "/api/me/oauth-identities",
    format = "application/json",
    data = "<request>"
)]
async fn me_oauth_identities_delete(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<OauthIdentityUnlinkRequest>,
) -> Result<Json<serde_json::Value>, status::Custom<Json<ErrorBody>>> {
    state
        .unlink_oauth_identity(&user.info.user_id, &request.issuer, &request.subject, false)
        .await
        .map(|()| Json(serde_json::json!({ "ok": true })))
        .map_err(|error| status::Custom(Status::BadRequest, Json(ErrorBody { error })))
}

#[openapi(tag = "user")]
#[get(
    "/api/admin/users/<guid>/oauth-identities",
    format = "application/json"
)]
async fn admin_user_oauth_identities_get(
    state: &State<ApiState>,
    _admin: AuthenticatedAdmin,
    guid: &str,
) -> Result<Json<Vec<OauthIdentityItem>>, status::Custom<Json<ErrorBody>>> {
    let Some(user_id) = uuid_into_guid(guid) else {
        return Err(status::Custom(
            Status::BadRequest,
            Json(ErrorBody {
                error: "Invalid user guid.".to_string(),
            }),
        ));
    };
    state
        .list_oauth_identities(&user_id)
        .await
        .map(Json)
        .map_err(|err| {
            log::error!("Failed to list user OAuth identities: {err}");
            status::Custom(
                Status::InternalServerError,
                Json(ErrorBody {
                    error: "Failed to list OAuth2 identities.".to_string(),
                }),
            )
        })
}

#[openapi(tag = "user")]
#[delete(
    "/api/admin/users/<guid>/oauth-identities",
    format = "application/json",
    data = "<request>"
)]
async fn admin_user_oauth_identities_delete(
    state: &State<ApiState>,
    _admin: AuthenticatedAdmin,
    guid: &str,
    request: Json<OauthIdentityUnlinkRequest>,
) -> Result<Json<serde_json::Value>, status::Custom<Json<ErrorBody>>> {
    let Some(user_id) = uuid_into_guid(guid) else {
        return Err(status::Custom(
            Status::BadRequest,
            Json(ErrorBody {
                error: "Invalid user guid.".to_string(),
            }),
        ));
    };
    state
        .unlink_oauth_identity(&user_id, &request.issuer, &request.subject, true)
        .await
        .map(|()| Json(serde_json::json!({ "ok": true })))
        .map_err(|error| status::Custom(Status::BadRequest, Json(ErrorBody { error })))
}

/// # Get Personal Address Book
///
/// This function is an API endpoint that retrieves the personal address book of the authenticated user.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - none
///
/// ## Returns
///
/// If successful, this function returns a `Json<AbPersonal>` object.  <br>
/// If the user is not authorized to access their personal address book, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the user is not authorized to access their personal address book.
///
/// # Example
///
/// POST /api/ab/personal
#[openapi(tag = "address book")]
#[post("/api/ab/personal")]
async fn ab_personal(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<AbPersonal>, status::Unauthorized<()>> {
    state.check_maintenance().await;
    let guid = state.get_ab_personal_guid(user.info.user_id.clone()).await;
    if guid.is_none() {
        return Err(status::Unauthorized::<()>(()));
    }
    let guid = guid.unwrap();
    log::debug!("user: {:?} ab_personal: {:?}", user.info.user_id, guid);
    let ab_personal = AbPersonal {
        guid: guid,
        error: None,
    };
    Ok(Json(ab_personal))
}

/// # Get the Tags
///
/// This function is an API endpoint that retrieves all tags from an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.  
///
/// ## Returns
///
/// If successful, this function returns a JSON array of `AbTag` objects.  <br>
/// If the address book does not exist or the user is not authorized to access it, this function returns a `status::NotFound` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the address book does not exist or the user is not authorized to access it.
///
/// # Example
///
/// POST /api/ab/tags/018fab24-0ae5-731c-be23-88aa4518ea26
#[openapi(tag = "address book")]
#[post("/api/ab/tags/<ab>")]
async fn ab_tags(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    ab: &str,
) -> Result<Json<Vec<AbTag>>, status::Custom<()>> {
    if state.ab_access(&user.info, ab).await < 1 {
        return Err(forbidden());
    }
    state.check_maintenance().await;
    let ab_tags = state.get_ab_tags(ab).await;
    if ab_tags.is_none() {
        return Err(status::Custom(Status::NotFound, ()));
    }
    let ab_tags = ab_tags.unwrap();
    Ok(Json(ab_tags))
}

/// # Add a Tag
///
/// This function is an API endpoint that adds a new tag to an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.  
///
/// - `request`: A JSON object containing the new tag to be added.  
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.  <br>
/// If the tag already exists or the user is not authorized to add it, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the tag already exists or the user is not authorized to add it.
///
/// # Example
///
/// POST /api/ab/tag/add/018fab24-0ae5-731c-be23-88aa4518ea26
/// Content-Type: application/json
///
/// {"name": "tag1", "color": "#FF0000"}
#[openapi(tag = "address book")]
#[post(
    "/api/ab/tag/add/<ab>",
    format = "application/json",
    data = "<request>"
)]
async fn ab_tag_add(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    ab: &str,
    request: Json<AbTag>,
) -> Result<ActionResponse, status::Custom<()>> {
    if state.ab_access(&user.info, ab).await < 2 {
        return Err(forbidden());
    }
    state.check_maintenance().await;
    let ab_tag = request.0;
    log::debug!("ab_tag_add: {:?}", ab_tag);
    state.add_ab_tag(ab, ab_tag).await;
    Ok(ActionResponse::Empty)
}

/// # Update a Tag
///
/// This function is an API endpoint that updates a tag in an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.  
///
/// - `request`: A JSON object containing the updated tag.  
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.  <br>
/// If the tag does not exist or the user is not authorized to update it, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the tag does not exist or the user is not authorized to update it.
///
/// # Example
///
/// PUT /api/ab/tag/update/018fab24-0ae5-731c-be23-88aa4518ea26
/// Content-Type: application/json
///
/// {"name": "tag1", "color": "#FF0000"}
#[openapi(tag = "address book")]
#[put(
    "/api/ab/tag/update/<ab>",
    format = "application/json",
    data = "<request>"
)]
async fn ab_tag_update(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    ab: &str,
    request: Json<AbTag>,
) -> Result<ActionResponse, status::Custom<()>> {
    if state.ab_access(&user.info, ab).await < 2 {
        return Err(forbidden());
    }
    state.check_maintenance().await;
    let ab_tag = request.0;
    log::debug!("ab_tag_update: {:?}", ab_tag);
    state.add_ab_tag(ab, ab_tag).await;
    Ok(ActionResponse::Empty)
}

/// # Rename a Tag
///
/// This function is an API endpoint that renames a tag in an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.
///
/// - `request`: A JSON object containing the old and new names of the tag.
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.  <br>
/// If the tag does not exist or the user is not authorized to access it, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the tag does not exist or the user is not authorized to access it.
///
/// # Example
///
/// PUT /api/ab/tag/rename/018fab24-0ae5-731c-be23-88aa4518ea26
/// Content-Type: application/json
///
/// {"old": "tag1", "new": "tag2"}
#[openapi(tag = "address book")]
#[put(
    "/api/ab/tag/rename/<ab>",
    format = "application/json",
    data = "<request>"
)]
async fn ab_tag_rename(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    ab: &str,
    request: Json<AbTagRenameRequest>,
) -> Result<ActionResponse, status::Custom<()>> {
    if state.ab_access(&user.info, ab).await < 2 {
        return Err(forbidden());
    }
    state.check_maintenance().await;
    let ab_tag_old_name = request.0.old;
    let ab_tag_new_name = request.0.new;

    let ab_tag_old = state.get_ab_tag(ab, ab_tag_old_name.as_str()).await;
    if ab_tag_old.is_none() {
        return Err(status::Custom(Status::Unauthorized, ()));
    }
    let mut ab_tag_new = ab_tag_old.unwrap();
    ab_tag_new.name = ab_tag_new_name;
    state
        .rename_ab_tag(ab, ab_tag_old_name.as_str(), ab_tag_new)
        .await;
    Ok(ActionResponse::Empty)
}

/// # Delete a Tag
///
/// This function is an API endpoint that deletes a tag from an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.  
///
/// - `request`: A JSON object containing an array of tag names to be deleted.  
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.  <br>
/// If the request is empty or the user is not authorized to access it, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the request is empty or the user is not authorized to access it.
///
/// # Example
///
/// DELETE /api/ab/tag/018fab24-0ae5-731c-be23-88aa4518ea26
/// Content-Type: application/json
///
/// ["tag1", "tag2"]
#[openapi(tag = "address book")]
#[delete("/api/ab/tag/<ab>", format = "application/json", data = "<request>")]
async fn ab_tag_delete(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    ab: &str,
    request: Json<Vec<String>>,
) -> Result<ActionResponse, status::Custom<()>> {
    if state.ab_access(&user.info, ab).await < 2 {
        return Err(forbidden());
    }
    if request.0.is_empty() {
        return Err(status::Custom(Status::Unauthorized, ()));
    }
    let tags_to_delete = request.0;
    state.check_maintenance().await;
    state.delete_ab_tags(ab, tags_to_delete).await;
    Ok(ActionResponse::Empty)
}

/// # Get Shared Profiles
///
/// This function is an API endpoint that retrieves the shared profiles from an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - none
///
/// ## Returns
///
/// If successful, this function returns a `Json<AbSharedProfilesResponse>` object containing the shared profiles in the address book.  <br>
/// rule: 1: read, 2: write, 3: full control  <br>
/// If the address book does not exist or the user is not authorized to access it, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the address book does not exist or the user is not authorized to access it.
///
/// # Example
///
/// {"data":[{"guid":"018fab24-0ae5-731c-be23-88aa4518ea26","name":"shared profile","owner":"admin","rule":3}],"total":2}
#[openapi(tag = "address book")]
#[post("/api/ab/shared/profiles")]
async fn ab_shared(
    state: &State<ApiState>,
    user: AuthenticatedUser,
) -> Result<Json<AbSharedProfilesResponse>, status::Unauthorized<()>> {
    state.check_maintenance().await;
    let is_admin = state
        .is_current_user_admin(&user.info)
        .await
        .unwrap_or(false);
    let shared_address_books = state.get_shared_address_books(user.info.user_id).await;
    let mut ab_shared_profiles = AbSharedProfilesResponse::default();
    for ab in shared_address_books.expect("shared_address_books is None") {
        let address_book = AbProfile {
            guid: ab.ab,
            name: ab.name.unwrap_or("".to_string()),
            owner: guid_into_uuid(ab.owner.expect("Invalid owner")).expect("Invalid GUID"),
            rule: if is_admin { 3 } else { ab.rule.unwrap_or(0) },
            ..Default::default()
        };
        ab_shared_profiles.data.push(address_book);
    }
    ab_shared_profiles.total = ab_shared_profiles.data.len() as u32;
    Ok(Json(ab_shared_profiles))
}

/// # Settings
///
/// This function is an API endpoint that retrieves the settings for an address book.<br>
/// TODO: Implement the settings for an address book.
#[openapi(tag = "address book")]
#[post("/api/ab/settings")]
async fn ab_settings(
    state: &State<ApiState>,
    _user: AuthenticatedUser,
) -> Result<Json<AbSettingsResponse>, status::Unauthorized<()>> {
    state.check_maintenance().await;
    let ab_settings = AbSettingsResponse {
        error: None,
        max_peer_one_ab: std::u32::MAX,
    };
    Ok(Json(ab_settings))
}

/// # List peers
///
/// This function is an API endpoint that lists the peers in an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `current`: The current page number for pagination. This parameter is currently unused.
///
/// - `pageSize`: The number of items per page for pagination. This parameter is currently unused.
///
/// - `ab`: The identifier of the address book.
///
/// ## Returns
///
/// If successful, this function returns a `Json<AbPeersResponse>` object containing the peers in the address book.  <br>
/// If the address book does not exist or the user is not authorized to access it, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the address book does not exist or the user is not authorized to access it.
///
#[openapi(tag = "address book")]
#[post("/api/ab/peers?<current>&<pageSize>&<ab>")]
async fn ab_peers(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    #[allow(unused_variables)] current: u32,
    #[allow(non_snake_case, unused_variables)] pageSize: u32,
    ab: &str,
) -> Result<Json<AbPeersResponse>, status::Custom<()>> {
    if state.ab_access(&user.info, ab).await < 1 {
        return Err(forbidden());
    }
    state.check_maintenance().await;
    let ab_peers = state.get_ab_peers(ab).await;
    if ab_peers.is_none() {
        return Err(status::Custom(Status::Unauthorized, ()));
    }
    let ab_peers = ab_peers.unwrap();
    let ab_peer_response = AbPeersResponse {
        error: None,
        total: ab_peers.len() as u32,
        data: ab_peers,
    };
    Ok(Json(ab_peer_response))
}

/// # Add peer
///
/// This function is an API endpoint that adds a peer to an address book.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.
///
/// - `request`: A JSON object containing the new peer information.
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.
#[openapi(tag = "address book")]
#[post(
    "/api/ab/peer/add/<ab>",
    format = "application/json",
    data = "<request>"
)]
async fn ab_peer_add(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<AbPeer>,
    ab: &str,
) -> Result<ActionResponse, status::Custom<()>> {
    if state.ab_access(&user.info, ab).await < 2 {
        return Err(forbidden());
    }
    let ab_peer = request.0;
    state.check_maintenance().await;
    state.add_ab_peer(ab, ab_peer).await;
    Ok(ActionResponse::Empty)
}

/// # Update peer
///
/// This function is an API endpoint that updates a peer in an address book.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.
///
/// - `request`: A JSON object containing the updated peer information.
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.
#[openapi(tag = "address book")]
#[put(
    "/api/ab/peer/update/<ab>",
    format = "application/json",
    data = "<request>"
)]
async fn ab_peer_update(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<AbPeer>,
    ab: &str,
) -> Result<ActionResponse, status::Custom<()>> {
    if state.ab_access(&user.info, ab).await < 2 {
        return Err(forbidden());
    }
    let mut ab_peer = request.0;
    let old_ab_peer = state.get_ab_peer(ab, ab_peer.id.as_str()).await;
    if old_ab_peer.is_none() {
        return Err(status::Custom(Status::Unauthorized, ()));
    }
    let old_ab_peer = old_ab_peer.unwrap();
    ab_peer.hash = ab_peer.hash.or(old_ab_peer.hash);
    ab_peer.password = ab_peer.password.or(old_ab_peer.password);
    ab_peer.username = ab_peer.username.or(old_ab_peer.username);
    ab_peer.hostname = ab_peer.hostname.or(old_ab_peer.hostname);
    ab_peer.platform = ab_peer.platform.or(old_ab_peer.platform);
    ab_peer.alias = ab_peer.alias.or(old_ab_peer.alias);
    ab_peer.tags = ab_peer.tags.or(old_ab_peer.tags);
    ab_peer.force_always_relay = ab_peer
        .force_always_relay
        .or(old_ab_peer.force_always_relay);
    ab_peer.rdp_port = ab_peer.rdp_port.or(old_ab_peer.rdp_port);
    ab_peer.rdp_username = ab_peer.rdp_username.or(old_ab_peer.rdp_username);
    ab_peer.login_name = ab_peer.login_name.or(old_ab_peer.login_name);
    ab_peer.same_server = ab_peer.same_server.or(old_ab_peer.same_server);
    state.check_maintenance().await;
    state.add_ab_peer(ab, ab_peer).await;
    Ok(ActionResponse::Empty)
}

/// # Delete peer
///
/// This function is an API endpoint that deletes a peer from an address book.
///
/// ## Parameters
///
/// - `ab`: The identifier of the address book.
///
/// - `request`: A JSON object containing an array of peer IDs to be deleted.
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.
#[openapi(tag = "address book")]
#[delete("/api/ab/peer/<ab>", format = "application/json", data = "<request>")]
async fn ab_peer_delete(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    ab: &str,
    request: Json<Vec<String>>,
) -> Result<ActionResponse, status::Custom<()>> {
    if state.ab_access(&user.info, ab).await < 2 {
        return Err(forbidden());
    }
    if request.0.is_empty() {
        return Err(status::Custom(Status::Unauthorized, ()));
    }
    let peers_to_delete = request.0;
    state.check_maintenance().await;
    state.delete_ab_peer(ab, peers_to_delete).await;
    Ok(ActionResponse::Empty)
}

/// # List strategies
///
/// This function is an API endpoint that retrieves the list of all strategies. <br>
/// TODO: This function is currently unused.
///
#[openapi(tag = "todo")]
#[get("/api/stategies", format = "application/json")]
async fn strategies(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
) -> Result<Json<UsersResponse>, status::NotFound<()>> {
    log::debug!("peers");
    state.check_maintenance().await;

    let response = UsersResponse {
        msg: "success".to_string(),
        total: 1,
        data: "[{}]".to_string(),
    };

    Ok(Json(response))
}

/// # Add user
///
/// This function is an API endpoint that adds a new user.
///
/// ## Parameters
///
/// - `request`: A JSON object containing the new user information.
///
/// ## Returns
///
/// If successful, this function returns a `Json<UsersResponse>` object containing the updated user information.
#[openapi(tag = "user")]
#[post("/api/user", format = "application/json", data = "<request>")]
async fn user_add(
    state: &State<ApiState>,
    actor: AuthenticatedTenantAdmin,
    request: Json<AddUserRequest>,
) -> Result<Json<UsersResponse>, status::Custom<()>> {
    log::debug!("create_user");
    if !actor.info.has_scope("users:write") {
        return Err(status::Custom(Status::Forbidden, ()));
    }
    state.check_maintenance().await;

    let user_parameters = request.0;
    if user_parameters.password != user_parameters.confirm_password {
        return Ok(Json(UsersResponse {
            msg: "error: Passwords mismatch".to_string(),
            total: 0,
            data: "[{}]".to_string(),
        }));
    }

    let requested_role = match user_parameters.role {
        Some(r) => {
            utils::UserRole::from_i64(r as i64).ok_or(status::Custom(Status::BadRequest, ()))?
        }
        None => {
            if user_parameters.is_admin {
                utils::UserRole::SystemAdmin
            } else {
                utils::UserRole::Member
            }
        }
    };
    // Tenant admins may only create Member (0) or External (3) users inside their own tenant.
    if actor.info.is_tenant_admin()
        && !matches!(
            requested_role,
            utils::UserRole::Member | utils::UserRole::External
        )
    {
        return Err(status::Custom(Status::Forbidden, ()));
    }
    let target_team = if actor.info.is_system_admin() {
        match user_parameters
            .team_guid
            .as_deref()
            .filter(|s| !s.trim().is_empty())
        {
            Some(guid_str) => {
                uuid_into_guid(guid_str).ok_or(status::Custom(Status::BadRequest, ()))?
            }
            None => state::DEFAULT_TEAM_GUID_BYTES.to_vec(),
        }
    } else {
        actor.info.team_id.clone()
    };

    if let Err(err) = state
        .add_user_scoped(
            user_parameters.name,
            user_parameters.password,
            user_parameters.email,
            requested_role.as_i32(),
            user_parameters.group_name,
            target_team,
        )
        .await
    {
        log::warn!("user_add failed: {err}");
        return Err(status::Custom(Status::BadRequest, ()));
    }
    Ok(Json(UsersResponse {
        msg: "success".to_string(),
        total: 1,
        data: "[{}]".to_string(),
    }))
}

#[openapi(tag = "user")]
#[delete("/api/user", format = "application/json", data = "<request>")]
async fn user_delete(
    state: &State<ApiState>,
    actor: AuthenticatedTenantAdmin,
    request: Json<DeleteUserRequest>,
) -> Result<Json<UsersResponse>, status::Custom<()>> {
    log::debug!("delete_user");
    if !actor.info.has_scope("users:write") {
        return Err(status::Custom(Status::Forbidden, ()));
    }
    state.check_maintenance().await;

    let delete_users = request.0;

    let mut count = 0;
    for uuid in delete_users.rows {
        let Some(target_guid) = uuid_into_guid(&uuid) else {
            continue;
        };
        if !state.can_admin_manage_user(&actor.info, &target_guid).await {
            continue;
        }
        let res = state.user_delete(uuid.as_str()).await;
        if res.is_some() {
            count += 1;
        }
    }
    let response = UsersResponse {
        msg: "success".to_string(),
        total: count,
        data: "[{}]".to_string(),
    };

    Ok(Json(response))
}

#[openapi(tag = "user")]
#[post("/api/users/<guid>/sign-out-everywhere")]
async fn sign_out_everywhere(
    state: &State<ApiState>,
    actor: AuthenticatedTenantAdmin,
    guid: &str,
) -> Result<Json<serde_json::Value>, status::Custom<()>> {
    use state::policy::PolicyError;

    let target = uuid::Uuid::parse_str(guid).map_err(|_| status::Custom(Status::BadRequest, ()))?;
    state.check_maintenance().await;
    let total = state
        .sign_out_everywhere(&actor.info, target)
        .await
        .map_err(|err| match err {
            PolicyError::Forbidden => status::Custom(Status::Forbidden, ()),
            PolicyError::NotFound => status::Custom(Status::NotFound, ()),
            err => {
                log::error!("sign-out-everywhere failed: {err:?}");
                status::Custom(Status::InternalServerError, ())
            }
        })?;
    Ok(Json(serde_json::json!({"msg": "success", "total": total})))
}

#[openapi(tag = "user")]
#[post("/api/enable-users", format = "application/json", data = "<request>")]
async fn user_enable(
    state: &State<ApiState>,
    actor: AuthenticatedTenantAdmin,
    request: Json<EnableUserRequest>,
) -> Result<Json<UsersResponse>, status::Custom<()>> {
    log::debug!("enable_users");
    if !actor.info.has_scope("users:write") {
        return Err(status::Custom(Status::Forbidden, ()));
    }
    state.check_maintenance().await;

    let enable_users = request.0;

    let mut count = 0;
    for uuid in enable_users.rows {
        let Some(target_guid) = uuid_into_guid(&uuid) else {
            continue;
        };
        if !state.can_admin_manage_user(&actor.info, &target_guid).await {
            continue;
        }
        let res = state
            .user_change_status(uuid.as_str(), enable_users.disable)
            .await;
        if res.is_some() {
            count += 1;
        }
    }
    let response = UsersResponse {
        msg: "success".to_string(),
        total: count,
        data: "[{}]".to_string(),
    };

    Ok(Json(response))
}

#[openapi(tag = "user")]
#[put("/api/user", format = "application/json", data = "<request>")]
async fn user_update(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    request: Json<UpdateUserRequest>,
) -> Result<Json<UsersResponse>, status::Custom<()>> {
    state.check_maintenance().await;
    if !user.info.has_scope("users:write") {
        return Err(status::Custom(Status::Forbidden, ()));
    }
    let mut update = request.0;
    let guid = if update.uuid.is_empty() {
        user.info.user_id.clone()
    } else {
        uuid_into_guid(&update.uuid).ok_or(status::Custom(Status::BadRequest, ()))?
    };

    if user.info.is_system_admin() {
        // System admin can update any user, role, or tenant.
    } else if user.info.is_tenant_admin() {
        if !state.can_admin_manage_user(&user.info, &guid).await {
            return Err(status::Custom(Status::Forbidden, ()));
        }
        // Tenant admin cannot change tenant or assign System Admin / Tenant Admin roles.
        update.team_guid = None;
        if update.is_admin == Some(true) {
            return Err(status::Custom(Status::Forbidden, ()));
        }
        if let Some(r) = update.role {
            if !matches!(r, 0 | 3) {
                return Err(status::Custom(Status::Forbidden, ()));
            }
        }
    } else {
        if guid != user.info.user_id {
            return Err(status::Custom(Status::Unauthorized, ()));
        }
        if update.password.is_some() || update.confirm_password.is_some() {
            return Err(status::Custom(Status::Forbidden, ()));
        }
        update.is_admin = None;
        update.role = None;
        update.team_guid = None;
        update.status = None;
        update.group_name = None;
    }
    state
        .user_update(guid, update)
        .await
        .ok_or(status::Custom(Status::BadRequest, ()))?;
    Ok(Json(UsersResponse {
        msg: "success".to_string(),
        total: 1,
        data: "[{}]".to_string(),
    }))
}

/// # Add OIDC Provider
///
/// This function is an API endpoint that adds an OIDC provider.
///
/// TODO: This function is currently unused.
#[openapi(tag = "todo")]
#[put("/api/oidc/settings", format = "application/json", data = "<_request>")]
async fn oidc_add(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    _request: Json<EnableUserRequest>,
) -> Result<Json<EnableUserRequest>, status::Unauthorized<()>> {
    log::debug!("Add OIDC Provider");
    state.check_maintenance().await;

    Err(status::Unauthorized::<()>(()))
}

/// # Get OIDC Providers
///
/// This function is an API endpoint that retrieves all OIDC providers.
///
/// TODO: This function is currently unused.
#[openapi(tag = "todo")]
#[get("/api/oidc/settings", format = "application/json")]
async fn oidc_get(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
) -> Result<Json<OidcSettingsResponse>, status::Unauthorized<()>> {
    log::debug!("create_user");
    state.check_maintenance().await;
    Err(status::Unauthorized::<()>(()))
}

/// # Get Users for client
///
/// This function is an API endpoint that retrieves all users.
///
/// ## Parameters
///
/// - `current`: The current page number for pagination. This parameter is currently unused.
///
/// - `pageSize`: The number of items per page for pagination. This parameter is currently unused.
///
/// - `accessible`: A boolean value indicating whether the user is accessible. This parameter is currently unused.
///
/// - `status`: The status of the user. This parameter is currently unused.
///
/// ## Returns
///
/// If successful, this function returns a `Json<UserList>` object containing the users.
#[openapi(tag = "user")]
#[get(
    "/api/users?<current>&<pageSize>&<accessible>&<status>",
    format = "application/json"
)]
async fn users_client(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    current: u32,
    #[allow(non_snake_case, unused_variables)] pageSize: u32,
    #[allow(unused_variables)] accessible: Option<bool>,
    #[allow(unused_variables)] status: Option<u32>,
) -> Result<Json<UserList>, status::Custom<()>> {
    log::debug!("users");
    if !user.info.has_scope("users:read") {
        return Err(status::Custom(Status::Forbidden, ()));
    }
    state.check_maintenance().await;

    let all = state.get_scoped_users(&user.info).await;
    let total = all.len() as u32;
    let page_size = if pageSize < 1 {
        all.len().max(1)
    } else {
        pageSize as usize
    };
    let first = (current.max(1) as usize - 1).saturating_mul(page_size);
    let data: Vec<_> = all.into_iter().skip(first).take(page_size).collect();
    Ok(Json(UserList {
        msg: "success".to_string(),
        total,
        data,
    }))
}

#[openapi(tag = "group")]
#[get(
    "/api/device-group/accessible?<current>&<pageSize>",
    format = "application/json"
)]
async fn device_group_accessible(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    current: Option<u32>,
    #[allow(non_snake_case)] pageSize: Option<u32>,
) -> Json<DeviceGroupsResponse> {
    state.check_maintenance().await;
    let groups = state.get_scoped_groups(&user.info).await;
    let total = groups.len() as u32;
    let page_size = pageSize.unwrap_or(100).max(1) as usize;
    let first = (current.unwrap_or(1).max(1) as usize - 1).saturating_mul(page_size);
    let data = groups
        .into_iter()
        .skip(first)
        .take(page_size)
        .map(|g| DeviceGroupPayload { name: g.name })
        .collect();
    Json(DeviceGroupsResponse { total, data })
}

/// Get the software download url
///
/// # Arguments
///
/// * `key` - The key to the software download link: `w64` and `w32` (Windows 64 and 32 bits), `osx` (Mac with an
///   Intel processor), `osx-arm64` (Mac with Apple Silicon) or `ios`
///
/// # Usage
///
/// * by default the link opens the GitHub client release
/// * to serve signed links from your own bucket, set `S3CONFIG_FILE` to the config path
/// * a key of this file that contains `{version}` designates the newest version found in the bucket,
///   for example `master/tcdesk-releases/tcdesk-{version}-x86_64.exe`; a key without it is the
///   object itself. `ListBucket` is needed to list an Oracle Cloud bucket (see `docs/api.md`)
///
/// <pre>
/// [s3config]<br>
/// Endpoint = "https://s3.example.org"<br>
/// Region = "example-region"<br>
/// AccessKey = "your-access-key"<br>
/// SecretKey = "your-secret-key"<br>
/// Bucket = "your-bucket"<br>
/// </pre>
///
#[openapi(tag = "software")]
#[get(
    "/api/software/client-download-link/<key>",
    format = "application/json"
)]
async fn software(key: &str) -> Result<Json<SoftwareResponse>, status::NotFound<()>> {
    log::debug!("software");
    Ok(Json(SoftwareResponse {
        url: client_download_url(key).await?,
    }))
}

async fn client_download_url(key: &str) -> Result<String, status::NotFound<()>> {
    if !matches!(key, "osx" | "osx-arm64" | "w64" | "w32" | "ios") {
        return Err(status::NotFound(()));
    }
    // A deployment can still opt in to its own private artifact storage.
    if env::var_os("S3CONFIG_FILE").is_some_and(|path| std::path::Path::new(&path).is_file()) {
        return signed_client_url(key).await;
    }
    Ok(CLIENT_DOWNLOAD_PAGE.to_owned())
}

/// Signed download link of the newest client of a platform (`w64`, `w32`, `osx`, `osx-arm64`, `ios`).
async fn signed_client_url(key: &str) -> Result<String, status::NotFound<()>> {
    let config = get_s3_config_file().await.map_err(|e| {
        log::error!("cannot read the S3 configuration: {}", e);
        status::NotFound(())
    })?;
    let template = match key {
        "osx" => config.s3config.osxkey.clone(),
        "osx-arm64" => config.s3config.osxarm64_key.clone(),
        "w64" => config.s3config.windows64_key.clone(),
        "w32" => config.s3config.windows32_key.clone(),
        "ios" => config.s3config.ioskey.clone(),
        _ => return Err(status::NotFound(())),
    };
    get_latest_signed_release_url(config, template.as_str())
        .await
        .map_err(|e| {
            log::error!("cannot get the download link of {}: {}", key, e);
            status::NotFound(())
        })
}

/// Download the newest client of a platform
///
/// Redirects to a freshly signed S3 link, so the address can be opened at any time, unlike the signed link of
/// `client-download-link/<key>`, which expires. The update card of the clients opens it.
///
/// # Arguments
///
/// * `key` - `w64` and `w32` (Windows 64 and 32 bits), `osx` (Mac with an Intel processor), `osx-arm64`
///   (Mac with Apple Silicon) or `ios`
#[openapi(tag = "software")]
#[get("/api/software/download/<key>")]
async fn software_download_client(key: &str) -> Result<Redirect, status::NotFound<()>> {
    log::debug!("software_download_client");
    Ok(Redirect::temporary(client_download_url(key).await?))
}

const CLIENT_RELEASE_VERSION: &str = "1.5.15";
const CLIENT_RELEASES: &str = "https://github.com/tony-cloud/rustdesk/releases";
const CLIENT_DOWNLOAD_PAGE: &str = "https://github.com/tony-cloud/rustdesk/releases/latest";

/// # Retrieve the server version
///
/// This function is an API endpoint that retrieves the version of the server.
/// It is tagged with "software" for OpenAPI documentation.
///
/// ## Returns
///
/// If successful, this function returns a `Json<SoftwareVersionResponse>` object containing the version of the server.
#[openapi(tag = "software")]
#[get("/api/software/version/server", format = "application/json")]
async fn software_version() -> Json<SoftwareVersionResponse> {
    log::debug!("software_version");
    let version =
        env::var("MAIN_PKG_VERSION").unwrap_or_else(|_| env!("CARGO_PKG_VERSION").to_string());
    let response = SoftwareVersionResponse {
        server: Some(version),
        client: Some(CLIENT_RELEASE_VERSION.to_owned()),
    };
    Json(response)
}

/// Redirects older clients to the API resource for the companion client version.
#[openapi(tag = "software")]
#[get("/api/software/releases/latest")]
async fn software_releases_latest(request: ExtendedRequest) -> Redirect {
    let host = get_host(request.headers);
    Redirect::to(format!(
        "{host}/api/software/releases/tag/{CLIENT_RELEASE_VERSION}"
    ))
}

/// # Check for a newer client (RustDesk protocol)
///
/// This is what current RustDesk clients send to `https://api.rustdesk.com/version/latest`: a POST
/// with the platform, the architecture and a device fingerprint. The fingerprint and the rest of
/// the body are ignored and never logged. The answer carries the URL of the latest release; the
/// client takes the version from the last segment of that URL.
///
/// Upstream builds that are branded as a custom client skip this check, so a client built with
/// `client/` points at this endpoint instead (see the client patches).
#[openapi(tag = "software")]
#[post("/api/software/version/latest", format = "json", data = "<_body>")]
async fn software_version_latest(_body: Json<serde_json::Value>) -> Json<SoftwareResponse> {
    Json(SoftwareResponse {
        url: format!("{CLIENT_RELEASES}/tag/v{CLIENT_RELEASE_VERSION}"),
    })
}

/// # Simulate GitHub API for releases
///
/// This function is an API endpoint that simulates the GitHub API for releases.
///
/// ## Parameters
///
/// - `version`: The version of the release.
///
/// ## Returns
///
/// Returns a `Json<SoftwareVersionResponse>` object containing the version of the release.
#[openapi(tag = "software")]
#[get("/api/software/releases/tag/<version>")]
async fn software_releases_tag(
    version: &str,
) -> Result<Json<SoftwareVersionResponse>, status::NotFound<()>> {
    log::debug!("software_releases_tag");
    let response = SoftwareVersionResponse {
        server: None,
        client: Some(version.to_string()),
    };
    Ok(Json(response))
}

/// # Redirect to the software download page
///
/// This function is an API endpoint that redirects to the software download page.
/// Opens the published client releases from tony-cloud/rustdesk.
///
#[openapi(tag = "software")]
#[get("/api/software/download")]
async fn software_download() -> Redirect {
    Redirect::to(CLIENT_DOWNLOAD_PAGE)
}
/// # List the rules
///
/// This function is an API endpoint that lists the rules attached to a shared address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `current`: The current page number for pagination. This parameter is currently unused.
///
/// - `pageSize`: The number of items per page for pagination. This parameter is currently unused.
///
/// - `ab`: The identifier of the shared address book.
///
/// ## Returns
///
/// If successful, this function returns a `Json<AbRulesResponse>` object containing the rules for the address book.  <br>
/// If the address book does not exist or the user is not authorized to access it, this function returns a `status::Unauthorized` error.  <br>
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode, or if the address book does not exist or the user is not authorized to access it.
///
#[openapi(tag = "address book")]
#[get("/api/ab/rules?<current>&<pageSize>&<ab>", format = "application/json")]
async fn ab_rules(
    state: &State<ApiState>,
    user: AuthenticatedUser,
    current: u32,
    #[allow(unused_variables)] pageSize: u32,
    ab: &str,
) -> Result<Json<AbRulesResponse>, status::Custom<()>> {
    if state.ab_access(&user.info, ab).await < 3 {
        return Err(forbidden());
    }
    state.check_maintenance().await;
    let current = if current < 1 { 0 } else { current - 1 };
    let rules = state.get_ab_rules(current, pageSize, ab).await;
    if rules.is_none() {
        return Err(status::Custom(Status::Unauthorized, ()));
    }
    let rules = rules.unwrap();
    let response = AbRulesResponse {
        msg: "success".to_string(),
        total: rules.len() as u32,
        data: rules,
    };
    Ok(Json(response))
}

/// # Add a Rule
///
/// This function is an API endpoint that adds a new rule to a shared address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: The request containing the details of the rule to be added.
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` indicating that the rule was successfully added. <br>
/// If the system is in maintenance mode, this function returns a `status::Unauthorized` error.
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode.
#[openapi(tag = "address book")]
#[post("/api/ab/rule", format = "application/json", data = "<request>")]
async fn ab_rule_add(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    request: Json<AbRuleAddRequest>,
) -> Result<ActionResponse, status::Unauthorized<()>> {
    state.check_maintenance().await;
    let rule = AbRule {
        guid: request.0.guid,
        user: request.0.user,
        group: request.0.group,
        rule: request.0.rule,
    };
    state.add_ab_rule(rule).await;
    Ok(ActionResponse::Empty)
}

/// # Delete a Rule
///
/// This function is an API endpoint that deletes a rule from a shared address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: The request containing the GUID of the rule to be deleted.
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` indicating that the rule was successfully deleted. <br>
/// If the system is in maintenance mode, this function returns a `status::Unauthorized` error.
///
/// ## Errors
///
/// This function will return an error if the system is in maintenance mode.
#[openapi(tag = "address book")]
#[delete("/api/ab/rule", format = "application/json", data = "<request>")]
async fn ab_rule_delete(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    request: Json<AbRuleDeleteRequest>,
) -> Result<ActionResponse, status::Unauthorized<()>> {
    state.check_maintenance().await;
    let rule = request.0.guid;
    state.delete_ab_rule(rule.as_str()).await;
    Ok(ActionResponse::Empty)
}

/// # Add shared profile
///
/// This function is an API endpoint that adds a shared profile to an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: A JSON object containing the shared profile to be added.
///
/// ## Returns
///
/// If successful, this function returns a `Json<AbSharedProfilesResponse>` object containing the shared profiles in the address book.  <br>
#[openapi(tag = "address book")]
#[post("/api/ab/shared/add", format = "application/json", data = "<request>")]
async fn ab_shared_add(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    request: Json<AbSharedAddRequest>,
) -> Result<Json<AbSharedProfilesResponse>, status::Unauthorized<()>> {
    state.check_maintenance().await;
    let name = request.0.name;
    let note = request.0.note;
    let owner = guid_into_uuid(user.info.user_id.clone()).unwrap();
    let ab_uuid = state
        .add_shared_address_book(name.as_str(), owner.as_str())
        .await;
    if ab_uuid.is_none() {
        return Err(status::Unauthorized::<()>(()));
    }
    let ab_uuid = ab_uuid.unwrap();
    let shared_profile = AbProfile {
        guid: ab_uuid,
        name: name,
        owner: owner,
        rule: 3,
        note: note,
        ..Default::default()
    };
    let mut ab_shared_profiles = AbSharedProfilesResponse::default();
    ab_shared_profiles.data.push(shared_profile);
    Ok(Json(ab_shared_profiles))
}

/// # Delete shared profiles
///
/// This function is an API endpoint that deletes shared profiles from an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: A JSON object containing an array of shared profile GUIDs to be deleted.
///
/// ## Returns
///
/// If successful, this function returns an `ActionResponse::Empty` object.
#[openapi(tag = "address book")]
#[delete("/api/ab/shared", format = "application/json", data = "<request>")]
async fn ab_shared_delete(
    state: &State<ApiState>,
    _user: AuthenticatedAdmin,
    request: Json<Vec<String>>,
) -> Result<ActionResponse, status::Unauthorized<()>> {
    state.check_maintenance().await;
    let shared_profiles_to_delete = request.0;
    state
        .delete_shared_address_books(shared_profiles_to_delete)
        .await;
    Ok(ActionResponse::Empty)
}

/// # Update shared profile name
///
/// This function is an API endpoint that updates the name of a shared profile in an address book.
/// It is tagged with "address book" for OpenAPI documentation.
///
/// ## Parameters
///
/// - `request`: A JSON object containing the updated shared profile information.
///
/// ## Returns
///
/// If successful, this function returns a `Json<AbSharedProfilesResponse>` object containing the updated shared profile information.
#[openapi(tag = "address book")]
#[put(
    "/api/ab/shared/update/profile",
    format = "application/json",
    data = "<request>"
)]
async fn ab_shared_name(
    state: &State<ApiState>,
    user: AuthenticatedAdmin,
    request: Json<AbSharedNameRequest>,
) -> Result<Json<AbSharedProfilesResponse>, status::Unauthorized<()>> {
    state.check_maintenance().await;
    let shared_profile = request.0;
    let name = shared_profile.name.expect("Currently name is required");
    state
        .update_shared_address_book(shared_profile.guid.as_str(), name.as_str())
        .await;
    let shared_profiles = state.get_shared_address_books(user.info.user_id).await;
    let mut ab_shared_profiles = AbSharedProfilesResponse::default();
    for ab in shared_profiles.expect("shared_profiles is None") {
        let address_book = AbProfile {
            guid: ab.ab,
            name: ab.name.unwrap_or("".to_string()),
            owner: guid_into_uuid(ab.owner.expect("Invalid owner")).expect("Invalid GUID"),
            rule: 3,
            ..Default::default()
        };
        ab_shared_profiles.data.push(address_book);
    }
    Ok(Json(ab_shared_profiles))
}

async fn webconsole_index_multi() -> Redirect {
    Redirect::to(uri!("/ui/"))
}

#[openapi(tag = "webconsole")]
#[get("/index.html")]
async fn webconsole_index_html() -> Redirect {
    webconsole_index_multi().await
}

#[openapi(tag = "webconsole")]
#[get("/")]
async fn webconsole_index() -> Redirect {
    webconsole_index_multi().await
}

/// The web console, compressed by `build.rs` (every file of `web/console/dist` is here as `<path>.gz`).
const STATIC_DIR: Dir = include_dir!("$OUT_DIR/ui");
/// The JavaScript of the API documentation, compressed by `build.rs`.
const RAPIDOC_JS_GZ: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rapidoc.min.js.gz"));

/// Whether the client accepts gzip-compressed answers (`Accept-Encoding`, honouring `gzip;q=0`).
struct AcceptsGzip(bool);

#[async_trait]
impl<'r> rocket::request::FromRequest<'r> for AcceptsGzip {
    type Error = std::convert::Infallible;

    async fn from_request(request: &'r Request<'_>) -> rocket::request::Outcome<Self, Self::Error> {
        let accepts = request.headers().get("Accept-Encoding").any(|value| {
            value.split(',').any(|coding| {
                let mut parts = coding.split(';').map(str::trim);
                parts
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case("gzip"))
                    && !parts.any(|param| matches!(param, "q=0" | "q=0.0" | "q=0.00" | "q=0.000"))
            })
        });
        rocket::request::Outcome::Success(AcceptsGzip(accepts))
    }
}

/// A static file: its bytes, its type, and whether the bytes are gzip-compressed (then the answer says so).
#[derive(Debug)]
struct StaticFileResponse {
    body: Vec<u8>,
    content_type: ContentType,
    gzip: bool,
}

impl StaticFileResponse {
    /// A file served as it is.
    fn plain(body: Vec<u8>, content_type: ContentType) -> Self {
        Self {
            body,
            content_type,
            gzip: false,
        }
    }

    /// A file embedded compressed: sent as is to a client that accepts gzip, decompressed for the others.
    fn from_gzip(compressed: &[u8], content_type: ContentType, accepts_gzip: bool) -> Option<Self> {
        if accepts_gzip {
            return Some(Self {
                body: compressed.to_vec(),
                content_type,
                gzip: true,
            });
        }
        let mut body = Vec::new();
        flate2::read::GzDecoder::new(compressed)
            .read_to_end(&mut body)
            .ok()?;
        Some(Self::plain(body, content_type))
    }
}

#[async_trait]
impl<'r> Responder<'r, 'r> for StaticFileResponse {
    fn respond_to(self, _: &'r Request<'_>) -> rocket::response::Result<'static> {
        let cache_control = if self.content_type == ContentType::HTML {
            "no-cache"
        } else {
            "max-age=604800"
        };
        let mut response = Response::build();
        response
            .header(self.content_type)
            .header(Header {
                name: "Cache-Control".into(),
                value: cache_control.into(),
            })
            // the same address answers differently according to Accept-Encoding: caches must know
            .header(Header {
                name: "Vary".into(),
                value: "Accept-Encoding".into(),
            });
        if self.gzip {
            response.header(Header {
                name: "Content-Encoding".into(),
                value: "gzip".into(),
            });
        }
        response
            .sized_body(self.body.len(), Cursor::new(self.body))
            .ok()
    }
}

#[get("/js/sctgdesk-server.min.js")]
async fn openapi_snippet(gzip: AcceptsGzip) -> Option<StaticFileResponse> {
    StaticFileResponse::from_gzip(RAPIDOC_JS_GZ, ContentType::JavaScript, gzip.0)
}

#[get("/favicon.ico")]
async fn favicon() -> Redirect {
    Redirect::to(uri!("/ui/tcdesk.png"))
}

/// Retrieves a static file from the webconsole/dist directory
///
/// # Arguments
///
/// * `path` - the path to the file relative to the webconsole/dist directory
///
/// # Returns
///
/// * `Some(StaticFileResponse)` if the file exists, containing the file data and content type
/// * `None` if the file does not exist
#[get("/ui/<path..>")]
async fn webconsole_vue(path: PathBuf, gzip: AcceptsGzip) -> Option<StaticFileResponse> {
    if env::var("VITE_DEVELOPMENT").is_ok() {
        let vite_base = env::var("VITE_DEVELOPMENT").unwrap_or("http://localhost:5173".to_string());
        let url = format!("{}/ui/{}", vite_base, path.to_str().unwrap_or(""));
        let response = reqwest::get(&url).await.unwrap();
        let content_type = response
            .headers()
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .parse::<ContentType>()
            .unwrap();
        let bytes = response.bytes().await.unwrap();
        let response_content: Vec<u8> = bytes.iter().map(|byte| *byte).collect();
        let content = StaticFileResponse::plain(response_content, content_type);
        return Some(content);
    }

    // the files are embedded compressed (`<path>.gz`), their type is the one of the requested name
    let path = path.to_str().unwrap_or("");
    let embedded = |name: &str| STATIC_DIR.get_file(format!("{name}.gz"));
    let (name, file) = match embedded(path) {
        Some(file) => (path, file),
        // a path of the single-page application: the router of the browser handles it
        None => ("index.html", embedded("index.html")?),
    };
    let content_type = ContentType::from_extension(
        std::path::Path::new(name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default(),
    )
    .unwrap_or(ContentType::Binary);
    StaticFileResponse::from_gzip(file.contents(), content_type, gzip.0)
}

/// The answer of `GET /api/backup`: the archive, never cached.
#[derive(Responder)]
#[response(content_type = "application/gzip")]
struct BackupDownload {
    body: Vec<u8>,
    disposition: Header<'static>,
    cache: Header<'static>,
}

impl rocket_okapi::response::OpenApiResponderInner for BackupDownload {
    fn responses(
        _generator: &mut rocket_okapi::gen::OpenApiGenerator,
    ) -> rocket_okapi::Result<rocket_okapi::okapi::openapi3::Responses> {
        use rocket_okapi::okapi::{
            map,
            openapi3::{MediaType, RefOr, Response, Responses, SchemaObject},
            schemars::schema::{InstanceType, SingleOrVec},
        };
        let binary = SchemaObject {
            instance_type: Some(SingleOrVec::Single(Box::new(InstanceType::String))),
            format: Some("binary".to_owned()),
            ..Default::default()
        };
        let plain = |description: &str| {
            RefOr::Object(Response {
                description: description.to_owned(),
                ..Default::default()
            })
        };
        Ok(Responses {
            responses: map! {
                "200".to_owned() => RefOr::Object(Response {
                    description: "The archive (`.tar.gz`): database, `oauth2.toml`, `s3config.toml`, key pair, `secret_key.txt` and `MANIFEST.txt`. It holds the private key of the server. Not cached; the file name is in `Content-Disposition`.".to_owned(),
                    content: map! {
                        "application/gzip".to_owned() => MediaType {
                            schema: Some(binary),
                            ..Default::default()
                        }
                    },
                    ..Default::default()
                }),
                "401".to_owned() => plain("No token, an invalid token, or a user who is not an administrator."),
                "404".to_owned() => plain("The server was not started with `--allow-remote-backup` (or `ALLOW_REMOTE_BACKUP=Y`)."),
                "500".to_owned() => plain("The backup could not be made; see the log of the server.")
            },
            ..Default::default()
        })
    }
}

/// # Download a backup
///
/// Only for an administrator, and only when `hbbs` runs with `--allow-remote-backup` (or `ALLOW_REMOTE_BACKUP=Y`);
/// otherwise the answer is 404. Returns a `.tar.gz` with a consistent copy of the database, `oauth2.toml`,
/// `s3config.toml`, the key pair and `secret_key.txt`. The archive holds the private key of the server. Each
/// download is logged with the name of the administrator.
#[openapi(tag = "backup")]
#[get("/api/backup")]
async fn backup_download(
    state: &State<ApiState>,
    admin: AuthenticatedAdmin,
) -> Result<BackupDownload, Status> {
    if !backup::is_enabled() {
        log::info!(
            "backup refused for {}: --allow-remote-backup is not set",
            admin.username
        );
        return Err(Status::NotFound);
    }
    match backup::build(state, env!("CARGO_PKG_VERSION")).await {
        Ok(b) => {
            log::warn!(
                "backup {} ({} bytes) downloaded by administrator {}",
                b.filename,
                b.bytes.len(),
                admin.username
            );
            Ok(BackupDownload {
                disposition: Header::new(
                    "Content-Disposition",
                    format!("attachment; filename=\"{}\"", b.filename),
                ),
                cache: Header::new("Cache-Control", "no-store"),
                body: b.bytes,
            })
        }
        Err(e) => {
            log::error!("backup failed for {}: {}", admin.username, e);
            Err(Status::InternalServerError)
        }
    }
}

/// Liveness probe: the process answers. No authentication, no database.
#[get("/livez")]
fn livez() -> &'static str {
    "ok"
}

/// Readiness probe: 200 when the database answers, 503 otherwise.
#[get("/readyz")]
async fn readyz(state: &State<ApiState>) -> status::Custom<&'static str> {
    if state.is_ready().await {
        status::Custom(Status::Ok, "ok")
    } else {
        status::Custom(Status::ServiceUnavailable, "database unavailable")
    }
}

#[cfg(test)]
mod settings_tests {
    use super::*;

    #[rocket::async_test]
    async fn software_updates_advertise_the_companion_release() {
        let version = software_version().await;
        assert_eq!(version.client.as_deref(), Some("1.5.15"));
        let latest = software_version_latest(Json(serde_json::json!({}))).await;
        assert_eq!(
            latest.url,
            "https://github.com/tony-cloud/rustdesk/releases/tag/v1.5.15"
        );
    }

    #[test]
    fn web_client_url_validation() {
        for url in [
            "https://web.example.org/",
            "http://localhost:8080/index.html",
            "http://127.0.0.1:8080/index.html",
            "http://[::1]:8080/index.html",
            "https://x.org/connect?id={id}",
        ] {
            assert!(web_client_location(url).is_some(), "{url}");
        }
        for url in [
            "http://web.example.org/",
            "http://localhost.example.org/",
            "https://x.org/#t={token}",
            "https://x.org/?t={token}",
            "https://x.org/{token}/",
            "https://x.org/#u={user}",
            "https://user:secret@x.org/",
            "javascript:alert(1)",
            "tcdesk://abc",
            "not a url",
            "https://",
            "",
        ] {
            assert!(web_client_location(url).is_none(), "{url}");
        }
    }

    #[rocket::async_test]
    async fn cors_is_limited_to_configured_origins() {
        use rocket::local::asynchronous::Client;

        let allowed = "https://web.example.org";
        let app = rocket::build()
            .attach(BrowserCors {
                allowed_origins: vec![allowed.to_owned()],
            })
            .mount("/", routes![options, livez]);
        let client = Client::untracked(app).await.unwrap();
        let response = client
            .options("/api/login")
            .header(Header::new("Origin", allowed))
            .header(Header::new("Access-Control-Request-Method", "POST"))
            .header(Header::new(
                "Access-Control-Request-Headers",
                "authorization,content-type",
            ))
            .dispatch()
            .await;
        assert_eq!(response.status(), Status::Ok);
        assert_eq!(
            response.headers().get_one("Access-Control-Allow-Origin"),
            Some(allowed)
        );
        assert_eq!(
            response.headers().get_one("Access-Control-Allow-Headers"),
            Some("Authorization, Content-Type")
        );
        assert!(response
            .headers()
            .get_one("Access-Control-Allow-Credentials")
            .is_none());

        let response = client
            .get("/livez")
            .header(Header::new("Origin", "https://elsewhere.example.org"))
            .dispatch()
            .await;
        assert!(response
            .headers()
            .get_one("Access-Control-Allow-Origin")
            .is_none());

        let response = client.get("/livez").dispatch().await;
        assert_eq!(response.status(), Status::Ok);
        assert!(response
            .headers()
            .get_one("Access-Control-Allow-Origin")
            .is_none());
    }

    /// Saving keeps the previous content in `.bak`, replaces the file and leaves no temporary file.
    #[test]
    fn atomic_write_keeps_a_backup() {
        let dir = std::env::temp_dir().join(format!("settings-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("oauth2.toml");
        let _ = std::fs::remove_file(&path);
        write_config_atomically(&path, "first").unwrap();
        assert!(
            !dir.join("oauth2.toml.bak").exists(),
            "nothing to back up the first time"
        );
        write_config_atomically(&path, "second").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "second");
        assert_eq!(
            std::fs::read_to_string(dir.join("oauth2.toml.bak")).unwrap(),
            "first"
        );
        assert!(!dir.join("oauth2.toml.tmp").exists());
    }

    /// Only the two known files can be edited; the validation is wired to the right validator.
    #[test]
    fn only_known_files_are_editable() {
        assert!(config_file_target("s3").is_some());
        assert!(config_file_target("oauth2").is_some());
        assert!(config_file_target("../etc/passwd").is_none());
        assert!(!validate_config_content("s3", "nonsense =").valid);
        assert!(validate_config_content("oauth2", "# empty").valid);
        assert!(validate_config_content("s3", s3software::CONFIG_TEMPLATE).valid);
    }
}

/// End-to-end tests of `GET /api/login-options` (issue #105): a server without any OAuth2 provider must
/// still let the client display the password login page.
#[cfg(test)]
mod login_options_tests {
    use super::*;
    use rocket::local::asynchronous::Client;

    /// `OAUTH2_CONFIG_FILE` is process-wide, so the tests using it must not run concurrently.
    static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    const GITHUB_PROVIDER: &str = r#"
[[provider]]
provider = "Github"
authorization_url = "https://github.com/login/oauth/authorize"
token_exchange_url = "https://github.com/login/oauth/access_token"
app_id = "id"
app_secret = "secret"
scope = "read:user"
op_auth_string = "oidc/github"
op = "github"
"#;

    /// A scratch directory holding the oauth2 file and the sqlite database of one test.
    struct Sandbox {
        dir: PathBuf,
    }

    impl Sandbox {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "login-options-{}-{}-{}",
                name,
                std::process::id(),
                Uuid::new_v4()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Sandbox { dir }
        }

        fn oauth2_file(&self) -> PathBuf {
            self.dir.join("oauth2.toml")
        }

        fn write_oauth2(&self, content: &str) {
            std::fs::write(self.oauth2_file(), content).unwrap();
            env::set_var("OAUTH2_CONFIG_FILE", self.oauth2_file());
        }

        async fn client(&self) -> Client {
            let state = state::ApiState::new_with_db(self.dir.join("db.sqlite3")).await;
            let rocket = rocket::build()
                .manage(state)
                .mount("/", rocket_okapi::openapi_get_routes![login_options]);
            Client::tracked(rocket).await.unwrap()
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    async fn registered_host(sandbox: &Sandbox) -> (ApiState, sqlx::SqlitePool) {
        let path = sandbox.dir.join("db.sqlite3");
        let state = ApiState::new_with_db(&path).await;
        let pool = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        sqlx::query(
            r#"INSERT INTO peer (guid, id, uuid, pk, user, info)
               VALUES (randomblob(16), '123456789', CAST('host' AS BLOB), randomblob(32), randomblob(16),
                       '{"hostname":"office","username":"local","os":"macOS 14","ip":"127.0.0.1"}')"#,
        )
        .execute(&pool)
        .await
        .unwrap();
        (state, pool)
    }

    #[rocket::async_test]
    async fn login_host_requires_matching_registration_and_preserves_saved_entries() {
        let sandbox = Sandbox::new("login-host");
        let (app, pool) = registered_host(&sandbox).await;
        let state = State::from(&app);
        state
            .add_user_scoped(
                "alice".into(),
                "test-password".into(),
                String::new(),
                0,
                "Default".into(),
                state::DEFAULT_TEAM_GUID_BYTES.to_vec(),
            )
            .await
            .unwrap();
        let request = |uuid: &str| {
            Json(LoginRequest {
                username: "alice".into(),
                password: "test-password".into(),
                id: "123456789".into(),
                uuid: BASE64_STANDARD.encode(uuid),
            })
        };
        let owner = || sqlx::query_scalar::<_, Vec<u8>>("SELECT user FROM peer").fetch_one(&pool);
        let previous = owner().await.unwrap();
        let token = login(state, request("other")).await.unwrap().access_token;
        let user = state.find_session(&token).await.unwrap();
        assert_eq!(owner().await.unwrap(), previous);
        let book = state
            .get_ab_personal_guid(user.user_id.clone())
            .await
            .unwrap();
        assert!(state.get_ab_peers(&book).await.unwrap().is_empty());

        login(state, request("host")).await.unwrap();
        assert_eq!(owner().await.unwrap(), user.user_id);
        let mut peers = state.get_ab_peers(&book).await.unwrap();
        assert_eq!(
            serde_json::to_value(&peers).unwrap(),
            serde_json::json!([{
                "id": "123456789", "hostname": "office", "username": "local",
                "platform": "Mac OS", "rdpPort": null
            }])
        );
        let mut saved = peers.pop().unwrap();
        saved.alias = Some("My Mac".into());
        saved.tags = Some(vec!["work".into()]);
        saved.hash = Some("saved".into());
        let expected = serde_json::json!([saved]);
        state.add_ab_peer(&book, saved).await.unwrap();
        login(state, request("host")).await.unwrap();
        assert_eq!(
            serde_json::to_value(state.get_ab_peers(&book).await.unwrap()).unwrap(),
            expected
        );
    }

    #[rocket::async_test]
    async fn oidc_login_host_is_added_when_the_poll_returns_a_token() {
        let sandbox = Sandbox::new("oidc-host");
        let (app, pool) = registered_host(&sandbox).await;
        sqlx::query("UPDATE peer SET info = '{}'")
            .execute(&pool)
            .await
            .unwrap();
        let state = State::from(&app);
        let uuid = BASE64_STANDARD.encode("host");
        let session = OidcState {
            id: "123456789".into(),
            uuid: uuid.clone(),
            identity: Some(Arc::new(oauth2::oauth_provider::OAuthResponse {
                issuer: "issuer".into(),
                subject: "subject".into(),
                username: "bob".into(),
                email: String::new(),
            })),
            ..Default::default()
        };
        state
            .insert_oidc_session("code".into(), session)
            .await
            .unwrap();
        let reply = oidc_state(state, "code", "123456789", &uuid).await;
        let token = utils::Token::from_str(reply["access_token"].as_str().unwrap()).unwrap();
        let user = state.find_session(&token).await.unwrap();
        let book = state.get_ab_personal_guid(user.user_id).await.unwrap();
        let initial = state.get_ab_peers(&book).await.unwrap();
        assert_eq!(initial[0].id, "123456789");
        assert_eq!(initial[0].hostname, None);

        let report = utils::SystemInfo {
            cpu: Some("Apple M1".into()),
            hostname: Some("office".into()),
            id: Some("123456789".into()),
            memory: Some("16 GB".into()),
            os: Some("macOS 14".into()),
            username: Some("local".into()),
            uuid: Some(uuid),
            version: Some("1.4.0".into()),
            ip: None,
        };
        assert_eq!(sysinfo(state, Json(report)).await, "SYSINFO_UPDATED");
        let peers = state.get_ab_peers(&book).await.unwrap();
        assert_eq!(peers[0].hostname.as_deref(), Some("office"));
        assert_eq!(peers[0].username.as_deref(), Some("local"));
        assert_eq!(peers[0].platform.as_deref(), Some("Mac OS"));

        sqlx::query("UPDATE peer SET user = randomblob(16)")
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            serde_json::to_value(state.get_ab_peers(&book).await.unwrap()).unwrap(),
            serde_json::to_value(initial).unwrap()
        );
    }

    async fn get_options(client: &Client) -> (Status, String) {
        let response = client
            .get("/api/login-options")
            .header(ContentType::JSON)
            .dispatch()
            .await;
        let status = response.status();
        (status, response.into_string().await.unwrap_or_default())
    }

    /// The exact situation of the issue: the console saved a file with only a comment.
    #[rocket::async_test]
    async fn comment_only_file_returns_an_empty_list() {
        let _guard = ENV_LOCK.lock().await;
        let sandbox = Sandbox::new("comment");
        sandbox.write_oauth2("# No oauth2 provider configured.\n");
        let client = sandbox.client().await;

        let (status, body) = get_options(&client).await;
        assert_eq!(status, Status::Ok, "body: {body}");
        assert_eq!(body, "[]");
    }

    /// Other ways of having "no provider" must behave the same way.
    #[rocket::async_test]
    async fn every_empty_flavour_returns_an_empty_list() {
        let _guard = ENV_LOCK.lock().await;
        for content in ["", "\n\n", "   \n# comment\n", "provider = []\n"] {
            let sandbox = Sandbox::new("flavour");
            sandbox.write_oauth2(content);
            let client = sandbox.client().await;

            let (status, body) = get_options(&client).await;
            assert_eq!(status, Status::Ok, "content {content:?}, body: {body}");
            assert_eq!(body, "[]", "content {content:?}");
        }
    }

    /// First start: the default file is written and served (it ships one sample Dex provider).
    #[rocket::async_test]
    async fn missing_file_is_created_with_the_default_content() {
        let _guard = ENV_LOCK.lock().await;
        let sandbox = Sandbox::new("missing");
        env::set_var("OAUTH2_CONFIG_FILE", sandbox.oauth2_file());
        assert!(!sandbox.oauth2_file().exists());
        let client = sandbox.client().await;

        let (status, body) = get_options(&client).await;
        assert_eq!(status, Status::Ok, "body: {body}");
        assert_eq!(body, r#"["oidc/dex"]"#);
        assert!(
            sandbox.oauth2_file().exists(),
            "the default file is created"
        );
    }

    /// A broken file must not take the login page down either (it is logged instead).
    #[rocket::async_test]
    async fn malformed_file_returns_an_empty_list() {
        let _guard = ENV_LOCK.lock().await;
        let sandbox = Sandbox::new("malformed");
        sandbox.write_oauth2("[[provider]\nx");
        let client = sandbox.client().await;

        let (status, body) = get_options(&client).await;
        assert_eq!(status, Status::Ok, "body: {body}");
        assert_eq!(body, "[]");
    }

    /// Regression guard: configured providers are still listed.
    #[rocket::async_test]
    async fn configured_provider_is_listed() {
        let _guard = ENV_LOCK.lock().await;
        let sandbox = Sandbox::new("configured");
        sandbox.write_oauth2(GITHUB_PROVIDER);
        let client = sandbox.client().await;

        let (status, body) = get_options(&client).await;
        assert_eq!(status, Status::Ok, "body: {body}");
        assert_eq!(body, r#"["oidc/github"]"#);
    }

    /// The console clears the providers, then adds one again: the empty answer must not be cached.
    #[rocket::async_test]
    async fn empty_answer_is_not_cached() {
        let _guard = ENV_LOCK.lock().await;
        let sandbox = Sandbox::new("not-cached");
        sandbox.write_oauth2("# No oauth2 provider configured.\n");
        let client = sandbox.client().await;

        let (_, body) = get_options(&client).await;
        assert_eq!(body, "[]");

        sandbox.write_oauth2(GITHUB_PROVIDER);
        let (status, body) = get_options(&client).await;
        assert_eq!(status, Status::Ok);
        assert_eq!(body, r#"["oidc/github"]"#);
    }

    /// Repeated calls on an empty configuration keep answering 200 (no poisoned lock, no panic).
    #[rocket::async_test]
    async fn repeated_calls_stay_successful() {
        let _guard = ENV_LOCK.lock().await;
        let sandbox = Sandbox::new("repeat");
        sandbox.write_oauth2("");
        let client = sandbox.client().await;

        for _ in 0..5 {
            let (status, body) = get_options(&client).await;
            assert_eq!(status, Status::Ok);
            assert_eq!(body, "[]");
        }
    }
}
