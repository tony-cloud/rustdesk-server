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
use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use oauth2::oauth_provider::OAuthProvider;
use rocket_okapi::okapi::schemars;
use rocket_okapi::JsonSchema;
use serde::de::Visitor;
use serde::{Deserialize, Deserializer, Serialize};

use crate::Token;

pub type SessionId = u64;
pub type UserId = Vec<u8>;

struct BoolVisitor;

impl<'de> Visitor<'de> for BoolVisitor {
    type Value = Option<bool>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a boolean or a string 'true', 'false', '0', '1'")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(Some(value))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        match value {
            "true" | "1" => Ok(Some(true)),
            "false" | "0" => Ok(Some(false)),
            _ => Err(serde::de::Error::custom(
                "expected 'true', 'false', '0', '1'",
            )),
        }
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(None)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(None)
    }
}

fn from_str_to_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(BoolVisitor)
}

fn from_bool_to_str<S>(val: &Option<bool>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match val {
        Some(true) => serializer.serialize_str("true"),
        Some(false) => serializer.serialize_str("false"),
        None => serializer.serialize_none(),
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default, JsonSchema)]
pub struct AddressBook {
    pub ab: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<u32>,
}

impl AddressBook {
    pub fn empty() -> Self {
        Self {
            ab: "{}".to_string(),
            name: None,
            owner: None,
            rule: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct SystemInfo {
    pub cpu: Option<String>,
    pub hostname: Option<String>,
    pub id: Option<String>,
    pub memory: Option<String>,
    pub os: Option<String>,
    pub username: Option<String>,
    pub uuid: Option<String>,
    pub version: Option<String>,
    pub ip: Option<String>,
}

#[derive(Deserialize, Debug, JsonSchema)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    pub id: String,
    pub uuid: String,
}

#[derive(Deserialize, Serialize, Debug, JsonSchema, Clone, Default)]
pub struct UserInfo {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub admin: bool,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct LoginReply {
    #[serde(rename = "type")]
    pub response_type: String,
    pub user: UserInfo,
    pub access_token: Token,
}
#[derive(Serialize, Debug, JsonSchema)]
pub struct LogoutReply {
    pub data: String,
}

#[derive(Deserialize, Debug, JsonSchema)]
pub struct CurrentUserRequest {
    pub id: String,
    pub uuid: String,
}

#[derive(Serialize, Debug, JsonSchema)]
/// The client reads this body as a flat user payload and treats any `error` key,
/// even `false`, as a failure: do not add one.
pub struct CurrentUserResponse {
    #[serde(flatten)]
    pub data: UserInfo,
}

#[derive(Deserialize, Debug, JsonSchema)]
pub struct AbRequest {
    pub data: String,
}

#[derive(Deserialize, Debug, JsonSchema)]
pub struct AuditRequest {
    #[serde(default)]
    #[serde(rename = "Id")]
    pub id_: usize,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub uuid: String,
}

// {
//    peers: [{id: "abcd", username: "", hostname: "", platform: "", alias: "", tags: ["", "", ...]}, ...],
//    tags: [],
// }

#[derive(Serialize, Debug, JsonSchema)]
pub struct Ab {
    pub tags: Vec<String>,
    pub peers: Vec<AbPeer>,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct AbGetResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    pub data: String,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct AbPersonal {
    pub guid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct AbSettingsResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub max_peer_one_ab: u32,
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct AbProfile {
    pub guid: String,
    pub name: String,
    pub owner: String,
    pub note: Option<String>,
    pub rule: u32,
}

impl Default for AbProfile {
    fn default() -> Self {
        AbProfile {
            guid: "".to_string(),
            name: "".to_string(),
            owner: "".to_string(),
            note: None,
            rule: 0,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct AbSharedProfilesResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub total: u32,
    pub data: Vec<AbProfile>,
}

impl Default for AbSharedProfilesResponse {
    fn default() -> Self {
        AbSharedProfilesResponse {
            error: None,
            total: 0,
            data: Vec::new(),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct AbPeer {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(
        rename = "forceAlwaysRelay",
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "from_str_to_bool",
        serialize_with = "from_bool_to_str"
    )]
    pub force_always_relay: Option<bool>,
    #[serde(rename = "rdpPort")]
    pub rdp_port: Option<String>,
    #[serde(rename = "rdpUsername", skip_serializing_if = "Option::is_none")]
    pub rdp_username: Option<String>,
    #[serde(rename = "loginName", skip_serializing_if = "Option::is_none")]
    pub login_name: Option<String>, //login username
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "from_str_to_bool",
        serialize_with = "from_bool_to_str"
    )]
    pub same_server: Option<bool>,
}
impl Default for AbPeer {
    fn default() -> Self {
        AbPeer {
            id: "".to_string(),
            hash: Some("".to_string()),
            password: Some("".to_string()),
            username: Some("".to_string()),
            hostname: Some("".to_string()),
            platform: Some("".to_string()),
            alias: Some("".to_string()),
            tags: Some(Vec::new()),
            force_always_relay: Some(false),
            rdp_port: Some("".to_string()),
            rdp_username: Some("".to_string()),
            login_name: Some("".to_string()),
            same_server: None,
        }
    }
}

impl AbPeer {
    pub fn default_test() -> Self {
        AbPeer {
            id: "123456789".to_string(),
            hash: Some("0".to_string()),
            password: Some("none".to_string()),
            username: Some("someone".to_string()),
            hostname: Some("unknown".to_string()),
            platform: Some("windows".to_string()),
            alias: Some("Test peer".to_string()),
            tags: Some(Vec::new()),
            force_always_relay: Some(false),
            rdp_port: Some("".to_string()),
            rdp_username: Some("".to_string()),
            login_name: Some("user".to_string()),
            same_server: None,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct AbTag {
    pub name: String,
    pub color: u32,
}
impl Default for AbTag {
    fn default() -> Self {
        AbTag {
            name: "TAG1".to_string(),
            color: 4288585374,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct AbTagRenameRequest {
    pub old: String,
    pub new: String,
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct AbPeersResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub total: u32,
    pub data: Vec<AbPeer>,
}
impl Default for AbPeersResponse {
    fn default() -> Self {
        AbPeersResponse {
            error: None,
            total: 0,
            data: Vec::new(),
        }
    }
}
impl AbPeersResponse {
    pub fn default_test() -> Self {
        AbPeersResponse {
            error: None,
            total: 1,
            data: vec![AbPeer::default_test()],
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HeartbeatRequest {
    pub id: String,
    pub modified_at: u64,
    pub uuid: String,
    #[serde(default)]
    pub conns: Vec<i64>,
    pub ver: u32,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SystemInfoRequest {
    pub cpu: String,
    pub hostname: String,
    pub id: String,
    pub memory: String,
    pub os: String,
    pub username: String,
    pub uuid: String,
    pub version: String,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct UsersResponse {
    pub msg: String,
    pub total: u32,
    pub data: String,
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct User {
    name: String,
    password: String,
    #[serde(rename = "confirm-password")]
    confirm_password: String,
    email: String,
    is_admin: bool,
    #[serde(rename = "group_name")]
    group_name: String,
    note: String,
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct UpdateUserRequest {
    pub uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(
        default,
        rename = "confirm-password",
        skip_serializing_if = "Option::is_none"
    )]
    pub confirm_password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_admin: Option<bool>,
    #[serde(
        default,
        rename = "group_name",
        skip_serializing_if = "Option::is_none"
    )]
    pub group_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<i32>,
}
impl Default for UpdateUserRequest {
    fn default() -> Self {
        UpdateUserRequest {
            uuid: uuid::Uuid::new_v4().to_string(),
            name: None,
            password: None,
            confirm_password: None,
            email: None,
            is_admin: None,
            group_name: None,
            role: None,
            team_guid: None,
            note: None,
            status: None,
        }
    }
}
#[derive(Serialize, Deserialize, Clone, JsonSchema, Debug)]
pub struct OidcDeviceInfo {
    pub name: String,
    pub os: String,
    pub r#type: String,
}

impl Default for OidcDeviceInfo {
    fn default() -> Self {
        OidcDeviceInfo {
            name: "".to_string(),
            os: "".to_string(),
            r#type: "".to_string(),
        }
    }
}
#[derive(Serialize, Deserialize, JsonSchema, Debug)]
pub struct OidcAuthRequest {
    #[serde(rename = "deviceInfo")]
    pub device_info: OidcDeviceInfo,
    pub id: String,
    pub op: String,
    pub uuid: String,
    /// Set by the web console when it signs in by redirecting its own tab (popup blocked): the callback then
    /// sends the browser back to the console instead of answering with a bare "OK". The RustDesk clients never
    /// send it, hence the default.
    #[serde(default)]
    pub console: bool,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug)]
pub struct OidcAuthUrl {
    pub code: String,
    pub url: String,
}

#[derive(Serialize, Deserialize, JsonSchema, Debug)]
pub struct AuthQueryParams {
    pub code: String,
    pub id: String,
    pub uuid: String,
}

// OIDC response
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
#[repr(i32)]
pub enum OidcUserStatus {
    Disabled = 0,
    Normal = 1,
    Unverified = -1,
}
impl Default for OidcUserStatus {
    fn default() -> Self {
        OidcUserStatus::Normal
    }
}
impl Into<i32> for OidcUserStatus {
    fn into(self) -> i32 {
        self as i32
    }
}

impl Into<i64> for OidcUserStatus {
    fn into(self) -> i64 {
        self as i64
    }
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct OidcResponse {
    pub access_token: String,
    #[serde(rename = "type")]
    pub type_field: String,
    pub tfa_type: String,
    pub secret: String,
    pub user: OidcUser,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct OidcUser {
    pub name: String,
    pub email: String,
    pub note: String,
    pub status: i64,
    pub info: OidcUserInfo,
    pub is_admin: bool,
    pub third_auth_type: String,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct OidcUserInfo {
    pub email_verification: bool,
    pub email_alarm_notification: bool,
    pub login_device_whitelist: Vec<String>,
    pub other: HashMap<String, String>,
}

#[derive(Clone)]
pub struct OidcState {
    pub id: String,   // is id of the Rustdesk client
    pub uuid: String, // is uuid of the Rustdesk client
    pub callback_url: Option<String>,
    pub provider: Option<Arc<dyn OAuthProvider>>,
    pub identity: Option<Arc<oauth2::oauth_provider::OAuthResponse>>,
    /// The sign-in was started by the web console in redirect mode (see `OidcAuthRequest::console`).
    pub console: bool,
    /// Terminal user-facing error for this attempt (returned immediately by `/api/oidc/auth-query`).
    pub error: Option<String>,
    /// Unix epoch seconds when this attempt was created (used for TTL cleanup).
    pub created_at_epoch: u64,
    /// Guard against concurrent or duplicate callback code exchanges.
    pub exchange_claimed: bool,
    /// Optional target user GUID when this attempt is linking an OAuth identity to an existing account.
    pub link_target_user: Option<Vec<u8>>,
}
impl Default for OidcState {
    fn default() -> Self {
        OidcState {
            id: "".to_string(),
            uuid: "".to_string(),
            callback_url: None,
            provider: None,
            identity: None,
            console: false,
            error: None,
            created_at_epoch: 0,
            exchange_claimed: false,
            link_target_user: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, JsonSchema)]
pub struct OidcTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub id_token: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, JsonSchema)]
struct JwtClaims {
    sub: String,
    email: String,
    name: String,
    iat: i64,
    exp: i64,
    iss: String,
    aud: String,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct AddUserRequest {
    pub name: String,
    pub password: String,
    #[serde(rename = "confirm-password")]
    pub confirm_password: String,
    pub email: String,
    pub is_admin: bool,
    pub group_name: String,
    #[serde(default)]
    pub role: Option<i32>,
    #[serde(default)]
    pub team_guid: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct EnableUserRequest {
    pub rows: Vec<String>,
    pub disable: bool,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct Provider {
    name: String,
    order_index: u32,
    enabled: bool,
    client_id: String,
    client_secret: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct OidcSettingsResponse {
    max_auth_count: u32,
    callback_url: String,
    providers: Vec<Provider>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct UserListResponse {
    pub guid: String,
    pub name: String,
    pub email: String,
    pub note: Option<String>,
    pub status: i32,
    pub group_name: String,
    pub is_admin: bool,
    #[serde(default)]
    pub role: i32,
    #[serde(default)]
    pub team_guid: String,
    #[serde(default)]
    pub team_name: String,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct UserList {
    pub msg: String,
    pub total: u32,
    pub data: Vec<UserListResponse>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct SoftwareResponse {
    pub url: String,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct SoftwareVersionResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct PeersResponse {
    pub msg: String,
    pub total: u32,
    pub data: Vec<Peer>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct PeersCountResponse {
    pub total: u32,
}
#[derive(Serialize, Deserialize, Clone, JsonSchema, Debug, Default)]
pub struct PeerInfo {
    pub cpu: Option<String>,
    pub hostname: Option<String>,
    pub id: Option<String>,
    pub memory: Option<String>,
    pub os: Option<String>,
    pub username: Option<String>,
    pub uuid: Option<String>,
    pub version: Option<String>,
    pub ip: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct Peer {
    pub guid: String,
    pub id: String,
    pub status: i32,
    #[serde(default)]
    pub online: bool,
    pub strategy_name: String,
    pub last_online: String,
    pub info: PeerInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managed_password_status: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct GroupsResponse {
    pub msg: String,
    pub total: u32,
    pub data: Vec<Group>,
}

/// A device group as the clients list it (`GET /api/device-group/accessible`).
#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct DeviceGroupPayload {
    pub name: String,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct DeviceGroupsResponse {
    pub total: u32,
    pub data: Vec<DeviceGroupPayload>,
}

pub type GroupInfo = String;
#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct Group {
    pub guid: String,
    pub name: String,
    pub team: String,
    pub created_at: String,
    pub access_to: Vec<String>,
    pub accessed_from: Vec<String>,
    pub note: Option<String>,
    pub info: GroupInfo,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct AbSharedAddRequest {
    pub name: String,
    pub note: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct AbRule {
    pub guid: String,
    pub user: Option<String>,
    pub group: Option<String>,
    pub rule: u32,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct AbRulesResponse {
    pub msg: String,
    pub total: u32,
    pub data: Vec<AbRule>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct AbRuleAddRequest {
    pub guid: String,         // address book guid
    pub user: Option<String>, // user=None and group=None means all users
    pub group: Option<String>,
    pub rule: u32,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct AbRuleDeleteRequest {
    pub guid: String, // rule guid
}

pub enum Platform {
    Windows,
    MacOS,
    Linux,
    Android,
    All,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct CpuCount {
    pub cpu: String,
    pub total: u32,
}

#[derive(Debug, Serialize, Deserialize, Clone, JsonSchema)]
pub struct AddGoupRequest {
    pub name: String,
    pub note: String,
    pub allowed_outgoings: Vec<String>,
    pub allowed_incomings: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, JsonSchema)]
pub struct UpdateGoupRequest {
    pub guid: String,
    pub name: String,
    pub note: String,
    pub allowed_outgoings: Vec<String>,
    pub allowed_incomings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, Default)]
pub struct AbSharedNameRequest {
    pub name: Option<String>,
    pub note: Option<String>,
    pub guid: String,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct DeleteUserRequest {
    pub rows: Vec<String>,
}

/// What a device posts to `/api/audit/conn`. All the fields are optional: the device sends a few of them per event.
#[derive(Debug, Default, Deserialize, JsonSchema)]
pub struct AuditConnEvent {
    /// the controlled device
    pub id: Option<String>,
    pub conn_id: Option<i64>,
    pub session_id: Option<u64>,
    /// `new` or `close`
    pub action: Option<String>,
    pub ip: Option<String>,
    /// the controlling device: its id and its name
    pub peer: Option<Vec<String>>,
    /// 0 remote, 1 file transfer, 2 port forward, 3 camera, 4 terminal
    #[serde(rename = "type")]
    pub conn_type: Option<i32>,
    pub note: Option<String>,
    /// unique per post: a retried post is applied once
    pub nonce: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct AuditConnRecord {
    pub guid: String,
    pub device_id: String,
    pub device_name: Option<String>,
    pub controller_id: Option<String>,
    pub controller_name: Option<String>,
    /// Current hostname of the registered controller, when visible to the caller.
    pub controller_hostname: Option<String>,
    /// the account that controlled, when the client gave it
    pub user: Option<String>,
    pub conn_type: i32,
    pub ip: Option<String>,
    pub note: String,
    pub started_at: String,
    pub ended_at: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct AuditNoteRequest {
    /// the guid of the record, as given by `/api/audit/conn/active` or listed by `/api/audit/conn`
    pub guid: String,
    pub note: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct AuditConnList {
    pub total: u32,
    pub data: Vec<AuditConnRecord>,
}

/// Body of `DELETE /api/audit/conn`: purge some or all of the connection history.
#[derive(Deserialize, Debug, JsonSchema)]
pub struct AuditConnDeleteRequest {
    /// The guids (as given by the list) of the records to delete. Ignored when `all` is true.
    #[serde(default)]
    pub guids: Vec<String>,
    /// Delete every record.
    #[serde(default)]
    pub all: bool,
}

/// Answer of `DELETE /api/audit/conn`.
#[derive(Serialize, Debug, JsonSchema)]
pub struct AuditConnDeleteResponse {
    /// How many records were removed.
    pub deleted: u64,
}

/// Content of one of the configuration files an administrator can edit (`s3` or `oauth2`).
#[derive(Serialize, Debug, JsonSchema)]
pub struct ConfigFileResponse {
    pub name: String,
    pub path: String,
    /// False when the file does not exist yet: `content` is then a commented template.
    pub exists: bool,
    pub content: String,
}

/// Body of the validate / save endpoints of the configuration files.
#[derive(Deserialize, Debug, JsonSchema)]
pub struct ConfigFileRequest {
    pub content: String,
}

/// Result of the validation of a configuration file.
#[derive(Serialize, Debug, JsonSchema)]
pub struct ConfigValidation {
    /// True when `errors` is empty.
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

/// One line of the live check of a configuration file (see `POST /api/settings/config/<name>/check`).
#[derive(Serialize, Debug, JsonSchema)]
pub struct ConfigCheckItem {
    /// What was checked (a key of the S3 file, a provider and its endpoint).
    pub target: String,
    /// `ok`, `warning` or `error`.
    pub level: String,
    pub message: String,
}

/// Result of the live check of a configuration file.
#[derive(Serialize, Debug, JsonSchema)]
pub struct ConfigCheckResponse {
    pub checks: Vec<ConfigCheckItem>,
}

/// Distinguishes an absent JSON field (`None`) from an explicit `null` (`Some(None)`).
fn double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Profile of the current user, as stored by the console.
#[derive(Serialize, Debug, Clone, PartialEq, JsonSchema)]
pub struct UserProfile {
    pub name: String,
    pub email: String,
    pub admin: bool,
    /// A `data:image/...;base64,...` URL.
    pub avatar: Option<String>,
    /// One of `en-US`, `zh-CN`, `fr-FR`, `de-DE`, `es-ES`, `pt-PT`, `it-IT`.
    pub language: Option<String>,
    /// 0 = member, 1 = system admin, 2 = tenant admin, 3 = external user.
    #[serde(default)]
    pub role: i32,
    #[serde(default)]
    pub team_guid: String,
    #[serde(default)]
    pub team_name: String,
    #[serde(default)]
    pub group_name: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

/// Body of `PUT /api/user/profile`. A missing field is left unchanged.
#[derive(Deserialize, Debug, JsonSchema)]
pub struct UserProfileUpdate {
    /// Absent: unchanged; `null` or `""`: remove the avatar.
    #[serde(default, deserialize_with = "double_option")]
    pub avatar: Option<Option<String>>,
    #[serde(default)]
    pub language: Option<String>,
}

/// Body of `PUT /api/user/password`.
#[derive(Deserialize, Debug, JsonSchema)]
pub struct ChangePasswordRequest {
    /// Required unless the account has no local password.
    #[serde(default)]
    pub current_password: Option<String>,
    pub new_password: String,
}

/// Answer of `GET /api/webclient`.
#[derive(Serialize, Debug, JsonSchema)]
pub struct WebClientResponse {
    pub url: Option<String>,
}

/// Body of the errors of the profile endpoints.
#[derive(Serialize, Debug, JsonSchema)]
pub struct ErrorBody {
    pub error: String,
}

/// Server-wide OAuth2 provisioning options (`GET/PUT /api/settings/oauth2-options`).
#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct Oauth2OptionsResponse {
    /// Whether new OAuth2 users are immediately enabled (`status = 1`) on first sign-in.
    pub auto_enable_new_users: bool,
    /// True when `OAUTH2_CREATE_USER` environment variable overrides the database setting.
    pub env_override: bool,
    /// Whether unbound OAuth2 logins automatically link to an existing unique active user with the same email.
    #[serde(default)]
    pub auto_link_by_email: bool,
}

#[derive(Deserialize, Debug, Clone, JsonSchema)]
pub struct Oauth2OptionsUpdate {
    pub auto_enable_new_users: bool,
    #[serde(default)]
    pub auto_link_by_email: Option<bool>,
}

#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct SessionSettingsResponse {
    pub lifetime_hours: i64,
    pub min_hours: i64,
    pub max_hours: i64,
}

#[derive(Deserialize, Debug, Clone, JsonSchema)]
pub struct SessionSettingsUpdate {
    pub lifetime_hours: i64,
}

/// One bound OAuth2 identity for a user.
#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct OauthIdentityItem {
    pub issuer: String,
    pub subject: String,
    pub created_at: String,
}

#[derive(Deserialize, Debug, Clone, JsonSchema)]
pub struct OauthIdentityUnlinkRequest {
    pub issuer: String,
    pub subject: String,
}

#[derive(Deserialize, Debug, Clone, JsonSchema)]
pub struct OauthIdentityLinkRequest {
    pub op: String,
}

/// 4-tier workspace role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[repr(i32)]
pub enum UserRole {
    Member = 0,
    SystemAdmin = 1,
    TenantAdmin = 2,
    External = 3,
}

impl UserRole {
    pub fn from_i64(value: i64) -> Option<Self> {
        match value {
            0 => Some(Self::Member),
            1 => Some(Self::SystemAdmin),
            2 => Some(Self::TenantAdmin),
            3 => Some(Self::External),
            _ => None,
        }
    }

    pub fn as_i32(self) -> i32 {
        self as i32
    }

    pub fn is_system_admin(self) -> bool {
        self == Self::SystemAdmin
    }

    pub fn is_tenant_admin(self) -> bool {
        self == Self::TenantAdmin
    }

    pub fn is_admin_or_tenant_admin(self) -> bool {
        matches!(self, Self::SystemAdmin | Self::TenantAdmin)
    }

    pub fn is_external(self) -> bool {
        self == Self::External
    }
}

/// Tenant (organization) DTO backed by the `team` table.
#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct TenantItem {
    pub guid: String,
    pub name: String,
    pub email: String,
    pub note: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    pub user_count: i64,
    pub device_count: i64,
    pub group_count: i64,
    pub is_default: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct TenantsResponse {
    pub total: u32,
    pub data: Vec<TenantItem>,
}

#[derive(Deserialize, Debug, Clone, JsonSchema)]
pub struct TenantCreateRequest {
    pub name: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Deserialize, Debug, Clone, JsonSchema)]
pub struct TenantUpdateRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
}

/// Explicit peer grant to a user (such as an external user) or shared address book.
#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct PeerGrantItem {
    pub id: String,
    pub peer_guid: String,
    pub user_guid: Option<String>,
    pub user_name: Option<String>,
    pub ab_guid: Option<String>,
    pub ab_name: Option<String>,
    pub created_at: i64,
}

#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct PeerGrantsResponse {
    pub data: Vec<PeerGrantItem>,
}

#[derive(Deserialize, Debug, Clone, JsonSchema)]
pub struct PeerGrantCreateRequest {
    #[serde(default)]
    pub user_guid: Option<String>,
    #[serde(default)]
    pub ab_guid: Option<String>,
}

#[derive(Deserialize, Debug, Clone, JsonSchema)]
pub struct PeerAssignTenantRequest {
    pub team_guid: Option<String>,
}

/// Programmatic API key metadata (never exposes secret or hash).
#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct ApiKeyItem {
    pub id: String,
    pub user_guid: String,
    pub user_name: String,
    pub team_guid: String,
    pub team_name: String,
    pub name: String,
    pub prefix: String,
    pub scopes: Vec<String>,
    pub expires_at: Option<i64>,
    pub last_used_at: Option<i64>,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    pub active: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct ApiKeysResponse {
    pub data: Vec<ApiKeyItem>,
    pub available_scopes: Vec<String>,
}

#[derive(Deserialize, Debug, Clone, JsonSchema)]
pub struct ApiKeyCreateRequest {
    pub name: String,
    pub scopes: Vec<String>,
    /// Optional expiration in Unix epoch seconds.
    #[serde(default)]
    pub expires_at: Option<i64>,
    /// Optional number of days until expiration (convenience alternative to `expires_at`).
    #[serde(default)]
    pub expires_in_days: Option<i64>,
    /// Admin-only: target user GUID to issue the key for.
    #[serde(default)]
    pub user_guid: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct ApiKeyCreateResponse {
    pub key: ApiKeyItem,
    /// Shown once at creation time; never stored in plaintext.
    pub secret: String,
}

/// Role-scoped dashboard analytics (`GET /api/dashboard/summary`).
#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct DashboardDeviceCounts {
    pub total: i64,
    pub online: i64,
    pub offline: i64,
}

#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct DashboardBucket {
    pub label: String,
    pub count: i64,
}

#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct DashboardConnectionDay {
    pub date: String,
    pub count: i64,
}

#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct DashboardCompliance {
    pub total: i64,
    pub enrolled: i64,
    pub applied: i64,
    pub pending: i64,
    pub revoked: i64,
    pub unenrolled: i64,
}

#[derive(Serialize, Deserialize, Debug, Clone, JsonSchema)]
pub struct DashboardSummary {
    pub as_of: i64,
    pub role: i32,
    pub team_guid: String,
    pub team_name: String,
    pub devices: DashboardDeviceCounts,
    pub users_total: i64,
    pub users_active: i64,
    pub groups_total: i64,
    pub tenants_total: i64,
    pub api_keys_active: i64,
    pub active_connections: i64,
    pub connections_14d_total: i64,
    pub os: Vec<DashboardBucket>,
    pub versions: Vec<DashboardBucket>,
    pub connections: Vec<DashboardConnectionDay>,
    pub compliance: Option<DashboardCompliance>,
}
