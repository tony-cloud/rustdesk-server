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
use crate::{state::ApiState, UserId};
use rocket::{
    http::Status,
    outcome::try_outcome,
    request::{FromRequest, Outcome, Request},
    State,
};
use std::marker::PhantomData;
use utils::{unwrap_or_return, AuthCredential, BearerAuthToken, IntoCredential, Token, UserRole};

use rocket_okapi::okapi::openapi3::{
    Object, SecurityRequirement, SecurityScheme, SecuritySchemeData,
};

use rocket_okapi::request::RequestHeaderInput;

#[derive(Debug, Clone)]
pub struct AuthenticatedUserInfo {
    pub user_id: UserId,
    pub username: String,
    /// True only for System Admin (`role == 1`). Preserved for legacy wire compatibility.
    pub admin: bool,
    pub role: UserRole,
    pub team_id: Vec<u8>,
    pub group_id: Vec<u8>,
    pub access_token: Token,
    /// Present when authenticated via a programmatic `tcdk_...` API key instead of an interactive session.
    pub api_key_id: Option<Vec<u8>>,
    /// When `Some`, request is scoped to the listed API key scopes; when `None`, interactive session has full role rights.
    pub scopes: Option<Vec<String>>,
}

impl AuthenticatedUserInfo {
    pub fn is_system_admin(&self) -> bool {
        self.role.is_system_admin()
    }

    pub fn is_tenant_admin(&self) -> bool {
        self.role.is_tenant_admin()
    }

    pub fn is_admin_or_tenant_admin(&self) -> bool {
        self.role.is_admin_or_tenant_admin()
    }

    pub fn is_external(&self) -> bool {
        self.role.is_external()
    }

    pub fn is_interactive(&self) -> bool {
        self.api_key_id.is_none()
    }

    pub fn has_scope(&self, required: &str) -> bool {
        match &self.scopes {
            None => true,
            Some(scopes) => scopes.iter().any(|s| s == required),
        }
    }
}

#[derive(Debug)]
pub struct AuthenticatedUser<T> {
    pub info: AuthenticatedUserInfo,
    pub _ph: PhantomData<T>,
}

/// System administrator (`role == 1`).
#[derive(Debug)]
pub struct AuthenticatedAdmin<T> {
    pub info: AuthenticatedUserInfo,
    pub username: String,
    pub _ph: PhantomData<T>,
}

/// System administrator (`role == 1`) or Tenant administrator (`role == 2`).
#[derive(Debug)]
pub struct AuthenticatedTenantAdmin<T> {
    pub info: AuthenticatedUserInfo,
    pub username: String,
    pub _ph: PhantomData<T>,
}

#[rocket::async_trait]
impl<'r, T> FromRequest<'r> for AuthenticatedUser<T>
where
    T: FromRequest<'r, Error = ()> + IntoCredential + Send,
{
    type Error = T::Error;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let credential = try_outcome!(request.guard::<T>().await).into_credential();
        let state = try_outcome!(request.guard::<&State<ApiState>>().await);

        let info = match credential {
            AuthCredential::Session(token) => unwrap_or_return!(state
                .find_session(&token)
                .await
                .ok_or(Outcome::Forward(Status::Unauthorized))),
            AuthCredential::ApiKey(secret) => unwrap_or_return!(state
                .authenticate_api_key(&secret)
                .await
                .ok_or(Outcome::Forward(Status::Unauthorized))),
        };

        Outcome::Success(AuthenticatedUser {
            info,
            _ph: PhantomData,
        })
    }
}

#[rocket::async_trait]
impl<'r, T> FromRequest<'r> for AuthenticatedAdmin<T>
where
    T: FromRequest<'r, Error = ()> + IntoCredential + Send,
{
    type Error = T::Error;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let user = try_outcome!(request.guard::<AuthenticatedUser<T>>().await);
        if !user.info.admin {
            return Outcome::Forward(Status::Unauthorized);
        }
        Outcome::Success(AuthenticatedAdmin {
            username: user.info.username.clone(),
            info: user.info,
            _ph: PhantomData,
        })
    }
}

#[rocket::async_trait]
impl<'r, T> FromRequest<'r> for AuthenticatedTenantAdmin<T>
where
    T: FromRequest<'r, Error = ()> + IntoCredential + Send,
{
    type Error = T::Error;

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let user = try_outcome!(request.guard::<AuthenticatedUser<T>>().await);
        if !user.info.is_admin_or_tenant_admin() {
            return Outcome::Forward(Status::Unauthorized);
        }
        Outcome::Success(AuthenticatedTenantAdmin {
            username: user.info.username.clone(),
            info: user.info,
            _ph: PhantomData,
        })
    }
}

impl<'r> rocket_okapi::request::OpenApiFromRequest<'r> for AuthenticatedUser<BearerAuthToken> {
    fn from_request_input(
        _gen: &mut rocket_okapi::gen::OpenApiGenerator,
        _name: String,
        _required: bool,
    ) -> rocket_okapi::Result<rocket_okapi::request::RequestHeaderInput> {
        let security_scheme = SecurityScheme {
            description: Some(
                "Bearer session token or programmatic API key (`Authorization: Bearer tcdk_...` or `X-API-Key: tcdk_...`)."
                    .to_owned(),
            ),
            data: SecuritySchemeData::Http {
                scheme: "bearer".to_owned(),
                bearer_format: Some("Session token or tcdk_ API key".to_owned()),
            },
            extensions: Object::default(),
        };
        let mut security_req = SecurityRequirement::new();
        security_req.insert("authorization".to_owned(), Vec::new());
        Ok(RequestHeaderInput::Security(
            "authorization".to_owned(),
            security_scheme,
            security_req,
        ))
    }
}

impl<'r> rocket_okapi::request::OpenApiFromRequest<'r> for AuthenticatedAdmin<BearerAuthToken> {
    fn from_request_input(
        _gen: &mut rocket_okapi::gen::OpenApiGenerator,
        _name: String,
        _required: bool,
    ) -> rocket_okapi::Result<rocket_okapi::request::RequestHeaderInput> {
        let security_scheme = SecurityScheme {
            description: Some(
                "System administrator bearer token or API key.".to_owned(),
            ),
            data: SecuritySchemeData::Http {
                scheme: "bearer".to_owned(),
                bearer_format: Some("Session token or tcdk_ API key".to_owned()),
            },
            extensions: Object::default(),
        };
        let mut security_req = SecurityRequirement::new();
        security_req.insert("authorization_admin".to_owned(), Vec::new());
        Ok(RequestHeaderInput::Security(
            "authorization_admin".to_owned(),
            security_scheme,
            security_req,
        ))
    }
}

impl<'r> rocket_okapi::request::OpenApiFromRequest<'r>
    for AuthenticatedTenantAdmin<BearerAuthToken>
{
    fn from_request_input(
        _gen: &mut rocket_okapi::gen::OpenApiGenerator,
        _name: String,
        _required: bool,
    ) -> rocket_okapi::Result<rocket_okapi::request::RequestHeaderInput> {
        let security_scheme = SecurityScheme {
            description: Some(
                "System or Tenant administrator bearer token or API key.".to_owned(),
            ),
            data: SecuritySchemeData::Http {
                scheme: "bearer".to_owned(),
                bearer_format: Some("Session token or tcdk_ API key".to_owned()),
            },
            extensions: Object::default(),
        };
        let mut security_req = SecurityRequirement::new();
        security_req.insert("authorization_tenant_admin".to_owned(), Vec::new());
        Ok(RequestHeaderInput::Security(
            "authorization_tenant_admin".to_owned(),
            security_scheme,
            security_req,
        ))
    }
}
