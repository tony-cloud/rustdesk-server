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
use crate::{errors::Oauth2Error, Provider};
use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD};
use serde::Deserialize;
use std::{future::Future, pin::Pin};

pub struct OAuthResponse {
    pub issuer: String,
    pub subject: String,
    pub username: String,
    pub email: String,
}

pub trait OAuthProvider: Send + Sync {
    /// Get redirect url for the provider
    ///
    /// # Arguments
    /// * `callback_url` - The callback url
    /// * `state` - The state code
    ///
    /// # Returns  
    /// The redirect url
    fn get_redirect_url(&self, callback_url: &str, state: &str) -> String;
    fn exchange_code(
        &self,
        code: &str,
        callback_url: &str,
    ) -> Pin<Box<dyn Future<Output = Result<OAuthResponse, Oauth2Error>> + Send + Sync>>;

    /// Get the provider type
    fn get_provider_type(&self) -> Provider;
}

/// Extract identity claims from the ID token returned by the configured token endpoint.
pub fn decode_oauth_id_token(
    id_token: &str,
    token_endpoint: &str,
) -> Result<OAuthResponse, Oauth2Error> {
    #[derive(Deserialize)]
    struct Claims {
        iss: String,
        sub: String,
        #[serde(default)]
        name: String,
        #[serde(default)]
        preferred_username: String,
        #[serde(default, alias = "displayName")]
        display_name: String,
        #[serde(default)]
        email: String,
    }

    let encoded = id_token
        .split('.')
        .nth(1)
        .ok_or(Oauth2Error::DecodeIdTokenError)?;
    let claims = BASE64_URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| Oauth2Error::DecodeIdTokenError)?;
    let claims: Claims =
        serde_json::from_slice(&claims).map_err(|_| Oauth2Error::DecodeIdTokenError)?;
    let username = if !claims.name.trim().is_empty() {
        claims.name.trim().to_string()
    } else if !claims.preferred_username.trim().is_empty() {
        claims.preferred_username.trim().to_string()
    } else if !claims.display_name.trim().is_empty() {
        claims.display_name.trim().to_string()
    } else if !claims.email.trim().is_empty() {
        claims.email.trim().to_string()
    } else {
        return Err(Oauth2Error::DecodeIdTokenError);
    };
    if claims.iss.is_empty() || claims.sub.is_empty() {
        return Err(Oauth2Error::DecodeIdTokenError);
    }
    Ok(OAuthResponse {
        // A different configured endpoint cannot claim identities issued by this endpoint.
        issuer: format!("{token_endpoint}\n{}", claims.iss),
        subject: claims.sub,
        username,
        email: claims.email.trim().to_string(),
    })
}
