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
use crate::{tokens::Token, unwrap_or_return};
use rocket::{
    http::{hyper::header::AUTHORIZATION, Status},
    request::{FromRequest, Outcome, Request},
};

pub const API_KEY_PREFIX: &str = "tcdk_";
pub const API_KEY_LEN: usize = 48; // "tcdk_" (5) + 43-char unpadded base64url of 32 random bytes

#[derive(Debug, Clone)]
pub enum AuthCredential {
    Session(Token),
    ApiKey(String),
}

pub trait IntoToken {
    fn into_token(self) -> Token;
}

pub trait IntoCredential {
    fn into_credential(self) -> AuthCredential;
}

fn parse_credential(raw: &str) -> Option<AuthCredential> {
    let trimmed = raw.trim();
    if let Ok(token) = Token::from_str(trimmed) {
        return Some(AuthCredential::Session(token));
    }
    if trimmed.len() == API_KEY_LEN && trimmed.starts_with(API_KEY_PREFIX) {
        if Token::from_str(&trimmed[API_KEY_PREFIX.len()..]).is_ok() {
            return Some(AuthCredential::ApiKey(trimmed.to_string()));
        }
    }
    None
}

#[derive(Debug)]
pub struct BearerAuthToken {
    pub credential: AuthCredential,
}

impl IntoCredential for BearerAuthToken {
    fn into_credential(self) -> AuthCredential {
        self.credential
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for BearerAuthToken {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let auth_header = request.headers().get_one(AUTHORIZATION.as_str());
        let api_key_header = request.headers().get_one("x-api-key");

        let from_auth = match auth_header {
            Some(auth_string) => {
                let Some((bearer, token_str)) = auth_string.split_once(' ') else {
                    return Outcome::Forward(Status::Unauthorized);
                };
                if !bearer.eq_ignore_ascii_case("Bearer") {
                    return Outcome::Forward(Status::Unauthorized);
                }
                let trimmed = token_str.trim();
                let Some(cred) = parse_credential(trimmed) else {
                    return Outcome::Forward(Status::Unauthorized);
                };
                Some((trimmed.to_string(), cred))
            }
            None => None,
        };

        let from_x_api_key = match api_key_header {
            Some(raw) => {
                let trimmed = raw.trim();
                let Some(cred) = parse_credential(trimmed) else {
                    return Outcome::Forward(Status::Unauthorized);
                };
                Some((trimmed.to_string(), cred))
            }
            None => None,
        };

        let credential = match (from_auth, from_x_api_key) {
            (Some((a, cred)), Some((b, _))) => {
                if a != b {
                    return Outcome::Forward(Status::Unauthorized);
                }
                cred
            }
            (Some((_, cred)), None) | (None, Some((_, cred))) => cred,
            (None, None) => return Outcome::Forward(Status::Unauthorized),
        };

        Outcome::Success(Self { credential })
    }
}

#[derive(Debug)]
pub struct CookieAuthToken {
    pub token: Token,
}

impl IntoToken for CookieAuthToken {
    fn into_token(self) -> Token {
        self.token
    }
}

impl IntoCredential for CookieAuthToken {
    fn into_credential(self) -> AuthCredential {
        AuthCredential::Session(self.token)
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for CookieAuthToken {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let token = unwrap_or_return!(request
            .cookies()
            .get(AUTHORIZATION.as_str())
            .map(|cookie| cookie.value().trim())
            .and_then(|token_str| Token::from_str(token_str).ok())
            .ok_or(Outcome::Forward(Status::Unauthorized)));

        let cookie_auth = Self { token };

        Outcome::Success(cookie_auth)
    }
}

#[derive(Debug)]
pub struct MixedAuthToken {
    pub token: Token,
}

impl IntoToken for MixedAuthToken {
    fn into_token(self) -> Token {
        self.token
    }
}

impl IntoCredential for MixedAuthToken {
    fn into_credential(self) -> AuthCredential {
        AuthCredential::Session(self.token)
    }
}

#[rocket::async_trait]
impl<'r> FromRequest<'r> for MixedAuthToken {
    type Error = ();

    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let auth_string = request.headers().get_one(AUTHORIZATION.as_str());
        let token = request
            .cookies()
            .get(AUTHORIZATION.as_str())
            .map(|cookie| cookie.value().trim())
            .and_then(|token_str| Token::from_str(token_str).ok());

        if auth_string.is_some() {
            // Client sent token in Authorization header use it
            // Take care if an Authorization header is sent and if is malformed it will fail even if a good cookie is sent
            let auth_string = auth_string.unwrap();
            let (bearer, mut token_str) = unwrap_or_return!(auth_string
                .split_once(' ')
                .ok_or(Outcome::Forward(Status::Unauthorized)));

            if !bearer.eq_ignore_ascii_case("Bearer") {
                return Outcome::Forward(Status::Unauthorized);
            };

            token_str = token_str.trim();

            let token = unwrap_or_return!(
                Token::from_str(token_str).map_err(|_| Outcome::Forward(Status::Unauthorized))
            );

            let bearer = Self { token };
            return Outcome::Success(bearer);
        }

        if token.is_some() {
            // Client sent token in cookie use it
            let token = token.unwrap();
            let cookie_auth = Self { token };

            return Outcome::Success(cookie_auth);
        }

        Outcome::Forward(Status::Unauthorized)
    }
}
