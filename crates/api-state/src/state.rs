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
use crate::database::DatabaseUserInfo;
use crate::types;
use crate::{
    bearer::AuthenticatedUserInfo, database::Database, password::UserPasswordInfo, UserId,
};
use std::{
    collections::HashMap,
    default::Default,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
    time::SystemTime,
};

use oauth2::ProviderConfig;

use tokio::sync::RwLock;
use utils::{
    AbPeer, AbRule, AbTag, AddUserRequest, AddressBook, CpuCount, Group, OidcState, Peer, Platform,
    Token, UpdateUserRequest, UserListResponse,
};

pub struct ApiState {
    last_maintenance_time: AtomicU64,
    address_books: RwLock<HashMap<UserId, AddressBookInfo>>,
    oidc_sessions: RwLock<HashMap<String, OidcState>>,
    pub(crate) db: Database,
    pub(crate) oauth2_providers: RwLock<Vec<ProviderConfig>>,
}

impl ApiState {
    /// True when the database answers a trivial query (readiness probe).
    pub async fn is_ready(&self) -> bool {
        self.db.ping().await
    }

    pub async fn close_database(&self) {
        self.db.pool.close().await;
    }

    /// Writes a consistent copy of the database to `path` (which must not exist).
    pub async fn backup_database_to(&self, path: &std::path::Path) -> Result<(), sqlx::Error> {
        self.db.backup_to(path).await
    }
}

#[derive(Debug, Clone)]
pub struct AddressBookInfo {
    modified: bool,
    pub address_book: AddressBook,
}

const MAINTENANCE_INTERVAL_IN_SECS: u64 = 60;
const OIDC_ATTEMPT_TTL_SECS: u64 = 600;

/// Result of polling `GET /api/oidc/auth-query`.
pub enum OidcPollOutcome {
    Pending,
    Ready {
        token: Token,
        username: String,
        email: String,
        info: DatabaseUserInfo,
    },
    Linked,
    Failed(String),
}

fn secs_from_epoch() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

impl ApiState {
    pub async fn new_with_db<P: AsRef<Path>>(db_filename: P) -> Self {
        let db = Database::open(db_filename).await;
        db.purge_old_sessions().await;
        Self {
            last_maintenance_time: AtomicU64::new(0),
            address_books: Default::default(),
            db,
            oidc_sessions: Default::default(),
            oauth2_providers: Default::default(),
        }
    }

    pub async fn maintenance_flush_address_books(&self) {
        let mut state_address_books = self.address_books.write().await;

        let mut values: Vec<(UserId, AddressBook)> = vec![];

        for (user_id, address_book_info) in state_address_books.iter_mut() {
            if !address_book_info.modified {
                continue;
            }
            let user_id_clone = user_id.clone();
            values.push((user_id_clone, address_book_info.address_book.clone()));
            address_book_info.modified = false;
        }

        if !values.is_empty() {
            log::debug!("Need to update_address_books");
            self.db.update_legacy_address_books(values).await;
        }
    }

    pub async fn maintenance(&self) {
        self.maintenance_flush_address_books().await;
        self.db.purge_old_sessions().await;
        self.purge_expired_oidc_sessions().await;
    }

    async fn purge_expired_oidc_sessions(&self) {
        let now = secs_from_epoch();
        let mut sessions = self.oidc_sessions.write().await;
        sessions.retain(|_, s| {
            s.created_at_epoch == 0
                || now.saturating_sub(s.created_at_epoch) <= OIDC_ATTEMPT_TTL_SECS
        });
    }

    pub async fn check_maintenance(&self) {
        log::debug!("check_maintenance...");

        let now = secs_from_epoch();
        let last_mt = self.last_maintenance_time.load(Ordering::Relaxed);

        if now >= (last_mt + MAINTENANCE_INTERVAL_IN_SECS) {
            self.last_maintenance_time.store(now, Ordering::Relaxed);
            log::debug!("check_maintenance NOW");
            self.maintenance().await;
        }
    }

    pub async fn user_login<'s>(
        &self,
        username: &String,
        password_info: UserPasswordInfo<'s>,
        admin_only: bool,
    ) -> Option<(utils::UserInfo, Token)> {
        let (conn, user_id, email, db_user_info) =
            match self.db.find_user_by_name(username.as_str()).await {
                (conn, Some((user_id, email, db_user_info))) => {
                    (conn, user_id, email, db_user_info)
                }
                _ => return None,
            };
        if !db_user_info.active {
            return None;
        }

        if admin_only {
            if !db_user_info.admin {
                return None;
            }
        }

        let (conn, db_password_info) = match self
            .db
            .get_user_hashed_password(conn, user_id.clone())
            .await
        {
            (conn, Some(db_password_info)) => (conn, db_password_info),
            _ => return None,
        };

        if !password_info.check(&db_password_info) {
            return None;
        }

        drop(conn);

        let access_token = self
            .get_access_token(
                &user_id,
                db_user_info.admin,
                Some(&db_password_info.password),
            )
            .await?;

        Some((
            utils::UserInfo {
                name: username.to_string(),
                email,
                admin: db_user_info.admin,
                ..Default::default()
            },
            access_token,
        ))
    }

    async fn get_access_token(
        &self,
        user_id: &UserId,
        is_admin: bool,
        password_hash: Option<&str>,
    ) -> Option<Token> {
        let token = Token::new_random();
        self.db
            .save_session(&token, user_id, is_admin, password_hash)
            .await?;
        Some(token)
    }

    pub async fn find_session(&self, access_token: &Token) -> Option<AuthenticatedUserInfo> {
        let (user_id, username, role_raw, team_id, group_id) =
            self.db.find_session_user(access_token).await?;
        let role = utils::UserRole::from_i64(role_raw)?;
        Some(AuthenticatedUserInfo {
            user_id,
            username,
            admin: role.is_system_admin(),
            role,
            team_id,
            group_id,
            access_token: *access_token,
            api_key_id: None,
            scopes: None,
        })
    }

    pub async fn add_user_scoped(
        &self,
        name: String,
        password: String,
        email: String,
        role: i32,
        group_name: String,
        team_guid: Vec<u8>,
    ) -> Result<(), String> {
        self.db
            .add_user_scoped(name, password, email, role, group_name, team_guid)
            .await
    }

    pub async fn get_user_address_book(&self, user_id: UserId) -> Option<AddressBook> {
        let state_address_books = self.address_books.read().await;

        let opt_ab = state_address_books
            .get(&user_id)
            .map(|abi| abi.address_book.clone());

        if opt_ab.is_some() {
            return opt_ab;
        }

        drop(state_address_books);

        let ab = self.db.get_legacy_address_book(user_id.clone()).await?;
        let abi = AddressBookInfo {
            modified: false,
            address_book: ab.clone(),
        };

        let mut state_address_books = self.address_books.write().await;
        state_address_books.insert(user_id, abi.clone());

        Some(ab)
    }

    pub async fn set_user_address_book(
        &self,
        user_id: UserId,
        address_book: AddressBook,
    ) -> Option<()> {
        log::debug!("set_user_ab()");
        let mut state_address_books = self.address_books.write().await;

        if let Some(abi) = state_address_books.get_mut(&user_id) {
            if abi.address_book != address_book {
                abi.modified = true;
                abi.address_book = address_book;
            };
        } else {
            let abi = AddressBookInfo {
                modified: false,
                address_book,
            };
            state_address_books.insert(user_id, abi);
        }
        // log::debug!("set_user_ab() 2");

        // let _ = self.db.update_ab( user_id, &abi.ab ).await;

        log::debug!("ab done!");
        Some(())
    }

    pub async fn user_logout(&self, user: &AuthenticatedUserInfo) -> Option<()> {
        self.db.delete_session(&user.access_token).await
    }

    pub async fn user_logout_all(&self, user: &AuthenticatedUserInfo) -> Option<()> {
        self.db.delete_user_sessions(&user.user_id).await
    }

    pub async fn get_current_user_name(&self, user: &AuthenticatedUserInfo) -> Option<String> {
        self.find_session(&user.access_token)
            .await
            .map(|info| info.username)
    }

    pub async fn is_current_user_admin(&self, user: &AuthenticatedUserInfo) -> Option<bool> {
        self.find_session(&user.access_token)
            .await
            .map(|info| info.admin)
    }

    pub async fn ui_get_all_users(&self) -> Option<Vec<types::UserInfo>> {
        self.db.ui_get_all_users().await
    }

    pub async fn ui_update_user_password(
        &self,
        username: String,
        old_password: String,
        new_password: String,
    ) -> Option<()> {
        self.db
            .update_user_password(username, old_password, new_password)
            .await
    }

    pub async fn ui_reset_user_password(
        &self,
        username: String,
        new_password: String,
    ) -> Option<()> {
        self.db.reset_user_password(username, new_password).await
    }

    pub async fn ui_create_user(
        &self,
        username: String,
        password: String,
        admin: bool,
    ) -> Option<UserId> {
        self.db.create_user(username, password, admin).await
    }

    pub async fn user_delete(&self, user_id: &str) -> Option<()> {
        self.db.delete_user(user_id).await
    }

    pub async fn ui_get_user_info(&self, username: String) -> Option<types::UserInfo> {
        let res = self.db.ui_get_user_info(username).await;
        res
    }

    pub async fn update_systeminfo(&self, systeminfo: utils::SystemInfo) -> Option<()> {
        // must be written in the database immediately because peer is mainly used by hbbs
        self.db.update_systeminfo(systeminfo).await
    }

    pub async fn update_heartbeat(&self, heartbeat: utils::HeartbeatRequest) -> Option<()> {
        self.db.update_heartbeat(heartbeat).await
    }

    pub async fn get_oauth2_config(&self, config_file: &str) -> Option<Vec<ProviderConfig>> {
        let mut oauth2_providers = self.oauth2_providers.write().await;

        if oauth2_providers.is_empty() {
            log::debug!("get providers from {}", config_file);
            let config = oauth2::get_providers_config_from_file(config_file);
            if config.len() == 0 {
                return None;
            }
            for c in config.clone() {
                oauth2_providers.push(c);
            }
        }
        Some(oauth2_providers.clone())
    }

    pub async fn insert_oidc_session(
        &self,
        uuid_code: String,
        mut oidc_state: OidcState,
    ) -> Option<OidcState> {
        let now = secs_from_epoch();
        if oidc_state.created_at_epoch == 0 {
            oidc_state.created_at_epoch = now;
        }
        let mut oidc_sessions = self.oidc_sessions.write().await;
        oidc_sessions.retain(|_, s| {
            s.created_at_epoch == 0
                || now.saturating_sub(s.created_at_epoch) <= OIDC_ATTEMPT_TTL_SECS
        });
        let old_value = oidc_sessions.insert(uuid_code, oidc_state.clone());
        if old_value.is_none() {
            return Some(oidc_state);
        }
        None
    }

    pub async fn get_oidc_session(&self, uuid_code: String) -> Option<OidcState> {
        let oidc_sessions = self.oidc_sessions.read().await;
        oidc_sessions.get(&uuid_code).map(|s| s.clone())
    }

    /// Whether the OIDC session `uuid_code` was started by the web console in redirect mode.
    pub async fn oidc_session_is_console(&self, uuid_code: &str) -> bool {
        self.oidc_sessions
            .read()
            .await
            .get(uuid_code)
            .map(|session| session.console)
            .unwrap_or(false)
    }

    /// Record a terminal provider error from `/api/oidc/callback?error=...&state=...`.
    pub async fn oidc_session_record_error(&self, uuid_code: &str, message: String) {
        let mut sessions = self.oidc_sessions.write().await;
        if let Some(session) = sessions.get_mut(uuid_code) {
            if session.identity.is_none() && session.error.is_none() {
                session.error = Some(message);
                session.exchange_claimed = true;
            }
        }
    }

    /// Exchange authorization code with the OAuth2 provider and validate/provision the account.
    /// Returns `Ok(())` on success or `Err(user_facing_reason)` on failure.
    pub async fn oidc_session_exchange_code(
        &self,
        authorization_code: String,
        uuid_code: String,
    ) -> Result<(), String> {
        let (provider, callback_url, link_target_user) = {
            let mut sessions = self.oidc_sessions.write().await;
            let Some(session) = sessions.get_mut(&uuid_code) else {
                return Err("Sign-in session expired or not found.".to_string());
            };
            if let Some(err) = &session.error {
                return Err(err.clone());
            }
            if session.identity.is_some() {
                return Ok(());
            }
            if session.exchange_claimed {
                return Err("Sign-in callback is already being processed.".to_string());
            }
            let Some(provider) = session.provider.clone() else {
                let msg = "OAuth2 provider state is missing.".to_string();
                session.error = Some(msg.clone());
                return Err(msg);
            };
            let Some(callback_url) = session.callback_url.clone() else {
                let msg = "OAuth2 callback URL is missing.".to_string();
                session.error = Some(msg.clone());
                return Err(msg);
            };
            session.exchange_claimed = true;
            (provider, callback_url, session.link_target_user.clone())
        };

        // Release lock before network I/O.
        let identity = match provider
            .exchange_code(&authorization_code, &callback_url)
            .await
        {
            Ok(identity) => identity,
            Err(err) => {
                log::error!(
                    "OAuth2 code exchange failed for session '{}': {:?}",
                    uuid_code,
                    err
                );
                let msg = "OAuth2 provider sign-in failed while exchanging the authorization code."
                    .to_string();
                if let Some(session) = self.oidc_sessions.write().await.get_mut(&uuid_code) {
                    session.error = Some(msg.clone());
                }
                return Err(msg);
            }
        };

        if let Some(target_user) = link_target_user {
            if let Err(reason) = self.db.link_oauth2_identity(&target_user, &identity).await {
                log::warn!(
                    "OAuth2 account link failed for session '{}': {}",
                    uuid_code,
                    reason
                );
                if let Some(session) = self.oidc_sessions.write().await.get_mut(&uuid_code) {
                    session.error = Some(reason.clone());
                }
                return Err(reason);
            }
            if let Some(session) = self.oidc_sessions.write().await.get_mut(&uuid_code) {
                session.identity = Some(std::sync::Arc::new(identity));
            }
            return Ok(());
        }

        // Resolve/provision account right away so callback and poller share the exact outcome.
        if let Err(reason) = self.db.resolve_oauth2_user(&identity).await {
            log::warn!(
                "OAuth2 account resolution failed for session '{}': {}",
                uuid_code,
                reason
            );
            if let Some(session) = self.oidc_sessions.write().await.get_mut(&uuid_code) {
                session.error = Some(reason.clone());
            }
            return Err(reason);
        }

        if let Some(session) = self.oidc_sessions.write().await.get_mut(&uuid_code) {
            session.identity = Some(std::sync::Arc::new(identity));
            Ok(())
        } else {
            Err("Sign-in session expired before completion.".to_string())
        }
    }

    pub async fn oidc_check_session(&self, code: &str, id: &str, uuid: &str) -> OidcPollOutcome {
        let now = secs_from_epoch();
        let (identity, link_mode) = {
            let mut sessions = self.oidc_sessions.write().await;
            let Some(session) = sessions.get(code) else {
                return OidcPollOutcome::Failed(
                    "Sign-in session expired or not found.".to_string(),
                );
            };
            if session.created_at_epoch > 0
                && now.saturating_sub(session.created_at_epoch) > OIDC_ATTEMPT_TTL_SECS
            {
                sessions.remove(code);
                return OidcPollOutcome::Failed("Sign-in session expired.".to_string());
            }
            if session.id != id || session.uuid != uuid {
                return OidcPollOutcome::Failed(
                    "Sign-in session does not match this client.".to_string(),
                );
            }
            if let Some(err) = &session.error {
                return OidcPollOutcome::Failed(err.clone());
            }
            let Some(identity) = session.identity.clone() else {
                return OidcPollOutcome::Pending;
            };
            let link_mode = session.link_target_user.is_some();
            // Consume successful attempt atomically so concurrent polls cannot mint two tokens.
            sessions.remove(code);
            (identity, link_mode)
        };

        if link_mode {
            return OidcPollOutcome::Linked;
        }

        let (user_id, username, email, info) = match self.db.resolve_oauth2_user(&identity).await {
            Ok(resolved) => resolved,
            Err(reason) => return OidcPollOutcome::Failed(reason),
        };
        if !info.active {
            return OidcPollOutcome::Failed(
                "Your account is disabled or pending administrator approval.".to_string(),
            );
        }
        let Some(token) = self.get_access_token(&user_id, info.admin, None).await else {
            log::error!(
                "Failed to persist OAuth2 API session for user '{}'",
                username
            );
            return OidcPollOutcome::Failed(
                "Failed to create session for your account. Please try again.".to_string(),
            );
        };
        OidcPollOutcome::Ready {
            token,
            username,
            email,
            info,
        }
    }

    pub async fn oidc_check_link_session(&self, code: &str, user_id: &UserId) -> OidcPollOutcome {
        let now = secs_from_epoch();
        let mut sessions = self.oidc_sessions.write().await;
        let Some(session) = sessions.get(code) else {
            return OidcPollOutcome::Failed("Sign-in session expired or not found.".to_string());
        };
        if session.created_at_epoch > 0
            && now.saturating_sub(session.created_at_epoch) > OIDC_ATTEMPT_TTL_SECS
        {
            sessions.remove(code);
            return OidcPollOutcome::Failed("Sign-in session expired.".to_string());
        }
        if session.link_target_user.as_ref() != Some(user_id) {
            return OidcPollOutcome::Failed(
                "Sign-in session does not match this user.".to_string(),
            );
        }
        if let Some(err) = &session.error {
            let msg = err.clone();
            sessions.remove(code);
            return OidcPollOutcome::Failed(msg);
        }
        if session.identity.is_some() {
            sessions.remove(code);
            return OidcPollOutcome::Linked;
        }
        OidcPollOutcome::Pending
    }

    pub const MIN_SESSION_LIFETIME_HOURS: i64 = Database::MIN_SESSION_LIFETIME_HOURS;
    pub const MAX_SESSION_LIFETIME_HOURS: i64 = Database::MAX_SESSION_LIFETIME_HOURS;

    pub async fn session_lifetime_hours(&self) -> i64 {
        self.db.session_lifetime_hours().await
    }

    pub async fn set_session_lifetime_hours(&self, hours: i64) -> Result<i64, String> {
        self.db.set_session_lifetime_hours(hours).await
    }

    pub async fn oauth2_auto_enable_config(&self) -> Result<(bool, bool), String> {
        self.db.oauth2_auto_enable_config().await
    }

    pub async fn set_oauth2_auto_enable(&self, enabled: bool) -> Result<(), sqlx::Error> {
        self.db.set_oauth2_auto_enable(enabled).await
    }

    pub async fn oauth2_auto_link_by_email(&self) -> bool {
        self.db.oauth2_auto_link_by_email().await
    }

    pub async fn set_oauth2_auto_link_by_email(&self, enabled: bool) -> Result<(), sqlx::Error> {
        self.db.set_oauth2_auto_link_by_email(enabled).await
    }

    pub async fn list_oauth_identities(
        &self,
        user_id: &UserId,
    ) -> Result<Vec<utils::OauthIdentityItem>, sqlx::Error> {
        self.db.list_oauth_identities(user_id).await
    }

    pub async fn unlink_oauth_identity(
        &self,
        user_id: &UserId,
        issuer: &str,
        subject: &str,
        allow_last_method: bool,
    ) -> Result<(), String> {
        self.db
            .unlink_oauth_identity(user_id, issuer, subject, allow_last_method)
            .await
    }

    /// Get the users's personal address book guid
    pub async fn get_ab_personal_guid(&self, user_id: UserId) -> Option<String> {
        self.db.get_ab_personal_guid(user_id).await
    }

    /// Add a peer to an address book
    pub async fn add_ab_peer(&self, ab: &str, ab_peer: AbPeer) -> Option<()> {
        self.db.add_peer_to_ab(ab, ab_peer).await
    }

    /// Get all peers from an address book
    pub async fn get_ab_peers(&self, ab: &str) -> Option<Vec<AbPeer>> {
        self.db.get_peers_from_ab(ab).await
    }

    /// Delete a peer in an address book
    pub async fn delete_ab_peer(&self, ab: &str, peers_to_delete: Vec<String>) -> Option<()> {
        for peer in peers_to_delete {
            self.db.delete_peer_from_ab(ab, peer.as_str()).await;
        }
        Some(())
    }

    /// Get a peer from an address book
    pub async fn get_ab_peer(&self, ab: &str, peer: &str) -> Option<AbPeer> {
        self.db.get_ab_peer(ab, peer).await
    }

    /// Add a tag to an address book
    pub async fn add_ab_tag(&self, ab: &str, tag: AbTag) -> Option<()> {
        self.db.add_tag_to_ab(ab, tag).await
    }

    /// Get all tags from an address book
    pub async fn get_ab_tags(&self, ab: &str) -> Option<Vec<AbTag>> {
        self.db.get_ab_tags(ab).await
    }

    /// Get a tag from an address book
    pub async fn get_ab_tag(&self, ab: &str, tag: &str) -> Option<AbTag> {
        let ab_tag = self.db.get_ab_tag(ab, tag).await;
        if ab_tag.is_none() {
            return None;
        }
        let ab_tag = ab_tag.unwrap();
        Some(ab_tag)
    }

    /// Rename a tag in an address book
    pub async fn rename_ab_tag(&self, ab: &str, old_name: &str, tag: AbTag) -> Option<()> {
        self.db.rename_ab_tag(ab, old_name, tag).await
    }

    /// Delete some tags from an address book
    pub async fn delete_ab_tags(&self, ab: &str, tags_to_delete: Vec<String>) -> Option<()> {
        for tag in tags_to_delete {
            self.db.delete_tag_from_ab(ab, tag.as_str()).await;
        }
        Some(())
    }

    /// Add a user
    /// This function is used to add a user to the database
    pub async fn add_user(&self, user_parameters: AddUserRequest) -> Option<()> {
        self.db
            .add_user(
                user_parameters.name,
                user_parameters.password,
                user_parameters.email,
                user_parameters.is_admin,
                user_parameters.group_name,
            )
            .await
    }

    /// Change user status
    pub async fn user_change_status(&self, user: &str, disable: bool) -> Option<()> {
        self.db.user_change_status(user, disable as u32).await
    }

    /// Get all users
    pub async fn get_all_users(
        &self,
        name: Option<&str>,
        email: Option<&str>,
        current: u32,
        page_size: u32,
    ) -> Option<Vec<UserListResponse>> {
        self.db.get_all_users(name, email, current, page_size).await
    }

    /// Update a user
    pub async fn user_update(
        &self,
        user_id: UserId,
        user_parameters: UpdateUserRequest,
    ) -> Option<()> {
        self.db.user_update(user_id, user_parameters).await
    }

    /// Get all peers
    pub async fn get_all_peers(&self) -> Option<Vec<Peer>> {
        self.db.get_all_peers().await
    }

    /// What a user may do with an address book: 0 nothing, 1 read, 2 read and write, 3 everything.
    /// An administrator may do everything.
    pub async fn ab_access(&self, user: &AuthenticatedUserInfo, ab: &str) -> u32 {
        if self.is_current_user_admin(user).await.unwrap_or(false) {
            return 3;
        }
        self.db.get_ab_access(&user.user_id, ab).await
    }

    /// The names of the groups a user may see and reach (its own, and those its group may connect to);
    /// `None` for an administrator, who sees everything.
    pub async fn accessible_group_names(
        &self,
        user: &AuthenticatedUserInfo,
    ) -> Option<Vec<String>> {
        if self.is_current_user_admin(user).await.unwrap_or(false) {
            return None;
        }
        Some(self.db.get_accessible_group_names(&user.user_id).await)
    }

    /// The peers a user may see: all of them for an administrator; otherwise the devices of the users of the
    /// groups it may reach, and its own.
    pub async fn get_visible_peers(&self, user: &AuthenticatedUserInfo) -> Option<Vec<Peer>> {
        if self.is_current_user_admin(user).await.unwrap_or(false) {
            return self.db.get_all_peers().await;
        }
        let groups = self.db.get_accessible_groups(&user.user_id).await;
        self.db.get_peers_of_groups(&user.user_id, &groups).await
    }

    /// Records that a user logged in on a device: the device is then theirs.
    #[cfg(test)]
    pub async fn record_device_login(&self, username: &str, device_id: &str) {
        self.db.set_peer_owner(username, device_id).await
    }

    pub async fn record_login_host(
        &self,
        token: &Token,
        id: &str,
        uuid: &str,
    ) -> Result<(), sqlx::Error> {
        use base64::prelude::{Engine as _, BASE64_STANDARD};
        use sqlx::types::Json;

        let Ok(uuid) = BASE64_STANDARD.decode(uuid) else {
            return Ok(());
        };
        if id.is_empty() || uuid.is_empty() {
            return Ok(());
        }
        let token_hash = Database::token_hash(token);
        let lifetime = self.db.session_lifetime_hours().await;
        let mut tx = self.db.pool.begin().await?;
        let host: Option<(Vec<u8>, UserId, Json<utils::PeerInfo>)> = sqlx::query_as(
            "UPDATE peer SET user = u.guid, team_guid = COALESCE(peer.team_guid, u.team)
             FROM api_session s JOIN user u ON u.guid = s.user AND u.status = 1
             WHERE s.token_hash = ?
               AND COALESCE(s.last_active_at, s.created_at) > datetime('now', printf('-%d hours', ?))
               AND peer.id = ? COLLATE BINARY AND peer.uuid = ? AND peer.status = 1
             RETURNING guid, user, info",
        )
        .bind(&token_hash)
        .bind(lifetime)
        .bind(id)
        .bind(&uuid)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((peer, owner, Json(info))) = host else {
            // RegisterPk requires at least six bytes. The web client uses "web".
            if id.len() < 6
                || !id
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
            {
                return tx.rollback().await;
            }
            // Keep the write lock until the registration trigger can see this login.
            sqlx::query(
                "INSERT INTO pending_login_host (token_hash, id, uuid)
                 SELECT s.token_hash, ?1, ?2
                 FROM api_session s JOIN user u ON u.guid = s.user AND u.status = 1
                 WHERE s.token_hash = ?3
                   AND COALESCE(s.last_active_at, s.created_at) > datetime('now', printf('-%d hours', ?4))
                   AND NOT EXISTS (SELECT 1 FROM peer WHERE id = ?1 COLLATE BINARY)
                 ON CONFLICT DO NOTHING",
            )
            .bind(id)
            .bind(uuid)
            .bind(token_hash)
            .bind(lifetime)
            .execute(&mut *tx)
            .await?;
            return tx.commit().await;
        };
        let platform = match crate::dashboard::normalize_os_label(info.os.as_deref()) {
            "macOS" => "Mac OS",
            "Unreported" | "Other" => "",
            label => label,
        };
        let entry = serde_json::json!({
            "id": id, "hostname": info.hostname, "username": info.username, "platform": platform,
        });
        // A saved entry may already have a custom name or a pinned key.
        sqlx::query(
            "INSERT INTO ab_peer (guid, ab, peer, id, note, info)
             SELECT ?, a.guid, p.guid, p.id, '', ?
             FROM peer p JOIN ab a ON a.owner = p.user AND a.personal = 1
             WHERE p.guid = ? AND p.user = ?
             ON CONFLICT DO NOTHING",
        )
        .bind(uuid::Uuid::new_v4().as_bytes().as_slice())
        .bind(Json(entry))
        .bind(peer)
        .bind(owner)
        .execute(&mut *tx)
        .await?;
        tx.commit().await
    }

    /// Sets the groups a group may connect to and the groups that may connect to it (uuids or names).
    pub async fn set_group_access(
        &self,
        group: &str,
        outgoing: &[String],
        incoming: &[String],
    ) -> Option<()> {
        let guid = self.db.resolve_group(group).await?;
        self.db.set_group_access(&guid, outgoing, incoming).await
    }

    /// Get groups
    pub async fn get_groups(&self, offset: u32, page_size: u32) -> Option<Vec<Group>> {
        self.db.get_groups(offset, page_size).await
    }

    /// Get shared address books
    pub async fn get_shared_address_books(&self, user_id: UserId) -> Option<Vec<AddressBook>> {
        self.db.get_shared_address_books(user_id).await
    }

    pub async fn get_ab_rules(&self, offset: u32, page_size: u32, ab: &str) -> Option<Vec<AbRule>> {
        self.db.get_ab_rules(offset, page_size, ab).await
    }

    pub async fn delete_ab_rule(&self, rule: &str) -> Option<()> {
        self.db.delete_ab_rule(rule).await
    }

    pub async fn add_ab_rule(&self, rule: AbRule) -> Option<()> {
        self.db.add_ab_rule(rule).await
    }

    pub async fn get_peers_count(&self, platform: Platform) -> u32 {
        self.db.get_peers_count(platform).await
    }

    pub async fn get_cpus_count(&self) -> Vec<CpuCount> {
        self.db.get_cpus_count().await
    }

    pub async fn create_group(&self, name: &str, team: &str, note: &str) -> Option<()> {
        self.db.create_group(name, team, note).await
    }

    pub async fn update_group(&self, guid: &str, name: &str, team: &str, note: &str) -> Option<()> {
        self.db.update_group(guid, name, team, note).await
    }

    pub async fn get_group(&self, guid: &str) -> Option<Group> {
        self.db.get_group(guid).await
    }

    pub async fn delete_group(&self, guid: &str) -> Option<()> {
        self.db.delete_group(guid).await
    }

    /// Add a shared address book given its name and its owner
    /// It returns the guid of the shared address book
    ///
    /// # Arguments
    ///
    /// - `name` - The name of the shared address book
    ///
    /// - `owner` - The owner of the shared address book
    ///
    /// # Returns
    ///
    /// - `Option<String>` - The guid of the shared address book
    pub async fn add_shared_address_book(&self, name: &str, owner: &str) -> Option<String> {
        self.db.add_shared_address_book(name, owner).await
    }

    pub async fn delete_shared_address_book(&self, guid: &str) -> Option<()> {
        self.db.delete_shared_address_book(guid).await
    }

    pub async fn delete_shared_address_books(&self, shareds: Vec<String>) -> Option<()> {
        for shared in shareds {
            self.db.delete_shared_address_book(shared.as_str()).await;
        }
        Some(())
    }
    pub async fn update_shared_address_book(&self, guid: &str, name: &str) -> Option<()> {
        self.db.update_shared_address_book(guid, name).await
    }
}

#[cfg(test)]
mod session_tests {
    use super::*;
    use crate::password::UserPasswordInfo;

    fn temp_db(name: &str) -> std::path::PathBuf {
        let p =
            std::env::temp_dir().join(format!("sessions-{}-{}.sqlite3", name, std::process::id()));
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{}", p.display(), ext));
        }
        p
    }

    async fn state_with_user(path: &std::path::Path) -> ApiState {
        let state = ApiState::new_with_db(path).await;
        state
            .add_user(AddUserRequest {
                name: "alice".into(),
                password: "pw-alice".into(),
                confirm_password: "pw-alice".into(),
                email: "a@example.org".into(),
                is_admin: false,
                group_name: "Default".into(),
                role: None,
                team_guid: None,
            })
            .await;
        state
    }

    /// The session of a login is still valid after the server restarted, until the logout.
    #[tokio::test]
    async fn a_session_survives_a_restart_until_logout() {
        let path = temp_db("restart");
        let state = state_with_user(&path).await;
        let (_, token) = state
            .user_login(
                &"alice".to_string(),
                UserPasswordInfo::from_password("pw-alice"),
                false,
            )
            .await
            .expect("login");
        drop(state);

        // a new process: nothing in memory
        let state = ApiState::new_with_db(&path).await;
        let who = state
            .find_session(&token)
            .await
            .expect("session restored after the restart");
        assert_eq!(
            state.get_current_user_name(&who).await.as_deref(),
            Some("alice")
        );

        assert!(state.user_logout(&who).await.is_some());
        assert!(state.find_session(&token).await.is_none());
        drop(state);
        let state = ApiState::new_with_db(&path).await;
        assert!(
            state.find_session(&token).await.is_none(),
            "a logged out session is not restored"
        );
    }

    async fn login(state: &ApiState, password: &str) -> Token {
        state
            .user_login(
                &"alice".to_string(),
                UserPasswordInfo::from_password(password),
                false,
            )
            .await
            .expect("login")
            .1
    }

    async fn login_before_registration(state: &ApiState, id: &str) -> AuthenticatedUserInfo {
        let token = login(state, "pw-alice").await;
        state
            .record_login_host(&token, id, "aG9zdA==")
            .await
            .unwrap();
        state.find_session(&token).await.unwrap()
    }

    #[tokio::test]
    async fn login_host_registration_claims_once_across_connections() {
        let path = temp_db("registration");
        let state = state_with_user(&path).await;
        let hbbs = sqlx::SqlitePool::connect(&format!("sqlite://{}", path.display()))
            .await
            .unwrap();
        let user = login_before_registration(&state, "123456789").await;
        login_before_registration(&state, "123456789").await;
        login_before_registration(&state, "Office-PC").await;
        sqlx::raw_sql(
            "INSERT INTO peer (guid, id, uuid, pk, user) VALUES
                (randomblob(16), '123456789', CAST('host' AS BLOB), randomblob(32), NULL),
                (randomblob(16), 'Office-PC', CAST('host' AS BLOB), randomblob(32), X'11');",
        )
        .execute(&hbbs)
        .await
        .unwrap();
        let owners: Vec<Vec<u8>> = sqlx::query_scalar("SELECT user FROM peer ORDER BY id")
            .fetch_all(&hbbs)
            .await
            .unwrap();
        assert_eq!(owners, [user.user_id.clone(), vec![0x11]]);
        let book = state.get_ab_personal_guid(user.user_id).await.unwrap();
        let peers = state.get_ab_peers(&book).await.unwrap();
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].id, "123456789");
        state
            .delete_ab_peer(&book, vec!["123456789".into()])
            .await
            .unwrap();
        sqlx::raw_sql(
            "DELETE FROM peer WHERE id = '123456789';
             INSERT INTO peer (guid, id, uuid, pk)
             VALUES (randomblob(16), '123456789', CAST('host' AS BLOB), randomblob(32));",
        )
        .execute(&hbbs)
        .await
        .unwrap();
        assert!(state.get_ab_peers(&book).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn login_host_registration_rejects_stale_and_ambiguous_claims() {
        let state = state_with_user(&temp_db("denied-registration")).await;
        state.set_session_lifetime_hours(2).await.unwrap();
        let user = login_before_registration(&state, "logout").await;
        state.user_logout(&user).await.unwrap();
        let book = state.get_ab_personal_guid(user.user_id).await.unwrap();
        login_before_registration(&state, "expired").await;
        sqlx::query("UPDATE api_session SET last_active_at = datetime('now', '-3 hours')")
            .execute(&state.db.pool)
            .await
            .unwrap();
        for id in ["removed", "mismatch", "disputed"] {
            login_before_registration(&state, id).await;
        }
        let saved = AbPeer {
            id: "removed".into(),
            ..Default::default()
        };
        state.add_ab_peer(&book, saved).await.unwrap();
        state
            .delete_ab_peer(&book, vec!["removed".into()])
            .await
            .unwrap();
        state
            .add_user_scoped(
                "bob".into(),
                "pw-bob".into(),
                String::new(),
                0,
                "Default".into(),
                crate::DEFAULT_TEAM_GUID_BYTES.to_vec(),
            )
            .await
            .unwrap();
        let (_, bob) = state
            .user_login(
                &"bob".into(),
                UserPasswordInfo::from_password("pw-bob"),
                false,
            )
            .await
            .unwrap();
        state
            .record_login_host(&bob, "disputed", "aG9zdA==")
            .await
            .unwrap();

        sqlx::raw_sql(
            "INSERT INTO peer (guid, id, uuid, pk)
             VALUES (randomblob(16), 'mismatch', X'00', randomblob(32));
             DELETE FROM peer WHERE id = 'mismatch';
             INSERT INTO peer (guid, id, uuid, pk)
             SELECT randomblob(16), column1, CAST('host' AS BLOB), randomblob(32)
             FROM (VALUES ('logout'), ('expired'), ('removed'), ('mismatch'), ('disputed'));",
        )
        .execute(&state.db.pool)
        .await
        .unwrap();
        let owners: i64 = sqlx::query_scalar("SELECT COUNT(user) FROM peer")
            .fetch_one(&state.db.pool)
            .await
            .unwrap();
        assert_eq!(owners, 0);
        assert!(state.get_ab_peers(&book).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn sessions_expire_without_a_restart() {
        let path = temp_db("expiry");
        let state = state_with_user(&path).await;
        let token = login(&state, "pw-alice").await;
        assert!(state.find_session(&token).await.is_some());
        // Active session with old created_at but recent last_active_at stays valid.
        sqlx::query(
            "UPDATE api_session
             SET created_at = datetime('now', '-91 days'),
                 last_active_at = datetime('now', '-10 minutes')",
        )
        .execute(&state.db.pool)
        .await
        .unwrap();
        assert!(state.find_session(&token).await.is_some());
        // Idle session past lifetime expires.
        sqlx::query(
            "UPDATE api_session
             SET created_at = datetime('now', '-91 days'),
                 last_active_at = datetime('now', '-91 days')",
        )
        .execute(&state.db.pool)
        .await
        .unwrap();
        assert!(state.find_session(&token).await.is_none());
    }

    #[tokio::test]
    async fn account_mutations_revoke_sessions_and_prevent_stale_password_login() {
        let path = temp_db("revoke");
        let state = state_with_user(&path).await;
        let token_a = login(&state, "pw-alice").await;
        let token_b = login(&state, "pw-alice").await;
        let user = state.find_session(&token_a).await.unwrap();
        let uuid = utils::guid_into_uuid(user.user_id.clone()).unwrap();
        let old_hash: String = sqlx::query_scalar("SELECT password FROM user WHERE guid = ?")
            .bind(&user.user_id)
            .fetch_one(&state.db.pool)
            .await
            .unwrap();

        state
            .user_change_password(&user.user_id, Some("pw-alice"), "changed-password")
            .await
            .unwrap();
        assert!(state.find_session(&token_a).await.is_none());
        assert!(state.find_session(&token_b).await.is_none());
        assert!(state
            .db
            .save_session(&Token::new_random(), &user.user_id, false, Some(&old_hash))
            .await
            .is_none());

        let admin_token = login(&state, "changed-password").await;
        state
            .user_update(
                user.user_id,
                UpdateUserRequest {
                    is_admin: Some(true),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(state.find_session(&admin_token).await.is_none());
        let disabled_token = login(&state, "changed-password").await;
        assert!(state.find_session(&disabled_token).await.unwrap().admin);
        state.user_change_status(&uuid, false).await.unwrap();
        assert!(state.find_session(&disabled_token).await.is_none());
        state.user_change_status(&uuid, true).await.unwrap();
        assert!(state.find_session(&disabled_token).await.is_none());

        let deleted_token = login(&state, "changed-password").await;
        state.user_delete(&uuid).await.unwrap();
        assert!(state.find_session(&deleted_token).await.is_none());
        drop(state);

        let state = ApiState::new_with_db(&path).await;
        for token in [token_a, token_b, admin_token, disabled_token, deleted_token] {
            assert!(state.find_session(&token).await.is_none());
        }
    }

    #[tokio::test]
    async fn oidc_requires_a_bound_subject_instead_of_matching_a_local_name() {
        use oauth2::oauth_provider::OAuthResponse;

        let path = temp_db("oidc");
        let state = state_with_user(&path).await;
        let identity = |issuer: &str, subject: &str, username: &str| OAuthResponse {
            issuer: issuer.into(),
            subject: subject.into(),
            username: username.into(),
            email: String::new(),
        };

        assert!(state
            .db
            .get_user_for_oauth2(&identity("issuer", "subject", "ALICE"))
            .await
            .is_none());
        let (user_id, name, info) = state
            .db
            .get_user_for_oauth2(&identity("issuer", "subject", "oidc-user"))
            .await
            .unwrap();
        assert_eq!(name, "oidc-user");
        assert!(!info.admin);
        let (same_user_id, _, _) = state
            .db
            .get_user_for_oauth2(&identity("issuer", "subject", "renamed"))
            .await
            .unwrap();
        assert_eq!(same_user_id, user_id);
        assert!(state
            .db
            .get_user_for_oauth2(&identity("other-issuer", "subject", "oidc-user"))
            .await
            .is_none());
    }

    #[tokio::test]
    async fn deleting_a_federated_account_clears_its_binding_and_sessions() {
        let path = temp_db("oidc-delete");
        let state = state_with_user(&path).await;
        let identity = oauth2::oauth_provider::OAuthResponse {
            issuer: "test-issuer".into(),
            subject: "test-subject".into(),
            username: "federated-user".into(),
            email: String::new(),
        };
        let (user_id, _, _) = state.db.get_user_for_oauth2(&identity).await.unwrap();
        let uuid = utils::guid_into_uuid(user_id.clone()).unwrap();
        state.user_change_status(&uuid, true).await.unwrap();
        let token = Token::new_random();
        state
            .db
            .save_session(&token, &user_id, false, None)
            .await
            .unwrap();
        assert!(state.find_session(&token).await.is_some());

        let mut conn = state.db.pool.acquire().await.unwrap();
        sqlx::query("PRAGMA foreign_keys = OFF")
            .execute(&mut *conn)
            .await
            .unwrap();
        sqlx::query("DELETE FROM ab WHERE owner = ?")
            .bind(&user_id)
            .execute(&mut *conn)
            .await
            .unwrap();
        sqlx::query("DELETE FROM user WHERE guid = ?")
            .bind(&user_id)
            .execute(&mut *conn)
            .await
            .unwrap();
        drop(conn);

        let (new_user_id, _, _) = state.db.get_user_for_oauth2(&identity).await.unwrap();
        assert_ne!(new_user_id, user_id);
        assert!(state.find_session(&token).await.is_none());
    }

    #[tokio::test]
    async fn an_unknown_token_is_refused() {
        let path = temp_db("unknown");
        let state = state_with_user(&path).await;
        assert!(state.find_session(&Token::new_random()).await.is_none());
    }

    #[tokio::test]
    async fn production_oauth2_provisioning_handles_collisions_null_emails_and_approval_mode() {
        use oauth2::oauth_provider::OAuthResponse;

        let path = temp_db("oidc-prod");
        let state = state_with_user(&path).await;
        let id = |issuer: &str, subject: &str, username: &str, email: &str| OAuthResponse {
            issuer: issuer.into(),
            subject: subject.into(),
            username: username.into(),
            email: email.into(),
        };

        // 1. Reserved admin name is refused instead of taking over or minting admin-2.
        let err = state
            .db
            .resolve_oauth2_user(&id("issuer", "sub-admin", "Admin", "a@example.org"))
            .await
            .err()
            .expect("reserved admin must fail");
        assert!(err.contains("reserved"));

        // 2. Existing non-admin username ("alice") is disambiguated to "alice-2", distinct user.
        let (alice2_id, alice2_name, _, alice2_info) = state
            .db
            .resolve_oauth2_user(&id("issuer", "sub-alice2", "ALICE", ""))
            .await
            .expect("colliding non-admin username should disambiguate");
        assert_eq!(alice2_name, "ALICE-2");
        assert!(alice2_info.active);
        assert!(!alice2_info.admin);

        // Repeat login with same (issuer, subject) keeps same GUID even when display name changes.
        let (same_id, same_name, _, _) = state
            .db
            .resolve_oauth2_user(&id("issuer", "sub-alice2", "RenamedAlice", ""))
            .await
            .unwrap();
        assert_eq!(same_id, alice2_id);
        assert_eq!(same_name, "ALICE-2");

        // 3. Second user with empty email succeeds (NULL instead of "" UNIQUE collision).
        let (bob_id, bob_name, bob_email, _) = state
            .db
            .resolve_oauth2_user(&id("issuer", "sub-bob", "bob", "   "))
            .await
            .expect("second empty email must succeed");
        assert_ne!(bob_id, alice2_id);
        assert_eq!(bob_name, "bob");
        assert!(bob_email.is_empty());

        // 4. Duplicate email never fails or hijacks an existing user.
        let (c1_id, _, c1_email, _) = state
            .db
            .resolve_oauth2_user(&id("issuer", "sub-c1", "carol", "carol@example.org"))
            .await
            .unwrap();
        assert_eq!(c1_email, "carol@example.org");
        let (c2_id, _, c2_email, _) = state
            .db
            .resolve_oauth2_user(&id("issuer", "sub-c2", "carol-other", "carol@example.org"))
            .await
            .unwrap();
        assert_ne!(c2_id, c1_id);
        assert!(c2_email.is_empty());

        // 5. Auto-enable disabled returns immediate approval-pending error.
        state.set_oauth2_auto_enable(false).await.unwrap();
        let pending_err = state
            .db
            .resolve_oauth2_user(&id("issuer", "sub-pending", "dave", ""))
            .await
            .err()
            .expect("disabled auto-enable must fail fast");
        assert!(pending_err.contains("approval") || pending_err.contains("disabled"));

        // 6. State machine: Pending -> Failed retained, wrong tuple doesn't consume attempt.
        state
            .insert_oidc_session(
                "sess-1".into(),
                utils::OidcState {
                    id: "client-1".into(),
                    uuid: "dXVpZA==".into(),
                    ..Default::default()
                },
            )
            .await;
        assert!(matches!(
            state
                .oidc_check_session("sess-1", "client-1", "dXVpZA==")
                .await,
            OidcPollOutcome::Pending
        ));
        // Wrong tuple returns Failed without removing the session.
        assert!(matches!(
            state
                .oidc_check_session("sess-1", "wrong", "dXVpZA==")
                .await,
            OidcPollOutcome::Failed(_)
        ));
        assert!(matches!(
            state
                .oidc_check_session("sess-1", "client-1", "dXVpZA==")
                .await,
            OidcPollOutcome::Pending
        ));
        state
            .oidc_session_record_error("sess-1", "Access denied".into())
            .await;
        match state
            .oidc_check_session("sess-1", "client-1", "dXVpZA==")
            .await
        {
            OidcPollOutcome::Failed(msg) => assert_eq!(msg, "Access denied"),
            _ => panic!("expected Failed outcome"),
        }
        // Retained on retry so redirect-mode or duplicate poll gets the same error.
        match state
            .oidc_check_session("sess-1", "client-1", "dXVpZA==")
            .await
        {
            OidcPollOutcome::Failed(msg) => assert_eq!(msg, "Access denied"),
            _ => panic!("expected retained Failed outcome"),
        }
    }

    #[tokio::test]
    async fn session_lifetime_hours_setting_enforces_bounds_and_expires_sessions() {
        let path = temp_db("session-ttl");
        let state = state_with_user(&path).await;

        assert_eq!(
            state.session_lifetime_hours().await,
            Database::DEFAULT_SESSION_LIFETIME_HOURS
        );
        assert!(state.set_session_lifetime_hours(0).await.is_err());
        assert!(state.set_session_lifetime_hours(99_999).await.is_err());

        let (_, Some((alice, _, _))) = state.db.find_user_by_name("alice").await else {
            panic!("expected seeded alice");
        };
        let token = state.get_access_token(&alice, false, None).await.unwrap();

        // Backdate idle time by 3 hours; accessing while valid under 90-day default refreshes
        // last_active_at, so the active session survives lowering the idle timeout to 2 hours.
        sqlx::query(
            "UPDATE api_session
             SET created_at = datetime('now', '-3 hours'),
                 last_active_at = datetime('now', '-3 hours')
             WHERE user = ?",
        )
        .bind(&alice)
        .execute(&state.db.pool)
        .await
        .unwrap();
        assert!(state.db.find_session_user(&token).await.is_some());
        assert_eq!(state.set_session_lifetime_hours(2).await.unwrap(), 2);
        assert_eq!(state.session_lifetime_hours().await, 2);
        assert!(state.db.find_session_user(&token).await.is_some());

        // Once genuinely idle for 3 hours under the 2-hour timeout, the session expires.
        sqlx::query(
            "UPDATE api_session SET last_active_at = datetime('now', '-3 hours') WHERE user = ?",
        )
        .bind(&alice)
        .execute(&state.db.pool)
        .await
        .unwrap();
        assert!(state.db.find_session_user(&token).await.is_none());
    }

    #[tokio::test]
    async fn audit_conn_heartbeat_closes_only_missing_ids_for_the_reporting_host() {
        let state = state_with_user(&temp_db("audit-heartbeat")).await;
        sqlx::raw_sql(
            "INSERT INTO peer (guid, id, uuid, pk, last_online) VALUES
               (randomblob(16), 'host', X'11', X'22', '2025-01-01 01:00:00'),
               (randomblob(16), 'other', X'11', X'33', current_timestamp);
             INSERT INTO conn_history (guid, device_id, conn_id, session_id, note, started_at, ended_at) VALUES
               (randomblob(16), 'host', 7, '1', 'live', '2025-01-01 00:00:00', NULL),
               (randomblob(16), 'host', 8, '2', 'lost', '2025-01-01 00:00:00', NULL),
               (randomblob(16), 'host', 9, '0', 'handshake', current_timestamp, NULL),
               (randomblob(16), 'host', 10, '4', 'closed', '2025-01-01 00:00:00', '2025-01-01 00:30:00'),
               (randomblob(16), 'other', 8, '5', 'unrelated', '2025-01-01 00:00:00', NULL);",
        )
        .execute(&state.db.pool)
        .await
        .unwrap();

        let (_, offline) = state
            .audit_conn_list(None, Some("host"), None, None, 0, 20)
            .await;
        assert_eq!(offline.len(), 4);
        assert!(offline
            .iter()
            .any(|r| r.note == "live" && r.ended_at.as_deref() == Some("2025-01-01 01:00:00")));

        let mut body = serde_json::json!({"id":"host","uuid":"Ig==","modified_at":0,"ver":1});
        let send = |body| state.update_heartbeat(serde_json::from_value(body).unwrap());
        assert!(send(body.clone()).await.is_none());
        body["uuid"] = "EQ==".into();
        body["conns"] = serde_json::json!([7]);
        send(body.clone()).await.unwrap();
        let (_, rows) = state.audit_conn_list(None, None, None, None, 0, 20).await;
        assert_eq!(rows.len(), 5);
        for row in rows {
            let expected = match row.note.as_str() {
                "lost" => Some("2025-01-01 01:00:00"),
                "closed" => Some("2025-01-01 00:30:00"),
                _ => None,
            };
            assert_eq!(row.ended_at.as_deref(), expected, "{}", row.note);
        }

        body.as_object_mut().unwrap().remove("conns");
        send(body).await.unwrap();
        let (_, rows) = state.audit_conn_list(None, None, None, None, 0, 20).await;
        assert!(rows
            .iter()
            .any(|r| r.note == "live" && r.ended_at.is_some()));
        assert!(rows
            .iter()
            .any(|r| r.note == "handshake" && r.ended_at.is_none()));
    }

    #[tokio::test]
    async fn audit_conn_offline_history_agrees_with_scoped_dashboard_counts() {
        use utils::UserRole;

        let state = state_with_user(&temp_db("audit-offline")).await;
        let mut who = state
            .find_session(&login(&state, "pw-alice").await)
            .await
            .unwrap();
        let last_seen: String = sqlx::query_scalar(
            "INSERT INTO peer (guid, id, uuid, pk, last_online)
             VALUES (randomblob(16), 'offline', X'11', X'22', datetime('now', '-3 hours'))
             RETURNING last_online",
        )
        .fetch_one(&state.db.pool)
        .await
        .unwrap();
        sqlx::query(
            r#"INSERT INTO conn_history (guid, device_id, conn_id, session_id, note, started_at, "user", team_guid) VALUES
               (randomblob(16), 'offline', 1, '2', 'lost', datetime('now', '-4 hours'), ?1, NULL),
               (randomblob(16), 'missing', 2, '6', 'deleted', datetime('now', '-3 hours'), ?1, NULL),
               (randomblob(16), 'offline', 3, '7', 'fresh', current_timestamp, ?1, NULL),
               (randomblob(16), 'team', 4, '8', 'team', current_timestamp, NULL, ?2),
               (randomblob(16), 'other', 5, '9', 'other', current_timestamp, NULL, NULL)"#,
        )
        .bind(&who.user_id)
        .bind(&who.team_id)
        .execute(&state.db.pool)
        .await
        .unwrap();

        let (total, rows) = state
            .audit_conn_list(Some(&who.user_id), None, None, None, 0, 20)
            .await;
        assert_eq!(total, 3);
        for row in rows {
            match row.note.as_str() {
                "lost" => assert_eq!(row.ended_at.as_ref(), Some(&last_seen)),
                "deleted" => assert_eq!(row.ended_at.as_ref(), Some(&row.started_at)),
                "fresh" => assert!(row.ended_at.is_none()),
                _ => panic!("unrelated session"),
            }
        }
        for (role, expected) in [
            (UserRole::Member, 1),
            (UserRole::External, 1),
            (UserRole::TenantAdmin, 2),
            (UserRole::SystemAdmin, 3),
        ] {
            who.role = role;
            let summary = state.dashboard_summary(&who).await.unwrap();
            assert_eq!(summary.active_connections, expected);
        }
    }

    #[tokio::test]
    async fn audit_conn_searches_only_visible_controller_hostnames() {
        let state = state_with_user(&temp_db("audit-hostnames")).await;
        let (_, Some((alice, _, _))) = state.db.find_user_by_name("alice").await else {
            panic!("expected seeded alice");
        };
        sqlx::query(
            r#"INSERT INTO peer (guid, id, uuid, pk, info, "user") VALUES
               (randomblob(16), 'host', X'11', X'21', '{"hostname":"desktop"}', ?1),
               (randomblob(16), '123', X'12', X'22', '{"hostname":"work-laptop"}', ?1),
               (randomblob(16), '456', X'13', X'23', '{"hostname":"private-laptop"}', randomblob(16))"#,
        )
        .bind(&alice)
        .execute(&state.db.pool)
        .await
        .unwrap();
        sqlx::query(
            r#"INSERT INTO conn_history (guid, device_id, conn_id, session_id, controller_id, controller_name, "user") VALUES
               (randomblob(16), 'host', 1, '1', '123', 'operator', ?1),
               (randomblob(16), 'host', 2, '2', '456', 'guest', ?1),
               (randomblob(16), 'host', 3, '3', '12', 'visitor', ?1)"#,
        )
        .bind(&alice)
        .execute(&state.db.pool)
        .await
        .unwrap();

        let (total, rows) = state
            .audit_conn_list(Some(&alice), Some("laptop"), None, None, 0, 20)
            .await;
        assert_eq!((total, rows.len()), (1, 1));
        assert_eq!(rows[0].controller_hostname.as_deref(), Some("work-laptop"));
        assert_eq!(rows[0].controller_name.as_deref(), Some("operator"));
        assert_eq!(rows[0].user.as_deref(), Some("alice"));
        let (total, rows) = state
            .audit_conn_list(Some(&alice), Some("desktop"), None, None, 0, 20)
            .await;
        assert_eq!((total, rows.len()), (3, 3));
        for row in rows {
            assert_eq!(row.device_name.as_deref(), Some("desktop"));
            if row.controller_id.as_deref() != Some("123") {
                assert!(row.controller_hostname.is_none());
            }
        }
        let (total, rows) = state
            .audit_conn_list(None, Some("private-laptop"), None, None, 0, 20)
            .await;
        assert_eq!((total, rows.len()), (1, 1));
        assert_eq!(
            rows[0].controller_hostname.as_deref(),
            Some("private-laptop")
        );
    }

    #[tokio::test]
    async fn audit_conn_claim_and_note_target_same_second_reconnect() {
        let state = state_with_user(&temp_db("audit-reconnect")).await;
        let (_, Some((alice, _, _))) = state.db.find_user_by_name("alice").await else {
            panic!("expected seeded alice");
        };
        sqlx::query(
            "INSERT INTO peer (guid, id, uuid, pk) VALUES (randomblob(16), 'host', X'11', X'22')",
        )
        .execute(&state.db.pool)
        .await
        .unwrap();
        let prior = uuid::Uuid::from_u128(2);
        let reconnect = uuid::Uuid::from_u128(1);
        for (conn_id, guid) in [(9, prior), (10, reconnect)] {
            sqlx::query(
                "INSERT INTO conn_history (guid, device_id, conn_id, session_id, controller_id, started_at, ended_at)
                 VALUES (?, 'host', ?, '42', 'controller', '2026-01-01 12:00:00', '2026-01-01 12:00:00')",
            )
            .bind(guid.as_bytes().as_slice())
            .bind(conn_id)
            .execute(&state.db.pool)
            .await
            .unwrap();
            assert_eq!(
                state
                    .audit_conn_active_guid(&alice, "host", "42", Some(0))
                    .await,
                Some(guid.to_string())
            );
        }
        state
            .audit_conn_event(&utils::AuditConnEvent {
                id: Some("host".into()),
                session_id: Some(42),
                note: Some("reconnected".into()),
                ..Default::default()
            })
            .await;
        let (total, rows) = state
            .audit_conn_list(Some(&alice), None, None, None, 0, 2)
            .await;
        assert_eq!(total, 2);
        for (guid, note) in [(prior, ""), (reconnect, "reconnected")] {
            let row = rows
                .iter()
                .find(|row| row.guid == guid.to_string())
                .unwrap();
            assert_eq!(row.note, note);
        }
    }

    #[tokio::test]
    async fn audit_conn_merges_preliminary_handshake_into_authenticated_session() {
        let path = temp_db("audit-merge");
        let state = state_with_user(&path).await;
        sqlx::query("INSERT INTO peer (guid, id, uuid, pk, info, status) VALUES (X'0102030405060708090a0b0c0d0e0f10', '123456789', X'11', X'22', '{\"hostname\":\"dev-box\"}', 1)")
            .execute(&state.db.pool)
            .await
            .unwrap();

        // 1. Incoming `new` with session_id=0 and client IP.
        state
            .audit_conn_event(&utils::AuditConnEvent {
                id: Some("123456789".into()),
                conn_id: Some(42),
                session_id: Some(0),
                action: Some("new".into()),
                ip: Some("203.0.113.9".into()),
                nonce: Some("n1".into()),
                ..Default::default()
            })
            .await;

        // Before authentication, the handshake is reported with conn_type = -1.
        let (total, rows) = state.audit_conn_list(None, None, None, None, 0, 20).await;
        assert_eq!(total, 1);
        assert_eq!(rows[0].conn_type, -1);
        assert_eq!(rows[0].ip.as_deref(), Some("203.0.113.9"));

        // 2. Post-auth event arrives with real session_id, peer, and conn_type=1 (File Transfer), no IP.
        state
            .audit_conn_event(&utils::AuditConnEvent {
                id: Some("123456789".into()),
                conn_id: Some(42),
                session_id: Some(987654321),
                peer: Some(vec!["555666777".into(), "alice-laptop".into()]),
                conn_type: Some(1),
                nonce: Some("n2".into()),
                ..Default::default()
            })
            .await;

        // 3. Close event arrives with real session_id.
        state
            .audit_conn_event(&utils::AuditConnEvent {
                id: Some("123456789".into()),
                conn_id: Some(42),
                session_id: Some(987654321),
                action: Some("close".into()),
                nonce: Some("n3".into()),
                ..Default::default()
            })
            .await;

        let (total, rows) = state.audit_conn_list(None, None, None, None, 0, 20).await;
        assert_eq!(
            total, 1,
            "must merge preliminary and authenticated rows into one"
        );
        assert_eq!(rows[0].ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(rows[0].controller_id.as_deref(), Some("555666777"));
        assert_eq!(rows[0].controller_name.as_deref(), Some("alice-laptop"));
        assert_eq!(rows[0].conn_type, 1);
        assert!(rows[0].ended_at.is_some());
    }

    #[tokio::test]
    async fn oauth2_email_auto_link_conflict_name_and_admin_force_unlink() {
        let path = temp_db("oauth2-link-email");
        let state = state_with_user(&path).await;

        state
            .db
            .add_user(
                "tony".into(),
                "secret123".into(),
                "tony@tonycloud.cn".into(),
                false,
                "Default".into(),
            )
            .await
            .unwrap();
        let (_, Some((tony_id, _, _))) = state.db.find_user_by_name("tony").await else {
            panic!("expected tony");
        };
        let id = |sub: &str, name: &str, email: &str| oauth2::oauth_provider::OAuthResponse {
            issuer: "https://account.tonycloud.cn".into(),
            subject: sub.into(),
            username: name.into(),
            email: email.into(),
        };

        // With auto_link_by_email enabled, unbound OAuth2 identity binds to existing 'tony'.
        state.set_oauth2_auto_link_by_email(true).await.unwrap();
        let (resolved_id, resolved_name, _, _) = state
            .db
            .resolve_oauth2_user(&id("sub-tony", "tony", "TONY@tonycloud.cn"))
            .await
            .unwrap();
        assert_eq!(resolved_id, tony_id);
        assert_eq!(resolved_name, "tony");

        // Trying to link the same identity to another user reports 'tony' by name.
        let (_, Some((alice_id, _, _))) = state.db.find_user_by_name("alice").await else {
            panic!("expected alice");
        };
        let conflict = state
            .db
            .link_oauth2_identity(&alice_id, &id("sub-tony", "tony", "tony@tonycloud.cn"))
            .await
            .err()
            .expect("must refuse hijacking already-linked identity");
        assert!(
            conflict.contains("tony"),
            "expected owner name in '{conflict}'"
        );

        // Passwordless OAuth2 user: self-service unlink refused, admin force unlink allowed.
        state.set_oauth2_auto_link_by_email(false).await.unwrap();
        let (pwless_id, _, _, _) = state
            .db
            .resolve_oauth2_user(&id("sub-pwless", "pwless", ""))
            .await
            .unwrap();
        assert!(state
            .unlink_oauth_identity(
                &pwless_id,
                "https://account.tonycloud.cn",
                "sub-pwless",
                false
            )
            .await
            .is_err());
        assert!(state
            .unlink_oauth_identity(
                &pwless_id,
                "https://account.tonycloud.cn",
                "sub-pwless",
                true
            )
            .await
            .is_ok());
    }
}
