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
use crate::password::UserPasswordInfo;
use crate::types;
use crate::UserId;
use serde::Serialize;
use sqlx::{
    pool::PoolConnection,
    sqlite::{Sqlite, SqliteConnectOptions, SqliteJournalMode, SqlitePool},
    Connection, QueryBuilder,
};
use std::env;
use std::path::Path;
use utils::guid_into_uuid;
use utils::types::AddressBook;
use utils::AbPeer;
use utils::AbRule;
use utils::AbTag;
use utils::CpuCount;
use utils::Group;
use utils::Peer;
use utils::Platform;
use utils::UpdateUserRequest;
use utils::UserListResponse;

use base64::prelude::{Engine as _, BASE64_STANDARD};

use uuid::Uuid;

pub struct Database {
    pub(crate) pool: SqlitePool,
}

pub struct DatabaseConnection {
    conn: PoolConnection<Sqlite>,
}

pub struct DatabaseUserInfo {
    pub active: bool,
    pub admin: bool,
}

#[derive(Serialize, Debug)]
pub struct DatabaseUserPasswordInfo {
    pub password: String,
    pub username: String,
    pub user_id: UserId,
}

macro_rules! unwrap_or_return_tuple {
    ($first:expr, $opt:expr) => {
        match $opt {
            Some(v) => v,
            None => return ($first, None),
        }
    };
}

fn bootstrap_password() -> Option<String> {
    if let Some(path) =
        std::env::var_os("RUSTDESK_ADMIN_PASSWORD_FILE").filter(|value| !value.is_empty())
    {
        return match std::fs::read_to_string(path) {
            Ok(secret) => Some(secret.trim_end_matches(['\r', '\n']).to_string()),
            Err(err) => {
                log::error!("cannot read RUSTDESK_ADMIN_PASSWORD_FILE: {err}");
                None
            }
        };
    }
    std::env::var("RUSTDESK_ADMIN_PASSWORD").ok()
}

fn valid_bootstrap_password(password: &str) -> Option<&str> {
    (password.chars().count() >= 12 && password.len() <= 72 && password != "Hello,world!")
        .then_some(password)
}

impl Database {
    pub async fn open<P: AsRef<Path>>(db_filename: P) -> Self {
        let db_opts = SqliteConnectOptions::new()
            .filename(db_filename.as_ref())
            .journal_mode(SqliteJournalMode::Wal)
            .create_if_missing(true);

        let pool = SqlitePool::connect_with(db_opts).await.unwrap();

        Self::init_db(&pool).await;

        Self { pool }
    }

    async fn init_db(pool: &SqlitePool) {
        let mut conn = pool.acquire().await.unwrap();

        let schema = include_str!("../../api-server/db_v2/create/db.sql");
        let has_schema: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table')")
                .fetch_one(&mut *conn)
                .await
                .unwrap();
        if !has_schema {
            sqlx::raw_sql(schema).execute(&mut *conn).await.unwrap();
        }
        let migrator = sqlx::migrate!("../api-server/db_v2/migrations/");
        migrator.run(pool).await.unwrap();
        // Recreate baseline indexes after migrations that rebuild a table.
        sqlx::raw_sql(schema).execute(&mut *conn).await.unwrap();

        // The sessions of the API server. A plain query and not db.sql: the sqlx macros check db.sql at
        // compile time against a database that does not have this table yet.
        for statement in [
            "CREATE TABLE IF NOT EXISTS api_session (\
                token_hash blob primary key not null, \
                user blob not null, \
                created_at datetime not null default(current_timestamp)) without rowid",
            "CREATE INDEX IF NOT EXISTS index_api_session_user ON api_session (user)",
            crate::branding::SCHEMA,
            "CREATE TRIGGER IF NOT EXISTS revoke_sessions_on_user_change
             AFTER UPDATE OF password, status, role, grp, team, tfa ON user
             WHEN NEW.password IS NOT OLD.password OR NEW.status IS NOT OLD.status
               OR NEW.role IS NOT OLD.role OR NEW.grp IS NOT OLD.grp
               OR NEW.team IS NOT OLD.team OR NEW.tfa IS NOT OLD.tfa
             BEGIN DELETE FROM api_session WHERE user = OLD.guid; END",
            "CREATE TRIGGER IF NOT EXISTS revoke_sessions_on_user_delete
             AFTER DELETE ON user
             BEGIN DELETE FROM api_session WHERE user = OLD.guid; END",
            "CREATE TABLE IF NOT EXISTS oauth_identity (
                issuer text not null, subject text not null, user blob not null REFERENCES user(guid) ON DELETE CASCADE,
                PRIMARY KEY (issuer, subject)) WITHOUT ROWID",
            "CREATE TRIGGER IF NOT EXISTS delete_oauth_identity_on_user_delete
             AFTER DELETE ON user
             BEGIN DELETE FROM oauth_identity WHERE user = OLD.guid; END",
        ] {
            sqlx::query(statement).execute(&mut *conn).await.unwrap();
        }

        // The profile of a user (avatar and language). Added here and not by a sqlx migration because
        // migrations only run on a database that already has tables, while db.sql (a fresh database) is
        // type-checked by the sqlx macros at compile time and must not change under them. SQLite has no
        // `ADD COLUMN IF NOT EXISTS`, so the columns are looked up first.
        for (column, definition) in [("avatar", "TEXT"), ("language", "TEXT")] {
            let present: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM pragma_table_info('user') WHERE name = ?")
                    .bind(column)
                    .fetch_one(&mut *conn)
                    .await
                    .unwrap_or(0);
            if present == 0 {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "ALTER TABLE \"user\" ADD COLUMN {column} {definition}"
                )))
                .execute(&mut *conn)
                .await
                .unwrap();
            }
        }
        // Track session idle time via last_active_at (sliding expiration).
        let has_last_active: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('api_session') WHERE name = 'last_active_at'",
        )
        .fetch_one(&mut *conn)
        .await
        .unwrap_or(0);
        if has_last_active == 0 {
            sqlx::query("ALTER TABLE api_session ADD COLUMN last_active_at DATETIME")
                .execute(&mut *conn)
                .await
                .unwrap();
            sqlx::query(
                "UPDATE api_session SET last_active_at = created_at WHERE last_active_at IS NULL",
            )
            .execute(&mut *conn)
            .await
            .unwrap();
        }
        // Optional per-scope restart requests for next-app-start managed settings.
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS policy_restart (
                kind text NOT NULL CHECK(kind IN ('global', 'template', 'group', 'device')),
                id text NOT NULL,
                nonce text NOT NULL,
                revision integer NOT NULL,
                requested_at integer NOT NULL DEFAULT(unixepoch()),
                PRIMARY KEY (kind, id)
            ) WITHOUT ROWID",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        if let Err(err) = Self::init_policy_bootstrap(&mut conn).await {
            panic!("cannot initialize policy bootstrap schema: {err}");
        }
        // 24-hour IP geolocation cache (populated via IPLocate.io API).
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS ip_geo_cache (
                ip text PRIMARY KEY NOT NULL,
                country text NOT NULL DEFAULT '',
                country_code text NOT NULL DEFAULT '',
                subdivision text NOT NULL DEFAULT '',
                city text NOT NULL DEFAULT '',
                org text NOT NULL DEFAULT '',
                asn text NOT NULL DEFAULT '',
                is_vpn integer NOT NULL DEFAULT 0,
                is_proxy integer NOT NULL DEFAULT 0,
                is_hosting integer NOT NULL DEFAULT 0,
                details_json text NOT NULL DEFAULT '',
                fetched_at integer NOT NULL DEFAULT(unixepoch())
            ) WITHOUT ROWID",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        let has_geo_details: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('ip_geo_cache') WHERE name = 'details_json'",
        )
        .fetch_one(&mut *conn)
        .await
        .unwrap_or(0);
        if has_geo_details == 0 {
            sqlx::query(
                "ALTER TABLE ip_geo_cache ADD COLUMN details_json TEXT NOT NULL DEFAULT ''",
            )
            .execute(&mut *conn)
            .await
            .unwrap();
        }
        // Normalize any legacy IPv4-mapped IPv6 addresses stored in conn_history.
        let _ = sqlx::query(
            "UPDATE conn_history
             SET ip = substr(ip, 8)
             WHERE lower(ip) LIKE '::ffff:%.%.%.%'",
        )
        .execute(&mut *conn)
        .await;
        // Clean up legacy duplicate conn_history rows created when initial `new` (session_id='0', ip)
        // and post-auth (session_id!='0', peer/type) events inserted two separate rows.
        sqlx::query(
            "UPDATE conn_history
             SET ip = COALESCE(
                 NULLIF(ip, ''),
                 (SELECT p.ip FROM conn_history p
                  WHERE p.device_id = conn_history.device_id
                    AND p.conn_id = conn_history.conn_id
                    AND p.session_id = '0'
                    AND p.ip IS NOT NULL AND p.ip <> ''
                  LIMIT 1)
             )
             WHERE session_id <> '0' AND (ip IS NULL OR ip = '')",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        sqlx::query(
            "DELETE FROM conn_history
             WHERE session_id = '0'
               AND EXISTS (
                   SELECT 1 FROM conn_history r
                   WHERE r.device_id = conn_history.device_id
                     AND r.conn_id = conn_history.conn_id
                     AND r.session_id <> '0'
               )",
        )
        .execute(&mut *conn)
        .await
        .unwrap();
        crate::switch_grant::create_table(&mut conn).await.unwrap();
        drop(conn);
        Self::provision_admin(pool, bootstrap_password().as_deref())
            .await
            .expect("cannot provision the administrator");
    }

    // v1.1.16-tony.2 rejects unknown SQLx migration versions on rollback.
    async fn init_policy_bootstrap(conn: &mut sqlx::SqliteConnection) -> Result<(), sqlx::Error> {
        let schema = include_str!("../../api-server/db_v2/create/policy_bootstrap.sql");
        let mut tx = conn.begin().await?;
        sqlx::raw_sql(schema).execute(&mut *tx).await?;
        sqlx::raw_sql(include_str!(
            "../../api-server/db_v2/create/20261212090000_password_v2.sql"
        ))
        .execute(&mut *tx)
        .await?;
        sqlx::raw_sql(include_str!(
            "../../api-server/db_v2/create/20261226090000_confirmed_password.sql"
        ))
        .execute(&mut *tx)
        .await?;
        sqlx::raw_sql(include_str!("../../api-server/db_v2/create/remembered.sql"))
            .execute(&mut *tx)
            .await?;
        sqlx::raw_sql(include_str!("../../api-server/db_v2/create/login_host.sql"))
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }

    async fn provision_admin(pool: &SqlitePool, password: Option<&str>) -> Result<(), sqlx::Error> {
        let mut tx = pool.begin().await?;
        // Forget any sessions issued to the installation's unchanged legacy bootstrap account.
        sqlx::query(
            "UPDATE user SET status = 0, password = '!setup-required'
             WHERE guid = X'018f2556230179eb91a2cffe5ced4236' AND password = ?",
        )
        .bind("$2b$12$.SfrHeV5frv0FQTM8X33OerLMu1YthqJdMP1oqpFUGh7dfgr41iGG")
        .execute(&mut *tx)
        .await?;

        let needs_setup: bool = sqlx::query_scalar(
            "SELECT NOT EXISTS (SELECT 1 FROM user WHERE role = 1 AND password <> '!setup-required')",
        )
        .fetch_one(&mut *tx)
        .await?;
        if needs_setup {
            if let Some(password) = password.and_then(valid_bootstrap_password) {
                sqlx::query(
                    "INSERT INTO user (guid, name, email, password, status, grp, team, role)
                     SELECT X'018f2556230179eb91a2cffe5ced4236', 'admin', 'admin@example.org', ?, 1,
                            (SELECT guid FROM grp WHERE name = 'Default'),
                            (SELECT guid FROM team WHERE name = 'Default'), 1
                     WHERE NOT EXISTS (
                         SELECT 1 FROM user WHERE name = 'admin' AND guid <> X'018f2556230179eb91a2cffe5ced4236'
                     )
                     ON CONFLICT(guid) DO UPDATE SET password = excluded.password, status = 1
                     WHERE user.password = '!setup-required' AND user.role = 1",
                )
                .bind(UserPasswordInfo::hash_password(password))
                .execute(&mut *tx)
                .await?;
                sqlx::query(
                    "INSERT OR IGNORE INTO ab (guid, name, owner, personal, info)
                     SELECT X'018f255623117efa9d25470a9160c6d5', 'admin''s Personal Address Book', guid, 1, '{}'
                     FROM user WHERE guid = X'018f2556230179eb91a2cffe5ced4236' AND status = 1 AND role = 1",
                )
                .execute(&mut *tx)
                .await?;
            } else {
                log::warn!("Administrator setup requires RUSTDESK_ADMIN_PASSWORD or RUSTDESK_ADMIN_PASSWORD_FILE.");
            }
        }
        tx.commit().await
    }

    /// Default session lifetime in days (kept for existing tests).
    pub(crate) const SESSION_LIFETIME_DAYS: i64 = 90;
    pub const MIN_SESSION_LIFETIME_HOURS: i64 = 1;
    pub const MAX_SESSION_LIFETIME_HOURS: i64 = 365 * 24;
    pub const DEFAULT_SESSION_LIFETIME_HOURS: i64 = Self::SESSION_LIFETIME_DAYS * 24;

    pub async fn session_lifetime_hours(&self) -> i64 {
        let raw: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key = 'session_lifetime_hours'")
                .fetch_optional(&self.pool)
                .await
                .ok()
                .flatten();
        raw.as_deref()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .map(|h| {
                h.clamp(
                    Self::MIN_SESSION_LIFETIME_HOURS,
                    Self::MAX_SESSION_LIFETIME_HOURS,
                )
            })
            .unwrap_or(Self::DEFAULT_SESSION_LIFETIME_HOURS)
    }

    pub async fn set_session_lifetime_hours(&self, hours: i64) -> Result<i64, String> {
        if !(Self::MIN_SESSION_LIFETIME_HOURS..=Self::MAX_SESSION_LIFETIME_HOURS).contains(&hours) {
            return Err(format!(
                "Session lifetime must be between {} and {} hours.",
                Self::MIN_SESSION_LIFETIME_HOURS,
                Self::MAX_SESSION_LIFETIME_HOURS
            ));
        }
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES ('session_lifetime_hours', ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(hours.to_string())
        .execute(&self.pool)
        .await
        .map_err(|err| {
            log::error!("Failed to save session_lifetime_hours: {err}");
            "Failed to save session lifetime.".to_string()
        })?;
        self.purge_old_sessions().await;
        Ok(hours)
    }

    pub(crate) fn token_hash(token: &utils::Token) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        Sha256::digest(token.to_base64().as_bytes()).to_vec()
    }

    /// Accept proof only for the current credentials and an enabled account.
    pub async fn save_session(
        &self,
        token: &utils::Token,
        user_id: &UserId,
        is_admin: bool,
        password_hash: Option<&str>,
    ) -> Option<()> {
        let inserted = sqlx::query(
            "INSERT INTO api_session (token_hash, user, last_active_at)
             SELECT ?, guid, current_timestamp FROM user
             WHERE guid = ? AND status = 1 AND (role = 1) = ?
                   AND (? IS NULL OR password = ?)",
        )
        .bind(Self::token_hash(token))
        .bind(user_id)
        .bind(is_admin)
        .bind(password_hash)
        .bind(password_hash)
        .execute(&self.pool)
        .await
        .map_err(|e| log::error!("cannot save the session: {e}"))
        .ok()?;
        (inserted.rows_affected() == 1).then_some(())
    }

    pub async fn delete_session(&self, token: &utils::Token) -> Option<()> {
        sqlx::query("DELETE FROM api_session WHERE token_hash = ?")
            .bind(Self::token_hash(token))
            .execute(&self.pool)
            .await
            .map_err(|e| log::error!("cannot delete the session: {e}"))
            .ok()?;
        Some(())
    }

    pub async fn delete_user_sessions(&self, user: &UserId) -> Option<()> {
        Self::delete_user_sessions_on(&self.pool, user)
            .await
            .map_err(|e| log::error!("cannot delete the user's sessions: {e}"))
            .ok()?;
        Some(())
    }

    pub(crate) async fn delete_user_sessions_on<'a>(
        executor: impl sqlx::Executor<'a, Database = Sqlite>,
        user: &UserId,
    ) -> Result<u64, sqlx::Error> {
        Ok(sqlx::query("DELETE FROM api_session WHERE user = ?")
            .bind(user)
            .execute(executor)
            .await?
            .rows_affected())
    }

    pub async fn purge_old_sessions(&self) {
        let lifetime_hours = self.session_lifetime_hours().await;
        let res = sqlx::query(
            "DELETE FROM api_session
             WHERE COALESCE(last_active_at, created_at) <= datetime('now', printf('-%d hours', ?))
                OR user NOT IN (SELECT guid FROM user WHERE status = 1)",
        )
        .bind(lifetime_hours)
        .execute(&self.pool)
        .await;
        if let Err(e) = res {
            log::error!("cannot purge the old sessions: {e}");
        }
    }

    pub async fn find_session_user(
        &self,
        token: &utils::Token,
    ) -> Option<(UserId, String, i64, Vec<u8>, Vec<u8>)> {
        let lifetime_hours = self.session_lifetime_hours().await;
        let token_hash = Self::token_hash(token);
        let row: Option<(UserId, String, i64, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT u.guid, u.name, u.role, u.team, u.grp
             FROM api_session s JOIN user u ON u.guid = s.user
             WHERE s.token_hash = ? AND u.status = 1
               AND COALESCE(s.last_active_at, s.created_at) > datetime('now', printf('-%d hours', ?))",
        )
        .bind(&token_hash)
        .bind(lifetime_hours)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| log::error!("cannot read the session: {e}"))
        .ok()?;
        if row.is_some() {
            // Sliding idle timeout: refresh last_active_at at most once per minute per session
            // to avoid unnecessary SQLite writes during bursty console requests.
            let _ = sqlx::query(
                "UPDATE api_session
                 SET last_active_at = current_timestamp
                 WHERE token_hash = ?
                   AND (last_active_at IS NULL OR last_active_at <= datetime('now', '-60 seconds'))",
            )
            .bind(&token_hash)
            .execute(&self.pool)
            .await;
        }
        row
    }

    pub async fn find_user_by_name(
        &self,
        username: &str,
    ) -> (
        DatabaseConnection,
        Option<(UserId, Option<String>, DatabaseUserInfo)>,
    ) {
        let mut conn = DatabaseConnection {
            conn: self.pool.acquire().await.unwrap(),
        };

        let res = unwrap_or_return_tuple!(
            conn,
            sqlx::query!(
                r#"
            SELECT
                guid,
                status,
                role,
                email
            FROM
                user
            WHERE
                name = ?
        "#,
                username
            )
            .fetch_one(&mut *conn.conn)
            .await
            .ok()
        );

        let user_id: UserId = res.guid;
        let email = res.email;
        let dbi = DatabaseUserInfo {
            active: res.status == 1,
            admin: res.role == 1,
        };

        (conn, Some((user_id, email, dbi)))
    }

    pub async fn get_user_hashed_password(
        &self,
        mut conn: DatabaseConnection,
        user_id: UserId,
    ) -> (DatabaseConnection, Option<DatabaseUserPasswordInfo>) {
        let res = unwrap_or_return_tuple!(
            conn,
            sqlx::query!(
                r#"
            SELECT
                guid,
                name,
                password
            FROM
                user
            WHERE
                guid = ?
        "#,
                user_id
            )
            .fetch_one(&mut *conn.conn)
            .await
            .ok()
        );

        let dbpi = DatabaseUserPasswordInfo {
            password: res.password,
            username: res.name,
            user_id: res.guid,
        };

        (conn, Some(dbpi))
    }

    /// Get the hashed password info for a user with the given username
    ///
    /// # Arguments
    /// * `conn` - The database connection
    /// * `username` - The username of the user
    ///
    /// # Returns
    /// * `DatabaseConnection` - The database connection
    /// * `Option<DatabaseUserPasswordInfo>` - The hashed password info for the user if the user exists, `None` otherwise
    pub async fn get_user_hashed_password_with_username(
        &self,
        mut conn: DatabaseConnection,
        username: String,
    ) -> (DatabaseConnection, Option<DatabaseUserPasswordInfo>) {
        let res = unwrap_or_return_tuple!(
            conn,
            sqlx::query!(
                r#"
            SELECT
                guid,
                name,
                password
            FROM
                user
            WHERE
                name = ?
        "#,
                username
            )
            .fetch_one(&mut *conn.conn)
            .await
            .ok()
        );

        let dbpi = DatabaseUserPasswordInfo {
            password: res.password,
            username: res.name,
            user_id: res.guid,
        };

        (conn, Some(dbpi))
    }

    pub async fn get_legacy_address_book(&self, user_id: UserId) -> Option<AddressBook> {
        let mut conn = self.pool.acquire().await.unwrap();

        let res = sqlx::query!(
            r#"
            SELECT
                ab as "ab!: String"
            FROM
                ab_legacy
            WHERE
                user_guid = ?
        "#,
            user_id
        )
        .fetch_one(&mut *conn)
        .await
        .ok()?;

        let ab = AddressBook {
            ab: res.ab,
            ..Default::default()
        };

        Some(ab)
    }

    // Update user password
    // first check if password is correct
    // if correct, update password
    // if not correct, return error
    pub async fn update_user_password(
        &self,
        username: String,
        old_password: String,
        new_password: String,
    ) -> Option<()> {
        let conn = DatabaseConnection {
            conn: self.pool.acquire().await.unwrap(),
        };
        let (_, dbpi) = self
            .get_user_hashed_password_with_username(conn, username)
            .await;

        if dbpi.is_none() {
            return None;
        }

        let dbpi = dbpi.unwrap();
        let user_id = dbpi.user_id.clone();
        let old_password_info = UserPasswordInfo::from_password(old_password.as_str());
        if !old_password_info.check(&dbpi) {
            return None;
        }
        let new_password_hashed = UserPasswordInfo::hash_password(new_password.as_str());
        let mut tx = self.pool.begin().await.unwrap();
        let res = sqlx::query!(
            r#"
            UPDATE
                user
            SET
                password = ?
            WHERE
                guid = ? AND password = ?
        "#,
            new_password_hashed,
            user_id,
            dbpi.password
        )
        .execute(&mut *tx)
        .await
        .ok()?
        .rows_affected();
        tx.commit().await.ok()?;
        if res == 0 {
            return None;
        }
        Some(())
    }

    // reset user password
    pub async fn reset_user_password(&self, username: String, new_password: String) -> Option<()> {
        let new_password_hashed = UserPasswordInfo::hash_password(new_password.as_str());
        let mut tx = self.pool.begin().await.unwrap();
        let res = sqlx::query!(
            r#"
            UPDATE
                user
            SET
                password = ?
            WHERE
                name = ?
        "#,
            new_password_hashed,
            username
        )
        .execute(&mut *tx)
        .await
        .ok()?
        .rows_affected();
        tx.commit().await.ok()?;
        if res == 0 {
            return None;
        }
        Some(())
    }

    pub async fn update_legacy_address_books(
        &self,
        mut values: Vec<(UserId, AddressBook)>,
    ) -> Option<()> {
        let mut tx = self.pool.begin().await.unwrap();

        let mut query_builder: QueryBuilder<Sqlite> = QueryBuilder::new(
            // Note the trailing space; most calls to `QueryBuilder` don't automatically insert
            // spaces as that might interfere with identifiers or quoted strings where exact
            // values may matter.
            "INSERT OR REPLACE INTO ab_legacy (user_guid, ab) ",
        );

        let values_count = values.len() as u64;

        // Note that `.into_iter()` wasn't needed here since `users` is already an iterator.
        query_builder.push_values(values.drain(..), |mut b, value| {
            b.push_bind(value.0).push_bind(value.1.ab);
        });

        let query = query_builder.build();

        let res = query.execute(&mut *tx).await.ok()?.rows_affected();

        if res != values_count {
            return None;
        }

        tx.commit().await.ok()?;

        Some(())
    }

    pub async fn ui_get_all_users(&self) -> Option<Vec<types::UserInfo>> {
        let mut conn = self.pool.acquire().await.unwrap();
        let res = sqlx::query_as!(
            types::UserInfo,
            r#"
            SELECT
                user.guid as id,
                user.status as "active!: bool",
                user.role as "admin!: bool",
                user.name as username,
                user.password,
                ab_legacy.ab as "address_book!: String"
            FROM
                user
                LEFT JOIN ab_legacy
                    ON ab_legacy.user_guid = user.guid
            "#
        )
        .fetch_all(&mut *conn)
        .await
        .ok()?;

        Some(res)
    }

    pub async fn ui_get_user_info(&self, username: String) -> Option<types::UserInfo> {
        let mut conn = self.pool.acquire().await.unwrap();
        let res = sqlx::query_as!(
            types::UserInfo,
            r#"
            SELECT
                user.guid as id,
                user.status as "active!: bool",
                user.role as "admin!: bool",
                user.name as username,
                user.password,
                ab_legacy.ab as "address_book!: String" 
            FROM
                user
                LEFT JOIN ab_legacy
                    ON ab_legacy.user_guid = user.guid
            WHERE
                user.name = ?
            "#,
            username
        )
        .fetch_one(&mut *conn)
        .await
        .ok()?;

        Some(res)
    }

    pub async fn create_user(
        &self,
        username: String,
        password: String,
        admin: bool,
    ) -> Option<UserId> {
        let password_hashed = UserPasswordInfo::hash_password(password.as_str());
        let mut tx = self.pool.begin().await.unwrap();
        let _res = sqlx::query!(
            r#"
            INSERT INTO
                user (status, role, name, password)
            VALUES
                (1, ?, ?, ?)
        "#,
            admin,
            username,
            password_hashed
        )
        .execute(&mut *tx)
        .await
        .ok()?;

        let user_id: (Vec<u8>,) = sqlx::query_as("SELECT last_insert_rowid()")
            .fetch_one(&mut *tx)
            .await
            .ok()?;

        tx.commit().await.ok()?;
        Some(user_id.0 as UserId)
    }

    /// Delete a user and its address book
    pub async fn delete_user(&self, uuid: &str) -> Option<()> {
        let mut tx = self.pool.begin().await.unwrap();
        let user_id = Uuid::parse_str(uuid);
        if user_id.is_err() {
            log::error!("delete user error: {:?}", uuid);
            return None;
        }
        let user_id = user_id.unwrap().as_bytes().to_vec();
        let res = sqlx::query!(
            r#"
            DELETE FROM
                user
            WHERE
                guid = ?;
            DELETE FROM
                ab_legacy
            WHERE
                user_guid = ?;
            DELETE FROM
                ab
            WHERE
                owner = ?;
        "#,
            user_id,
            user_id,
            user_id
        )
        .execute(&mut *tx)
        .await
        .ok()?
        .rows_affected();
        tx.commit().await.ok()?;
        if res == 0 {
            return None;
        }
        Some(())
    }

    pub async fn update_systeminfo(&self, mut systeminfo: utils::SystemInfo) -> Option<()> {
        let uuid = BASE64_STANDARD.decode(systeminfo.uuid.as_deref()?).ok()?;
        if uuid.is_empty() {
            return None;
        }

        let mut tx = self.pool.begin().await.ok()?;
        // Cloned hosts can share a UUID. Accept an ID-less report only for a single match.
        let matches: Vec<(Vec<u8>, sqlx::types::Json<utils::SystemInfo>)> = match &systeminfo.id {
            Some(id) => sqlx::query_as("SELECT guid, info FROM peer WHERE id = ? AND uuid = ?")
                .bind(id)
                .bind(&uuid),
            None => {
                sqlx::query_as("SELECT guid, info FROM peer WHERE uuid = ? LIMIT 2").bind(&uuid)
            }
        }
        .fetch_all(&mut *tx)
        .await
        .ok()?;
        let [(guid, previous)] = matches.as_slice() else {
            return None;
        };

        // hbbs records the peer's observed address.
        systeminfo.ip = previous.ip.as_deref().map(utils::normalize_ip);
        let result = sqlx::query("UPDATE peer SET info = ? WHERE guid = ?")
            .bind(sqlx::types::Json(systeminfo))
            .bind(guid)
            .execute(&mut *tx)
            .await
            .ok()?;
        if result.rows_affected() != 1 {
            return None;
        }
        tx.commit().await.ok()
    }

    pub async fn update_heartbeat(&self, heartbeat: utils::HeartbeatRequest) -> Option<()> {
        let uuid = BASE64_STANDARD.decode(&heartbeat.uuid).ok()?;
        match self
            .record_heartbeat(&heartbeat.id, &uuid, &heartbeat.conns)
            .await
        {
            Ok(true) => Some(()),
            Ok(false) => None,
            Err(err) => {
                log::debug!("update_heartbeat error: {err}");
                None
            }
        }
    }

    async fn record_heartbeat(
        &self,
        id: &str,
        uuid: &[u8],
        conns: &[i64],
    ) -> Result<bool, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        // Use the previous heartbeat before refreshing the host. Allow time for a new
        // connection to appear in the live list, which idle hosts omit entirely.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE conn_history AS a SET ended_at = {}
             FROM peer AS p
             WHERE a.device_id = ?1 AND p.id = ?1 AND p.uuid = ?2
               AND a.ended_at IS NULL AND a.started_at < datetime('now', '-60 seconds')
               AND a.conn_id NOT IN (SELECT value FROM json_each(?3))",
            crate::audit::LAST_OBSERVATION_SQL
        )))
        .bind(id)
        .bind(uuid)
        .bind(sqlx::types::Json(conns))
        .execute(&mut *tx)
        .await?;
        let result = sqlx::query(
            "UPDATE peer SET last_online = current_timestamp WHERE id = ? AND uuid = ?",
        )
        .bind(id)
        .bind(uuid)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn get_user_for_oauth2(
        &self,
        identity: &oauth2::oauth_provider::OAuthResponse,
    ) -> Option<(UserId, String, DatabaseUserInfo)> {
        let mut tx = self.pool.begin().await.ok()?;
        // Serialize the name check and insert with other account creation and identity linking.
        let user_id = Uuid::new_v4().as_bytes().to_vec();
        let enabled = env::var("OAUTH2_CREATE_USER").as_deref() == Ok("1");
        let email_opt = {
            let trimmed = identity.email.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        };
        let inserted = sqlx::query(
            "INSERT INTO user (guid, grp, team, status, role, name, email, password)
             SELECT ?, (SELECT guid FROM grp WHERE name = 'Default'),
                       (SELECT guid FROM team WHERE name = 'Default'), ?, 0, ?, ?, ''
             WHERE ? <> 'admin' COLLATE NOCASE
               AND NOT EXISTS (SELECT 1 FROM user WHERE name = ? COLLATE NOCASE)
               AND NOT EXISTS (SELECT 1 FROM oauth_identity WHERE issuer = ? AND subject = ?)",
        )
        .bind(&user_id)
        .bind(enabled)
        .bind(&identity.username)
        .bind(&email_opt)
        .bind(&identity.username)
        .bind(&identity.username)
        .bind(&identity.issuer)
        .bind(&identity.subject)
        .execute(&mut *tx)
        .await
        .ok()?;
        if inserted.rows_affected() == 1 {
            sqlx::query("INSERT INTO oauth_identity (issuer, subject, user) VALUES (?, ?, ?)")
                .bind(&identity.issuer)
                .bind(&identity.subject)
                .bind(&user_id)
                .execute(&mut *tx)
                .await
                .ok()?;
            sqlx::query(
                "INSERT INTO ab (guid, name, owner, personal, info) VALUES (?, ?, ?, 1, '{}')",
            )
            .bind(Uuid::new_v4().as_bytes().to_vec())
            .bind(format!("{}'s Personal Address Book", identity.username))
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .ok()?;
        }

        let (user_id, name, active, admin): (UserId, String, bool, bool) = sqlx::query_as(
            "SELECT u.guid, u.name, u.status = 1, u.role = 1
             FROM oauth_identity i JOIN user u ON u.guid = i.user
             WHERE i.issuer = ? AND i.subject = ?",
        )
        .bind(&identity.issuer)
        .bind(&identity.subject)
        .fetch_optional(&mut *tx)
        .await
        .ok()??;
        tx.commit().await.ok()?;
        Some((user_id, name, DatabaseUserInfo { active, admin }))
    }

    pub async fn oauth2_auto_enable_config(&self) -> Result<(bool, bool), String> {
        if let Ok(raw) = env::var("OAUTH2_CREATE_USER") {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return match trimmed.to_ascii_lowercase().as_str() {
                    "1" | "true" | "yes" => Ok((true, true)),
                    "0" | "false" | "no" => Ok((false, true)),
                    _ => Err(format!(
                        "Invalid OAUTH2_CREATE_USER environment value '{trimmed}'."
                    )),
                };
            }
        }
        let db_val: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key = 'oauth2_create_user'")
                .fetch_optional(&self.pool)
                .await
                .map_err(|err| {
                    log::error!("Failed to read oauth2_create_user setting: {err}");
                    "Database error reading OAuth2 settings.".to_string()
                })?;
        match db_val.as_deref().map(str::trim) {
            None | Some("") => Ok((true, false)),
            Some(v) => match v.to_ascii_lowercase().as_str() {
                "1" | "true" | "yes" => Ok((true, false)),
                "0" | "false" | "no" => Ok((false, false)),
                _ => Err(format!("Invalid oauth2_create_user setting value '{v}'.")),
            },
        }
    }

    pub async fn set_oauth2_auto_enable(&self, enabled: bool) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES ('oauth2_create_user', ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(if enabled { "1" } else { "0" })
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn oauth2_auto_link_by_email(&self) -> bool {
        let db_val: Option<String> = sqlx::query_scalar(
            "SELECT value FROM settings WHERE key = 'oauth2_auto_link_by_email'",
        )
        .fetch_optional(&self.pool)
        .await
        .ok()
        .flatten();
        matches!(
            db_val
                .as_deref()
                .map(|v| v.trim().to_ascii_lowercase())
                .as_deref(),
            Some("1" | "true" | "yes")
        )
    }

    pub async fn set_oauth2_auto_link_by_email(&self, enabled: bool) -> Result<(), sqlx::Error> {
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES ('oauth2_auto_link_by_email', ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(if enabled { "1" } else { "0" })
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Production OAuth2 user resolution & safe auto-provisioning.
    /// Never takes over an existing local user unless `oauth2_auto_link_by_email` is explicitly enabled
    /// and a single active account matches the verified email.
    pub async fn resolve_oauth2_user(
        &self,
        identity: &oauth2::oauth_provider::OAuthResponse,
    ) -> Result<(UserId, String, String, DatabaseUserInfo), String> {
        let (auto_enable, _) = self.oauth2_auto_enable_config().await?;
        let auto_link_by_email = self.oauth2_auto_link_by_email().await;
        let mut tx = self.pool.begin().await.map_err(|err| {
            log::error!("Failed to begin OAuth2 resolution transaction: {err}");
            "Internal database error during sign-in.".to_string()
        })?;

        // 1. Existing bound identity always wins (even if provider changed display name).
        let existing: Option<(UserId, String, Option<String>, bool, bool)> = sqlx::query_as(
            "SELECT u.guid, u.name, u.email, u.status = 1, u.role = 1
             FROM oauth_identity i JOIN user u ON u.guid = i.user
             WHERE i.issuer = ? AND i.subject = ?",
        )
        .bind(&identity.issuer)
        .bind(&identity.subject)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| {
            log::error!("Failed to query oauth_identity: {err}");
            "Internal database error during sign-in.".to_string()
        })?;

        if let Some((user_id, name, email, active, admin)) = existing {
            tx.commit().await.map_err(|err| {
                log::error!("Failed to commit OAuth2 lookup tx: {err}");
                "Internal database error during sign-in.".to_string()
            })?;
            if !active {
                return Err(
                    "Your account is disabled or pending administrator approval.".to_string(),
                );
            }
            return Ok((
                user_id,
                name,
                email.unwrap_or_default(),
                DatabaseUserInfo { active, admin },
            ));
        }

        // 1b. Optional admin-enabled auto-linking by unique matching email for existing active accounts.
        let trimmed_email_link = identity.email.trim();
        if auto_link_by_email && !trimmed_email_link.is_empty() {
            let matches: Vec<(UserId, String, Option<String>, bool, bool)> = sqlx::query_as(
                "SELECT guid, name, email, status = 1, role = 1
                 FROM user
                 WHERE email = ? COLLATE NOCASE",
            )
            .bind(trimmed_email_link)
            .fetch_all(&mut *tx)
            .await
            .map_err(|err| {
                log::error!("Failed to look up user by email during OAuth2 auto-link: {err}");
                "Internal database error during sign-in.".to_string()
            })?;

            if matches.len() == 1 {
                let (user_id, name, email, active, admin) = matches.into_iter().next().unwrap();
                if active {
                    let already_has_issuer: bool = sqlx::query_scalar(
                        "SELECT EXISTS(SELECT 1 FROM oauth_identity WHERE user = ? AND issuer = ?)",
                    )
                    .bind(&user_id)
                    .bind(&identity.issuer)
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap_or(true);
                    if !already_has_issuer {
                        sqlx::query(
                            "INSERT INTO oauth_identity (issuer, subject, user) VALUES (?, ?, ?)",
                        )
                        .bind(&identity.issuer)
                        .bind(&identity.subject)
                        .bind(&user_id)
                        .execute(&mut *tx)
                        .await
                        .map_err(|err| {
                            log::error!(
                                "Failed to auto-link oauth_identity by email for '{name}': {err}"
                            );
                            "Failed to link OAuth2 identity.".to_string()
                        })?;
                        tx.commit().await.map_err(|err| {
                            log::error!("Failed to commit OAuth2 email auto-link tx: {err}");
                            "Internal database error during sign-in.".to_string()
                        })?;
                        return Ok((
                            user_id,
                            name,
                            email.unwrap_or_default(),
                            DatabaseUserInfo { active, admin },
                        ));
                    }
                }
            }
        }

        // 2. Unbound identity: validate username and refuse reserved privileged names.
        let base_name = identity.username.trim();
        if base_name.is_empty() {
            return Err("OAuth2 provider did not return a valid username.".to_string());
        }
        if base_name.eq_ignore_ascii_case("admin")
            || base_name.eq_ignore_ascii_case("administrator")
            || base_name.eq_ignore_ascii_case("root")
            || base_name.eq_ignore_ascii_case("system")
        {
            return Err(format!(
                "Username '{}' is reserved. Link your OAuth2 account from User Settings or sign in with another username.",
                base_name
            ));
        }

        // 3. Allocate a unique username without ever hijacking an existing account.
        let base_trimmed: String = base_name.chars().take(80).collect();
        let mut final_name = base_trimmed.clone();
        let mut found_free_name = false;
        for suffix in 1u32..=100 {
            let candidate = if suffix == 1 {
                base_trimmed.clone()
            } else {
                format!("{base_trimmed}-{suffix}")
            };
            let occupied: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM user WHERE name = ? COLLATE NOCASE)",
            )
            .bind(&candidate)
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| {
                log::error!("Failed to check username occupancy during OAuth2 sign-in: {err}");
                "Internal database error during sign-in.".to_string()
            })?;
            if !occupied {
                final_name = candidate;
                found_free_name = true;
                break;
            }
        }
        if !found_free_name {
            return Err(
                "Could not allocate a unique username for this OAuth2 account.".to_string(),
            );
        }

        // 4. Store email only when non-empty and unused (email never establishes identity).
        let trimmed_email = identity.email.trim();
        let email_to_store: Option<String> = if trimmed_email.is_empty() {
            None
        } else {
            let email_used: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM user WHERE email = ? COLLATE NOCASE)",
            )
            .bind(trimmed_email)
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| {
                log::error!("Failed to check email uniqueness during OAuth2 sign-in: {err}");
                "Internal database error during sign-in.".to_string()
            })?;
            if email_used {
                None
            } else {
                Some(trimmed_email.to_string())
            }
        };

        // 5. Resolve bootstrap team and group by GUID (falling back to 'Default' name).
        let default_team: Vec<u8> = sqlx::query_scalar(
            "SELECT guid FROM team WHERE guid = X'018f255622f77778a006702ca5c23714'
             UNION ALL
             SELECT guid FROM team WHERE name = 'Default'
             LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| {
            log::error!("Failed to look up default team during OAuth2 sign-in: {err}");
            "Server configuration error: default tenant not found.".to_string()
        })?
        .ok_or_else(|| "Server configuration error: default tenant not found.".to_string())?;

        let default_grp: Vec<u8> = sqlx::query_scalar(
            "SELECT guid FROM grp WHERE guid = X'018f255622fb73ee9afdbbcdc0cc387b'
             UNION ALL
             SELECT guid FROM grp WHERE team = ? AND name = 'Default'
             LIMIT 1",
        )
        .bind(&default_team)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| {
            log::error!("Failed to look up default group during OAuth2 sign-in: {err}");
            "Server configuration error: default group not found.".to_string()
        })?
        .ok_or_else(|| "Server configuration error: default group not found.".to_string())?;

        let user_id = Uuid::new_v4().as_bytes().to_vec();
        sqlx::query(
            "INSERT INTO user (guid, grp, team, status, role, name, email, password)
             VALUES (?, ?, ?, ?, 0, ?, ?, '')",
        )
        .bind(&user_id)
        .bind(&default_grp)
        .bind(&default_team)
        .bind(if auto_enable { 1i32 } else { 0i32 })
        .bind(&final_name)
        .bind(&email_to_store)
        .execute(&mut *tx)
        .await
        .map_err(|err| {
            log::error!("Failed to create OAuth2 user '{}': {err}", final_name);
            "Failed to create account for OAuth2 user.".to_string()
        })?;

        sqlx::query("INSERT INTO oauth_identity (issuer, subject, user) VALUES (?, ?, ?)")
            .bind(&identity.issuer)
            .bind(&identity.subject)
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .map_err(|err| {
                log::error!("Failed to bind oauth_identity for '{}': {err}", final_name);
                "Failed to link OAuth2 identity.".to_string()
            })?;

        let mut ab_name = format!("{}'s Personal Address Book", final_name);
        let ab_exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ab WHERE name = ?)")
            .bind(&ab_name)
            .fetch_one(&mut *tx)
            .await
            .unwrap_or(false);
        if ab_exists {
            let short = &Uuid::new_v4().simple().to_string()[..8];
            ab_name = format!("{}'s Personal Address Book ({short})", final_name);
        }
        let ab_has_team: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('ab') WHERE name = 'team_guid'",
        )
        .fetch_one(&mut *tx)
        .await
        .unwrap_or(0);
        let ab_guid = Uuid::new_v4().as_bytes().to_vec();
        if ab_has_team > 0 {
            sqlx::query(
                "INSERT INTO ab (guid, name, owner, personal, info, team_guid) VALUES (?, ?, ?, 1, '{}', ?)",
            )
            .bind(&ab_guid)
            .bind(&ab_name)
            .bind(&user_id)
            .bind(&default_team)
            .execute(&mut *tx)
            .await
        } else {
            sqlx::query(
                "INSERT INTO ab (guid, name, owner, personal, info) VALUES (?, ?, ?, 1, '{}')",
            )
            .bind(&ab_guid)
            .bind(&ab_name)
            .bind(&user_id)
            .execute(&mut *tx)
            .await
        }
        .map_err(|err| {
            log::error!(
                "Failed to create personal address book for OAuth2 user '{}': {err}",
                final_name
            );
            "Failed to initialize personal address book.".to_string()
        })?;

        tx.commit().await.map_err(|err| {
            log::error!("Failed to commit OAuth2 provisioning tx: {err}");
            "Internal database error during sign-in.".to_string()
        })?;

        if !auto_enable {
            return Err("Account created and waiting for administrator approval.".to_string());
        }

        Ok((
            user_id,
            final_name,
            email_to_store.unwrap_or_default(),
            DatabaseUserInfo {
                active: true,
                admin: false,
            },
        ))
    }

    pub async fn link_oauth2_identity(
        &self,
        target_user: &UserId,
        identity: &oauth2::oauth_provider::OAuthResponse,
    ) -> Result<(), String> {
        let mut tx = self.pool.begin().await.map_err(|err| {
            log::error!("Failed to begin OAuth2 link tx: {err}");
            "Internal database error while linking OAuth2 account.".to_string()
        })?;

        let active: Option<bool> = sqlx::query_scalar("SELECT status = 1 FROM user WHERE guid = ?")
            .bind(target_user)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|err| {
                log::error!("Failed to look up target user for OAuth2 link: {err}");
                "Internal database error while linking OAuth2 account.".to_string()
            })?;
        if active != Some(true) {
            return Err("Target account is missing or disabled.".to_string());
        }

        let existing_owner: Option<UserId> =
            sqlx::query_scalar("SELECT user FROM oauth_identity WHERE issuer = ? AND subject = ?")
                .bind(&identity.issuer)
                .bind(&identity.subject)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|err| {
                    log::error!("Failed to check existing OAuth2 identity: {err}");
                    "Internal database error while linking OAuth2 account.".to_string()
                })?;

        if let Some(owner) = existing_owner {
            if owner == *target_user {
                tx.commit().await.ok();
                return Ok(());
            }
            let owner_name: Option<String> =
                sqlx::query_scalar("SELECT name FROM user WHERE guid = ?")
                    .bind(&owner)
                    .fetch_optional(&mut *tx)
                    .await
                    .ok()
                    .flatten();
            return match owner_name {
                Some(name) => Err(format!(
                    "This OAuth2 identity is already linked to account '{name}'. Unlink it from that account or delete it first."
                )),
                None => Err("This OAuth2 identity is already linked to another user.".to_string()),
            };
        }

        sqlx::query("INSERT INTO oauth_identity (issuer, subject, user) VALUES (?, ?, ?)")
            .bind(&identity.issuer)
            .bind(&identity.subject)
            .bind(target_user)
            .execute(&mut *tx)
            .await
            .map_err(|err| {
                log::error!("Failed to insert oauth_identity link: {err}");
                "Failed to link OAuth2 identity.".to_string()
            })?;

        tx.commit().await.map_err(|err| {
            log::error!("Failed to commit OAuth2 link tx: {err}");
            "Internal database error while linking OAuth2 account.".to_string()
        })?;
        Ok(())
    }

    pub async fn list_oauth_identities(
        &self,
        user_id: &UserId,
    ) -> Result<Vec<utils::OauthIdentityItem>, sqlx::Error> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT issuer, subject FROM oauth_identity WHERE user = ? ORDER BY issuer, subject",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(issuer, subject)| utils::OauthIdentityItem {
                issuer,
                subject,
                created_at: String::new(),
            })
            .collect())
    }

    pub async fn unlink_oauth_identity(
        &self,
        user_id: &UserId,
        issuer: &str,
        subject: &str,
        allow_last_method: bool,
    ) -> Result<(), String> {
        let mut tx = self.pool.begin().await.map_err(|err| {
            log::error!("Failed to begin OAuth2 unlink tx: {err}");
            "Internal database error.".to_string()
        })?;

        let password: Option<String> =
            sqlx::query_scalar("SELECT password FROM user WHERE guid = ?")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|err| {
                    log::error!("Failed to read user password before OAuth2 unlink: {err}");
                    "Internal database error.".to_string()
                })?;
        let Some(password) = password else {
            return Err("User not found.".to_string());
        };
        let has_password = !password.is_empty() && password != "!setup-required";
        let identity_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM oauth_identity WHERE user = ?")
                .bind(user_id)
                .fetch_one(&mut *tx)
                .await
                .unwrap_or(0);
        if !allow_last_method && !has_password && identity_count <= 1 {
            return Err("Cannot unlink the last sign-in method. Set a password first.".to_string());
        }

        let res =
            sqlx::query("DELETE FROM oauth_identity WHERE user = ? AND issuer = ? AND subject = ?")
                .bind(user_id)
                .bind(issuer)
                .bind(subject)
                .execute(&mut *tx)
                .await
                .map_err(|err| {
                    log::error!("Failed to delete oauth_identity: {err}");
                    "Internal database error.".to_string()
                })?;
        if res.rows_affected() == 0 {
            return Err("OAuth2 identity not found.".to_string());
        }

        // Revoke active sessions for the affected user.
        sqlx::query("DELETE FROM api_session WHERE user = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .ok();

        tx.commit().await.map_err(|err| {
            log::error!("Failed to commit OAuth2 unlink tx: {err}");
            "Internal database error.".to_string()
        })?;
        Ok(())
    }

    pub async fn get_personal_address_book(&self, user_id: UserId) {
        let mut conn = self.pool.acquire().await.unwrap();

        let _res = sqlx::query!(
            r#"
            SELECT
                guid
            FROM
                ab
            WHERE
                owner = ?
                AND personal = 1
        "#,
            user_id
        )
        .fetch_one(&mut *conn)
        .await
        .ok();
    }

    /// Get the personal address book guid for a user
    /// if the user is inactive (status != 1) return None
    pub async fn get_ab_personal_guid(&self, user_id: UserId) -> Option<String> {
        let mut conn = self.pool.acquire().await.unwrap();

        let res = sqlx::query!(
            r#"
            SELECT
                a.guid
            FROM
                ab as a, user as u
            WHERE
                u.guid = ?
                AND a.personal = 1
                AND a.owner = u.guid
                AND u.status = 1
        "#,
            user_id
        )
        .fetch_one(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("get_ab_personal_guid error: {:?}", res);
            return None;
        }

        let res = res.unwrap();
        let guid_u8: Result<[u8; 16], _> = res.guid.try_into();
        if guid_u8.is_err() {
            log::error!("get_ab_personal_guid error: {:?}", guid_u8);
            return None;
        }
        let guid_u8: [u8; 16] = guid_u8.unwrap();
        let guid = Uuid::from_bytes(guid_u8).to_string();
        Some(guid)
    }

    /// Add a peer to the address book
    pub async fn add_peer_to_ab(&self, ab: &str, ab_peer: AbPeer) -> Option<()> {
        let mut conn = self.pool.acquire().await.unwrap();
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("add_peer_to_ab error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let ab_peer_guid = Uuid::new_v4().as_bytes().to_vec();
        let ab_peer_json = rocket::serde::json::to_string(&ab_peer).unwrap();
        let res = sqlx::query!(
            r#"
            -- Deleting the entry would revoke account access on alias or tag edits.
            INSERT OR IGNORE INTO ab_peer (
                guid,
                ab,
                peer,
                id,
                note,
                created_at,
                info
                )
                VALUES (?, ?, (select guid from peer where id = ?), ?, ?, current_timestamp, ?)
            ON CONFLICT(ab, id) DO UPDATE SET
                peer = excluded.peer, info = excluded.info, deleted_at = NULL
        "#,
            ab_peer_guid,
            ab_guid,
            ab_peer.id,
            ab_peer.id,
            "",
            ab_peer_json
        )
        .execute(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("add_peer_to_ab error: {:?}", res);
            return None;
        }
        Some(())
    }

    pub async fn get_peers_from_ab(&self, ab: &str) -> Option<Vec<AbPeer>> {
        let mut conn = self.pool.acquire().await.unwrap();
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("get_peers_from_ab error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query!(
            r#"
            SELECT ap.info, p.info AS "live_info?: String"
            FROM ab_peer ap
            LEFT JOIN ab a ON a.guid = ap.ab AND a.personal = 1
            LEFT JOIN peer p ON p.guid = ap.peer AND p.id = ap.id COLLATE BINARY
                            AND p.user = a.owner AND p.status = 1
            WHERE ap.ab = ?
        "#,
            ab_guid
        )
        .fetch_all(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("get_peers_from_ab error: {:?}", res);
            return None;
        }
        let res = res.unwrap();
        let mut ab_peers = Vec::new();
        for row in res {
            let mut ab_peer: AbPeer = rocket::serde::json::from_str(&row.info).unwrap();
            // A host can report system information after its first login.
            if let Some(raw) = row.live_info {
                match serde_json::from_str::<utils::PeerInfo>(&raw) {
                    Ok(info) => Self::fill_missing_host_info(&mut ab_peer, info),
                    Err(err) => log::trace!("Invalid peer system information: {err}"),
                }
            }
            ab_peers.push(ab_peer);
        }
        Some(ab_peers)
    }

    fn fill_missing_host_info(peer: &mut AbPeer, info: utils::PeerInfo) {
        let platform = match crate::dashboard::normalize_os_label(info.os.as_deref()) {
            "macOS" => Some("Mac OS".to_owned()),
            "Unreported" | "Other" => None,
            label => Some(label.to_owned()),
        };
        for (saved, live) in [
            (&mut peer.hostname, info.hostname),
            (&mut peer.username, info.username),
            (&mut peer.platform, platform),
        ] {
            if saved.as_deref().unwrap_or_default().trim().is_empty() {
                if let Some(value) = live.filter(|v| !v.trim().is_empty()) {
                    *saved = Some(value);
                }
            }
        }
    }

    pub async fn delete_peer_from_ab(&self, ab: &str, id: &str) -> Option<()> {
        let mut conn = self.pool.acquire().await.unwrap();
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("delete_peer_from_ab error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query!(
            r#"
            DELETE FROM ab_peer WHERE ab = ? AND id = ?
        "#,
            ab_guid,
            id
        )
        .execute(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("delete_peer_from_ab error: {:?}", res);
            return None;
        }
        Some(())
    }

    pub async fn get_ab_peer(&self, ab: &str, id: &str) -> Option<AbPeer> {
        let mut conn = self.pool.acquire().await.unwrap();
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("get_ab_peer error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query!(
            r#"
            SELECT
                info
            FROM
                ab_peer
            WHERE
                ab_peer.ab = ? AND ab_peer.id = ?
        "#,
            ab_guid,
            id
        )
        .fetch_one(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("get_ab_peer error: {:?}", res);
            return None;
        }
        let res = res.unwrap();
        let ab_peer: AbPeer = rocket::serde::json::from_str(&res.info).unwrap();
        Some(ab_peer)
    }

    pub async fn add_tag_to_ab(&self, ab: &str, tag: AbTag) -> Option<()> {
        let mut conn = self.pool.acquire().await.unwrap();
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("add_tag_to_ab error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query!(
            r#"
            DELETE FROM ab_tag WHERE ab = ? AND name = ?;
            INSERT OR IGNORE INTO ab_tag (ab, name, color) VALUES (?, ?, ?)
        "#,
            ab_guid,
            tag.name,
            ab_guid,
            tag.name,
            tag.color
        )
        .execute(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("add_tag_to_ab error: {:?}", res);
            return None;
        }
        Some(())
    }

    pub async fn get_ab_tags(&self, ab: &str) -> Option<Vec<AbTag>> {
        let mut conn = self.pool.acquire().await.unwrap();
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("get_ab_tags error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query!(
            r#"
            SELECT
                name,
                color
            FROM
                ab_tag
            WHERE
                ab = ?
        "#,
            ab_guid
        )
        .fetch_all(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("get_ab_tags error: {:?}", res);
            return None;
        }
        let res = res.unwrap();
        let mut ab_tags = Vec::new();
        for row in res {
            let ab_tag = AbTag {
                name: row.name,
                color: row.color as u32,
            };
            ab_tags.push(ab_tag);
        }
        Some(ab_tags)
    }

    pub async fn get_ab_tag(&self, ab: &str, tag: &str) -> Option<AbTag> {
        let mut conn = self.pool.acquire().await.unwrap();
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("get_ab_tag error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query!(
            r#"
            SELECT
                name,
                color
            FROM
                ab_tag
            WHERE
                ab = ?
                AND name = ?
        "#,
            ab_guid,
            tag
        )
        .fetch_all(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("get_ab_tags error: {:?}", res);
            return None;
        }
        let res = res.unwrap();
        if res.len() == 0 {
            return None;
        }
        let ab_tag = AbTag {
            name: res[0].name.clone(),
            color: res[0].color as u32,
        };
        Some(ab_tag)
    }

    pub async fn rename_ab_tag(&self, ab: &str, old_name: &str, tag: AbTag) -> Option<()> {
        let mut conn = self.pool.acquire().await.unwrap();
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("rename_ab_tag error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query!(
            r#"
            UPDATE ab_tag SET name = ?, color = ? WHERE ab = ? AND name = ?
        "#,
            tag.name,
            tag.color,
            ab_guid,
            old_name
        )
        .execute(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("rename_ab_tag error: {:?}", res);
            return None;
        }
        Some(())
    }

    pub async fn delete_tag_from_ab(&self, ab: &str, tag: &str) -> Option<()> {
        let mut conn = self.pool.acquire().await.unwrap();
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("delete_tag_from_ab error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query!(
            r#"
            DELETE FROM ab_tag WHERE ab = ? AND name = ?
        "#,
            ab_guid,
            tag
        )
        .execute(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("delete_tag_from_ab error: {:?}", res);
            return None;
        }
        Some(())
    }

    pub async fn add_user(
        &self,
        name: String,
        password: String,
        email: String,
        is_admin: bool,
        group_name: String,
    ) -> Option<()> {
        let mut conn = self.pool.acquire().await.unwrap();
        let user_guid = Uuid::new_v4().as_bytes().to_vec();
        // Create a personal address book name based on the user name
        let ab_name = format!("{}'s Personal Address Book", name);
        // Check if the group exists
        let res = sqlx::query!(
            r#"
            SELECT
                guid
            FROM
                grp
            WHERE
                name = ?
        "#,
            group_name
        )
        .fetch_all(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("add_user error: {:?}", res);
            return None;
        }
        let res = res.unwrap();
        if res.len() == 0 {
            return None;
        }
        let group_guid: Vec<u8> = res[0].guid.clone();
        let ab_guid = Uuid::new_v4().as_bytes().to_vec();
        let password_hashed = UserPasswordInfo::hash_password(password.as_str());
        let res = sqlx::query!(
            r#"
            INSERT OR IGNORE INTO user(guid, grp, team, status, role, name, password, email)
                VALUES (?,
                    ?,
                    (SELECT guid FROM team  WHERE name = 'Default'), 1, ?, ?, ?, ?);
            INSERT OR IGNORE INTO ab(guid, name, owner, personal, info)
                VALUES (?,?,?,1,'{}');
            "#,
            user_guid,
            group_guid,
            is_admin,
            name,
            password_hashed,
            email,
            ab_guid,
            ab_name,
            user_guid
        )
        .execute(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("add_user error: {:?}", res);
            return None;
        }
        Some(())
    }

    /// Change user status
    /// if status is 1, the user is active
    /// if status is 0, the user is inactive
    pub async fn user_change_status(&self, uuid: &str, status: u32) -> Option<()> {
        let mut conn = self.pool.acquire().await.unwrap();
        let guid = Uuid::parse_str(uuid);
        if guid.is_err() {
            log::error!("change_user_status error: {:?}", guid);
            return None;
        }
        let guid = guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query!(
            r#"
            UPDATE
                user
            SET
                status = ?
            WHERE
                guid = ?
        "#,
            status,
            guid
        )
        .execute(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("change_user_status error: {:?}", res);
            return None;
        }
        Some(())
    }

    /// Writes a consistent copy of the database to `path`, which must not exist (`VACUUM INTO`): safe while
    /// the server runs, and the copy has no `-wal` file.
    pub async fn backup_to(&self, path: &Path) -> Result<(), sqlx::Error> {
        sqlx::query("VACUUM INTO ?")
            .bind(path.to_string_lossy().into_owned())
            .execute(&self.pool)
            .await
            .map(|_| ())
    }

    /// Runs `SELECT 1`, bounded to 2 seconds.
    pub async fn ping(&self) -> bool {
        let query = sqlx::query("SELECT 1").execute(&self.pool);
        matches!(
            tokio::time::timeout(std::time::Duration::from_secs(2), query).await,
            Ok(Ok(_))
        )
    }

    pub async fn get_all_users(
        &self,
        name: Option<&str>,
        email: Option<&str>,
        current: u32,
        page_size: u32,
    ) -> Option<Vec<UserListResponse>> {
        let mut conn = self.pool.acquire().await.unwrap();
        let mut email_filter = "%";
        let mut name_filter = "%";
        if email.is_some() {
            email_filter = email.unwrap();
        }
        if name.is_some() {
            name_filter = name.unwrap();
        }
        let current = {
            if current < 1 {
                1
            } else {
                current
            }
        };
        let offset = ((current - 1) * page_size) as i32;
        let page_size = page_size as i32;

        let res = sqlx::query!(
            r#"
            SELECT
                user.guid as id,
                user.status as "active!: i32",
                user.role as "admin!: bool",
                user.name as username,
                user.email as email,
                user.note as note,
                grp.name as group_name
            FROM
                user
                LEFT JOIN grp
                    ON user.grp = grp.guid
            WHERE
                user.name LIKE ?
                AND user.email LIKE ?
            LIMIT ?
            OFFSET ?
        "#,
            name_filter,
            email_filter,
            page_size,
            offset
        )
        .fetch_all(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("get_all_users error: {:?}", res);
            return None;
        }
        let res = res.unwrap();
        let mut users: Vec<UserListResponse> = Vec::new();
        for row in res {
            let guid_u8: Result<[u8; 16], _> = row.id.try_into();
            if guid_u8.is_err() {
                log::error!("get_ab_personal_guid error: {:?}", guid_u8);
                return None;
            }
            let guid_u8: [u8; 16] = guid_u8.unwrap();
            let guid = Uuid::from_bytes(guid_u8).to_string();
            let user = UserListResponse {
                guid: guid,
                name: row.username,
                email: row.email.unwrap_or("".to_string()),
                note: row.note,
                status: row.active,
                is_admin: row.admin,
                group_name: row.group_name.unwrap_or("Defaut".to_string()),
                role: if row.admin { 1 } else { 0 },
                team_guid: String::new(),
                team_name: String::new(),
            };
            users.push(user);
        }
        Some(users)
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
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|err| format!("db error: {err}"))?;
        let user_guid = Uuid::new_v4().as_bytes().to_vec();
        let group_guid: Vec<u8> = sqlx::query_scalar(
            "SELECT guid FROM grp WHERE team = ? AND name = ?
             UNION ALL
             SELECT guid FROM grp WHERE team = ? AND name = 'Default'
             LIMIT 1",
        )
        .bind(&team_guid)
        .bind(&group_name)
        .bind(&team_guid)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| format!("group lookup error: {err}"))?
        .ok_or_else(|| format!("Group '{}' not found in target tenant.", group_name))?;

        let email_opt = {
            let trimmed = email.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        };
        let password_hashed = UserPasswordInfo::hash_password(password.as_str());
        let res = sqlx::query(
            "INSERT INTO user (guid, grp, team, status, role, name, password, email)
             VALUES (?, ?, ?, 1, ?, ?, ?, ?)",
        )
        .bind(&user_guid)
        .bind(&group_guid)
        .bind(&team_guid)
        .bind(role)
        .bind(&name)
        .bind(&password_hashed)
        .bind(&email_opt)
        .execute(&mut *tx)
        .await
        .map_err(|err| format!("Failed to create user: {err}"))?;
        if res.rows_affected() != 1 {
            return Err("User could not be created.".to_string());
        }

        let mut ab_name = format!("{}'s Personal Address Book", name);
        let ab_exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM ab WHERE team_guid = ? AND name = ?)")
                .bind(&team_guid)
                .bind(&ab_name)
                .fetch_one(&mut *tx)
                .await
                .unwrap_or(false);
        if ab_exists {
            let short = &Uuid::new_v4().simple().to_string()[..8];
            ab_name = format!("{}'s Personal Address Book ({short})", name);
        }
        sqlx::query(
            "INSERT INTO ab (guid, name, owner, personal, info, team_guid)
             VALUES (?, ?, ?, 1, '{}', ?)",
        )
        .bind(Uuid::new_v4().as_bytes().to_vec())
        .bind(&ab_name)
        .bind(&user_guid)
        .bind(&team_guid)
        .execute(&mut *tx)
        .await
        .map_err(|err| format!("Failed to create personal address book: {err}"))?;

        tx.commit()
            .await
            .map_err(|err| format!("commit error: {err}"))?;
        Ok(())
    }

    pub async fn user_update(
        &self,
        user_id: UserId,
        user_parameters: UpdateUserRequest,
    ) -> Option<()> {
        let password = user_parameters
            .password
            .as_deref()
            .filter(|p| !p.is_empty());
        let confirmation = user_parameters
            .confirm_password
            .as_deref()
            .filter(|p| !p.is_empty());
        if password != confirmation {
            return None;
        }
        let password_hash = password.map(UserPasswordInfo::hash_password);
        let target_team: Option<Vec<u8>> = user_parameters
            .team_guid
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .and_then(utils::uuid_into_guid);
        let effective_team: Vec<u8> = match target_team {
            Some(ref t) => t.clone(),
            None => sqlx::query_scalar("SELECT team FROM user WHERE guid = ?")
                .bind(&user_id)
                .fetch_optional(&self.pool)
                .await
                .ok()??,
        };
        let group = user_parameters.group_name.as_deref();
        // Preserve existing role 2/3 when legacy clients send is_admin: false without an explicit role.
        let explicit_role: Option<i32> = if let Some(r) = user_parameters.role {
            utils::UserRole::from_i64(r as i64).map(|ur| ur.as_i32())
        } else {
            match user_parameters.is_admin {
                Some(true) => Some(1),
                Some(false) => {
                    let cur: i64 = sqlx::query_scalar("SELECT role FROM user WHERE guid = ?")
                        .bind(&user_id)
                        .fetch_optional(&self.pool)
                        .await
                        .ok()??;
                    if cur == 1 {
                        Some(0)
                    } else {
                        None
                    }
                }
                None => None,
            }
        };

        let result = sqlx::query(
            "UPDATE user SET
                name = COALESCE(NULLIF(?, ''), name),
                email = CASE WHEN ? IS NULL THEN email WHEN trim(?) = '' THEN NULL ELSE trim(?) END,
                note = COALESCE(NULLIF(?, ''), note),
                password = COALESCE(?, password),
                status = COALESCE(?, status),
                role = COALESCE(?, role),
                team = COALESCE(?, team),
                grp = CASE
                    WHEN ? IS NOT NULL THEN (SELECT guid FROM grp WHERE team = ? AND name = ? LIMIT 1)
                    WHEN ? IS NOT NULL THEN (SELECT guid FROM grp WHERE team = ? AND name = 'Default' LIMIT 1)
                    ELSE grp
                END
             WHERE guid = ?
               AND (? IS NULL OR EXISTS (SELECT 1 FROM grp WHERE team = ? AND name = ?))",
        )
        .bind(user_parameters.name)
        .bind(&user_parameters.email)
        .bind(&user_parameters.email)
        .bind(&user_parameters.email)
        .bind(user_parameters.note)
        .bind(password_hash)
        .bind(user_parameters.status)
        .bind(explicit_role)
        .bind(&target_team)
        .bind(group)
        .bind(&effective_team)
        .bind(group)
        .bind(&target_team)
        .bind(&effective_team)
        .bind(user_id)
        .bind(group)
        .bind(&effective_team)
        .bind(group)
        .execute(&self.pool)
        .await
        .map_err(|e| log::warn!("cannot update user: {e}"))
        .ok()?;
        (result.rows_affected() == 1).then_some(())
    }

    pub async fn get_all_peers(&self) -> Option<Vec<Peer>> {
        let mut conn = self.pool.acquire().await.unwrap();
        let res = sqlx::query!(
            r#"
            SELECT
                guid,
                id,
                uuid,
                status,
                info as "info!: String",
                last_online  as "last_online!: String"
            FROM
                peer
        "#
        )
        .fetch_all(&mut *conn)
        .await
        .ok()?;

        let mut peers: Vec<Peer> = Vec::new();
        for row in res {
            let uuid = guid_into_uuid(row.guid).unwrap_or("".to_string());
            let peer_info = serde_json::from_str::<utils::PeerInfo>(&row.info);
            if peer_info.is_err() {
                log::error!("get_all_peers error: {:?}", peer_info);
                return None;
            }
            let mut peer_info = peer_info.unwrap();
            if let Some(ip) = peer_info.ip.as_deref() {
                peer_info.ip = Some(utils::normalize_ip(ip));
            }
            let now_utc = chrono::Utc::now().timestamp();
            let online = crate::tenant::is_peer_online(&row.last_online, now_utc);
            peers.push(Peer {
                id: row.id,
                guid: uuid,
                info: peer_info,
                last_online: row.last_online.into(),
                status: row.status as i32,
                online,
                strategy_name: "-".to_string(),
                team_guid: None,
                team_name: None,
                managed_password_status: None,
            });
        }
        Some(peers)
    }

    pub async fn get_groups(&self, offset: u32, page_size: u32) -> Option<Vec<Group>> {
        let mut conn = self.pool.acquire().await.unwrap();
        let res = sqlx::query!(
            r#"
            SELECT
                guid,
                team,
                name,
                note,
                created_at as "created_at!: String",
                info as "info!: String"
            FROM
                grp
            LIMIT ?
            OFFSET ?
        "#,
            page_size,
            offset
        )
        .fetch_all(&mut *conn)
        .await
        .ok()?;
        let mut groups: Vec<Group> = Vec::new();
        for row in res {
            let (access_to, accessed_from) = self.get_group_access(&row.guid).await;
            let guid = guid_into_uuid(row.guid).unwrap_or("".to_string());
            let team = guid_into_uuid(row.team).unwrap_or("".to_string());
            groups.push(Group {
                guid: guid,
                name: row.name,
                team: team,
                note: row.note,
                created_at: row.created_at.into(),
                access_to,
                accessed_from,
                info: row.info,
            });
        }
        Some(groups)
    }

    /// Delete a shared address book, all rules associated with it and all peers associated with it
    ///
    /// # Arguments
    ///
    /// * `guid` - address book uuid in string format
    ///
    /// # Returns
    ///
    /// Option<()>
    pub async fn delete_shared_address_book(&self, guid: &str) -> Option<()> {
        let mut conn = self.pool.acquire().await.unwrap();
        let ab_guid = Uuid::parse_str(guid);
        if ab_guid.is_err() {
            log::error!("delete_ab error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query!(
            r#"
            BEGIN;
            DELETE FROM ab_peer WHERE ab = ?;
            DELETE FROM ab_rule WHERE ab = ?;
            DELETE FROM ab WHERE guid = ?;
            COMMIT;
            "#,
            ab_guid,
            ab_guid,
            ab_guid
        )
        .execute(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("delete_ab error: {:?}", res);
            return None;
        }
        Some(())
    }

    pub async fn get_shared_address_books(&self, user_id: UserId) -> Option<Vec<AddressBook>> {
        use sqlx::Row;
        let mut conn = self.pool.acquire().await.unwrap();
        let user_row = sqlx::query(r#"SELECT role, team, grp FROM "user" WHERE guid = ?"#)
            .bind(&user_id)
            .fetch_optional(&mut *conn)
            .await
            .ok()??;
        let role: i64 = user_row.get("role");
        let team: Vec<u8> = user_row.get("team");
        let grp: Vec<u8> = user_row.get("grp");

        let rows = match role {
            1 => sqlx::query(
                "SELECT ab.guid, ab.name, ab.owner, 3 AS rule
                     FROM ab WHERE ab.personal = 0
                     ORDER BY ab.name COLLATE NOCASE",
            )
            .fetch_all(&mut *conn)
            .await
            .ok()?,
            2 => sqlx::query(
                r#"SELECT ab.guid, ab.name, ab.owner, 3 AS rule
                     FROM ab
                     WHERE ab.personal = 0
                       AND COALESCE(ab.team_guid, (SELECT team FROM "user" WHERE guid = ab.owner)) = ?
                     ORDER BY ab.name COLLATE NOCASE"#,
            )
            .bind(&team)
            .fetch_all(&mut *conn)
            .await
            .ok()?,
            3 => {
                // External users only see shared books granted directly to their user GUID in their sponsoring tenant.
                sqlx::query(
                    r#"SELECT ab.guid, ab.name, ab.owner, MAX(r.rule) AS rule
                       FROM ab
                       JOIN ab_rule r ON r.ab = ab.guid
                       WHERE ab.personal = 0
                         AND COALESCE(ab.team_guid, (SELECT team FROM "user" WHERE guid = ab.owner)) = ?
                         AND r."user" = ?
                       GROUP BY ab.guid, ab.name, ab.owner
                       ORDER BY ab.name COLLATE NOCASE"#,
                )
                .bind(&team)
                .bind(&user_id)
                .fetch_all(&mut *conn)
                .await
                .ok()?
            }
            _ => sqlx::query(
                r#"SELECT ab.guid, ab.name, ab.owner, MAX(r.rule) AS rule
                       FROM ab
                       JOIN ab_rule r ON r.ab = ab.guid
                       WHERE ab.personal = 0
                         AND COALESCE(ab.team_guid, (SELECT team FROM "user" WHERE guid = ab.owner)) = ?
                         AND (r."user" = ? OR r.grp = ?)
                       GROUP BY ab.guid, ab.name, ab.owner
                       ORDER BY ab.name COLLATE NOCASE"#,
            )
            .bind(&team)
            .bind(&user_id)
            .bind(&grp)
            .fetch_all(&mut *conn)
            .await
            .ok()?,
        };

        let mut address_books: Vec<AddressBook> = Vec::new();
        for row in rows {
            let guid: Vec<u8> = row.get("guid");
            let name: String = row.get("name");
            let owner: Vec<u8> = row.get("owner");
            let access_level = row.get::<i64, _>("rule").clamp(0, 3) as u32;
            address_books.push(AddressBook {
                ab: guid_into_uuid(guid).unwrap_or_default(),
                name: Some(name),
                owner: Some(owner),
                rule: Some(access_level),
                ..Default::default()
            });
        }
        Some(address_books)
    }

    pub async fn get_ab_rules(&self, offset: u32, page_size: u32, ab: &str) -> Option<Vec<AbRule>> {
        let mut conn = self.pool.acquire().await.unwrap();
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("get_ab_rules error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query!(
            r#"
            SELECT
                r.guid,
                u.name as username,
                g.name as groupname,
                r.rule
            FROM
                ab_rule r
            LEFT JOIN
                user u ON u.guid = r.user
            LEFT JOIN
                grp g ON g.guid = r.grp
            WHERE
                ab = ?
        "#,
            ab_guid
        )
        .fetch_all(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("get_ab_rules error: {:?}", res);
            return None;
        }
        let res = res.unwrap();
        let mut ab_rules = Vec::new();
        for row in res {
            let uuid = guid_into_uuid(row.guid).unwrap_or("".to_string());
            let ab_rule = AbRule {
                // LEFT JOINs: a rule of a user has no group, and the other way round
                user: row.username,
                group: row.groupname,
                rule: row.rule as u32,
                guid: uuid,
            };
            ab_rules.push(ab_rule);
        }
        Some(ab_rules)
    }

    pub async fn delete_ab_rule(&self, rule: &str) -> Option<()> {
        let mut conn = self.pool.acquire().await.unwrap();
        let rule_guid = Uuid::parse_str(rule);
        if rule_guid.is_err() {
            log::error!("delete_ab_rule error: {:?}", rule_guid);
            return None;
        }
        let rule_guid = rule_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query!(
            r#"
            DELETE FROM ab_rule WHERE guid = ?
        "#,
            rule_guid
        )
        .execute(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("delete_ab_rule error: {:?}", res);
            return None;
        }
        Some(())
    }

    pub async fn add_ab_rule(&self, rule: AbRule) -> Option<()> {
        let mut conn = self.pool.acquire().await.unwrap();
        let rule_guid = Uuid::new_v4().as_bytes().to_vec();
        let ab_guid = Uuid::parse_str(&rule.guid);
        if ab_guid.is_err() {
            log::error!("add_ab_rule error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let user_guid = if rule.user.is_some() {
            let uuid = Uuid::parse_str(&rule.user.unwrap());
            if uuid.is_err() {
                None
            } else {
                Some(uuid.unwrap().as_bytes().to_vec())
            }
        } else {
            None
        };

        let group_guid = if rule.group.is_some() {
            let uuid = Uuid::parse_str(&rule.group.unwrap());
            if uuid.is_err() {
                None
            } else {
                Some(uuid.unwrap().as_bytes().to_vec())
            }
        } else {
            None
        };

        let res = sqlx::query!(
            r#"
            INSERT OR IGNORE INTO ab_rule (guid, ab, user, grp, rule)
                VALUES (?, ?, ?, ?, ?)
        "#,
            rule_guid,
            ab_guid,
            user_guid,
            group_guid,
            rule.rule
        )
        .execute(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("add_ab_rule error: {:?}", res);
            return None;
        }
        Some(())
    }

    pub async fn get_peers_count(&self, platform: Platform) -> u32 {
        let mut conn = self.pool.acquire().await.unwrap();
        let filter = match platform {
            Platform::Windows => "windows%",
            Platform::Linux => "linux%",
            Platform::MacOS => "macos%",
            Platform::Android => "android%",
            Platform::All => "%",
            _ => "unknown%",
        };
        let res = sqlx::query!(
            r#"
            SELECT
                COUNT(*) as count
            FROM
                peer
            WHERE
                json_extract(info,'$.os') like ?
        "#,
            filter
        )
        .fetch_one(&mut *conn)
        .await
        .ok();
        if res.is_none() {
            return 0;
        }
        let res = res.unwrap();
        res.count as u32
    }

    pub async fn get_cpus_count(&self) -> Vec<CpuCount> {
        let mut conn = self.pool.acquire().await.unwrap();
        // for avoiding compiltion error you can use the following query it is included in the build.rs
        // INSERT OR IGNORE INTO peer (guid, id, uuid, pk, created_at, "user", status, note, region, strategy, info, last_online) VALUES
        //     (x'95CC7775BA37481DAD7214A4F6CE5A94', 'TESTUSER', randomblob(16), randomblob(16), '1901-01-01 12:00:00', randomblob(16), 0, '', NULL, randomblob(16), '{}', '1901-01-01 12:00:00');
        // Note: that the build.rs will not remove the peer from the database
        // for removing the peer from the database you can use the following query
        // DELETE FROM peer WHERE guid = x'95CC7775BA37481DAD7214A4F6CE5A94';
        let res = sqlx::query!(
            r#"
            SELECT 
                COALESCE(trim(json_extract(info,'$.cpu')),"unknown") as cpu, 
                COUNT(*) AS machine_count
            FROM 
                peer 
            GROUP BY 
                cpu;
        "#
        )
        .fetch_all(&mut *conn)
        .await
        .ok();
        if res.is_none() {
            return Vec::new();
        }
        let res = res.unwrap();
        let mut cpu_counts = Vec::new();
        for row in res {
            let cpu = row.cpu.unwrap_or_else(|| "unknown".to_string());
            let total = row.machine_count.unwrap_or(0) as u32;
            cpu_counts.push(CpuCount { cpu, total });
        }
        cpu_counts
    }

    /// Get a group given its guid
    ///
    /// # Arguments
    ///
    /// * `guid` - group guid in string format
    ///
    /// # Returns
    ///
    /// Option<Group>
    pub async fn get_group(&self, guid: &str) -> Option<Group> {
        let mut conn = self.pool.acquire().await.unwrap();
        let group_guid = Uuid::parse_str(guid);
        if group_guid.is_err() {
            log::error!("get_group error: {:?}", group_guid);
            return None;
        }
        let group_guid = group_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query!(
            r#"
            SELECT
                guid,
                team,
                name,
                note,
                created_at as "created_at!: String",
                info as "info!: String"
            FROM
                grp
            WHERE
                guid = ?
        "#,
            group_guid
        )
        .fetch_one(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("get_group error: {:?}", res);
            return None;
        }
        let res = res.unwrap();
        let (access_to, accessed_from) = self.get_group_access(&group_guid).await;
        let guid = guid_into_uuid(res.guid).unwrap_or("".to_string());
        let team = guid_into_uuid(res.team).unwrap_or("".to_string());
        Some(Group {
            guid: guid,
            name: res.name,
            team: team,
            note: res.note,
            created_at: res.created_at.into(),
            access_to,
            accessed_from,
            info: res.info,
        })
    }

    /// Create a new group
    ///
    /// # Arguments
    ///
    /// * `name` - group name
    /// * `team` - team name ( must exist in the database )
    /// * `note` - group note
    ///
    /// # Returns
    ///
    /// Option<()>
    pub async fn create_group(&self, name: &str, team: &str, note: &str) -> Option<()> {
        let mut conn = self.pool.acquire().await.unwrap();
        let group_guid = Uuid::new_v4().as_bytes().to_vec();

        let res = sqlx::query!(
            r#"
            INSERT OR IGNORE INTO grp(guid, team, name, note, created_at, info)
                VALUES (?, (SELECT guid FROM team  WHERE name = ?) , ?, ?, current_timestamp, '{}')
        "#,
            group_guid,
            team,
            name,
            note
        )
        .execute(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("create_group error: {:?}", res);
            return None;
        }
        Some(())
    }

    /// Update a group
    ///
    /// # Arguments
    ///
    /// * `guid` - uuid of the group in string format
    /// * `name` - group name
    /// * `team` - team name ( must exist in the database )
    /// * `note` - group note
    ///
    /// # Returns
    ///
    /// Option<()>
    pub async fn update_group(&self, guid: &str, name: &str, team: &str, note: &str) -> Option<()> {
        let mut conn = self.pool.acquire().await.unwrap();
        let group_guid = Uuid::parse_str(guid);
        if group_guid.is_err() {
            log::error!("update_group error: {:?}", group_guid);
            return None;
        }
        let group_guid = group_guid.unwrap().as_bytes().to_vec();

        let res = sqlx::query!(
            r#"
            UPDATE grp SET team = (SELECT guid FROM team  WHERE name = ?), name = ?, note = ?, created_at = current_timestamp
                WHERE guid = ?
        "#,
            team,
            name,
            note,
            group_guid
        )
        .execute(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("update_group error: {:?}", res);
            return None;
        }
        Some(())
    }

    /// Delete a group
    ///
    /// # Arguments
    ///
    /// * `guid` - uuid of the group in string format
    ///
    /// # Returns
    ///
    /// Option<()>
    pub async fn delete_group(&self, guid: &str) -> Option<()> {
        let mut conn = self.pool.acquire().await.unwrap();
        let group_guid = Uuid::parse_str(guid);
        if group_guid.is_err() {
            log::error!("delete_group error: {:?}", group_guid);
            return None;
        }
        let group_guid = group_guid.unwrap().as_bytes().to_vec();

        let res = sqlx::query!(
            r#"
            DELETE FROM grp WHERE guid = ?
        "#,
            group_guid
        )
        .execute(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("delete_group error: {:?}", res);
            return None;
        }
        let _ = sqlx::query("DELETE FROM grp_access WHERE src = ? OR dst = ?")
            .bind(&group_guid)
            .bind(&group_guid)
            .execute(&mut *conn)
            .await;
        Some(())
    }

    /// Create a shared address book for a group with one default rule for its owner
    ///
    /// # Arguments
    ///
    /// * `name` - address book name
    /// * `owner` - group owner uuid in string format
    ///
    /// # Returns
    ///
    /// Option<String> - address book uuid
    pub async fn add_shared_address_book(&self, name: &str, owner: &str) -> Option<String> {
        let ab_guid = Uuid::new_v4().as_bytes().to_vec();
        let rule_guid = Uuid::new_v4().as_bytes().to_vec();
        let owner_guid = Uuid::parse_str(owner);
        if owner_guid.is_err() {
            log::error!("add_shared_address_book error: {:?}", owner_guid);
            return None;
        }
        let owner_guid = owner_guid.unwrap().as_bytes().to_vec();

        let mut tx = self.pool.begin().await.ok()?;
        let res = sqlx::query(
            r#"INSERT OR IGNORE INTO ab(guid, name, owner, personal, info, team_guid)
               VALUES (?, ?, ?, 0, '{}', (SELECT team FROM "user" WHERE guid = ?))"#,
        )
        .bind(&ab_guid)
        .bind(name)
        .bind(&owner_guid)
        .bind(&owner_guid)
        .execute(&mut *tx)
        .await;
        if let Err(err) = res {
            log::error!("add_shared_address_book error: {:?}", err);
            return None;
        }
        let res = sqlx::query(
            r#"INSERT OR IGNORE INTO ab_rule(guid, ab, "user", grp, rule)
               VALUES (?, ?, ?, NULL, 3)"#,
        )
        .bind(&rule_guid)
        .bind(&ab_guid)
        .bind(&owner_guid)
        .execute(&mut *tx)
        .await;
        if let Err(err) = res {
            log::error!("add_shared_address_book rule error: {:?}", err);
            return None;
        }
        if let Err(err) = tx.commit().await {
            log::error!("add_shared_address_book commit error: {:?}", err);
            return None;
        }

        Some(guid_into_uuid(ab_guid)?)
    }

    /// Update a shared address book
    /// Only the name can be updated
    ///
    /// # Arguments
    ///
    /// * `guid` - address book uuid in string format
    /// * `name` - address book name
    ///
    /// # Returns
    ///
    /// Option<()>
    pub async fn update_shared_address_book(&self, guid: &str, name: &str) -> Option<()> {
        let mut conn = self.pool.acquire().await.unwrap();
        let ab_guid = Uuid::parse_str(guid);
        if ab_guid.is_err() {
            log::error!("update_shared_address_book error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();

        let res = sqlx::query!(
            r#"
            UPDATE ab SET name = ? WHERE guid = ?
        "#,
            name,
            ab_guid
        )
        .execute(&mut *conn)
        .await;
        if res.is_err() {
            log::error!("update_shared_address_book error: {:?}", res);
            return None;
        }
        Some(())
    }

    // ---- Access control -------------------------------------------------------------------------------------------

    /// What a user may do with an address book: 0 nothing, 1 read, 2 read and write, 3 everything (rules,
    /// deletion). The owner has everything; a personal address book is for its owner only; a shared one is
    /// as open as the highest rule given to the user or to the group of the user.
    pub async fn get_ab_access(&self, user_id: &UserId, ab: &str) -> u32 {
        use sqlx::Row;
        let ab_guid = match Uuid::parse_str(ab) {
            Ok(guid) => guid.as_bytes().to_vec(),
            Err(_) => return 0,
        };
        let mut conn = self.pool.acquire().await.unwrap();
        let row = sqlx::query("SELECT owner, personal, team_guid FROM ab WHERE guid = ?")
            .bind(&ab_guid)
            .fetch_optional(&mut *conn)
            .await;
        let row = match row {
            Ok(Some(row)) => row,
            _ => return 0,
        };
        let owner: Vec<u8> = row.get("owner");
        if &owner == user_id {
            return 3;
        }
        let personal: i64 = row.get("personal");
        if personal != 0 {
            return 0;
        }
        let user_row = sqlx::query(r#"SELECT role, team, grp FROM "user" WHERE guid = ?"#)
            .bind(user_id)
            .fetch_optional(&mut *conn)
            .await
            .ok()
            .flatten();
        let Some(user_row) = user_row else {
            return 0;
        };
        let role: i64 = user_row.get("role");
        let user_team: Vec<u8> = user_row.get("team");
        let user_grp: Vec<u8> = user_row.get("grp");
        let ab_team: Option<Vec<u8>> = row.try_get("team_guid").ok().flatten();
        if role == 1 {
            return 3;
        }
        if ab_team.as_deref() != Some(user_team.as_slice()) {
            return 0;
        }
        if role == 2 {
            return 3;
        }
        // External users (role == 3) never inherit group-level shared address book rules.
        let rule: Result<Option<i64>, _> = if role == 3 {
            sqlx::query_scalar(r#"SELECT MAX(rule) FROM ab_rule WHERE ab = ? AND "user" = ?"#)
                .bind(&ab_guid)
                .bind(user_id)
                .fetch_one(&mut *conn)
                .await
        } else {
            sqlx::query_scalar(
                r#"SELECT MAX(rule) FROM ab_rule WHERE ab = ? AND ("user" = ? OR grp = ?)"#,
            )
            .bind(&ab_guid)
            .bind(user_id)
            .bind(&user_grp)
            .fetch_one(&mut *conn)
            .await
        };
        match rule {
            Ok(Some(rule)) => rule.clamp(0, 3) as u32,
            _ => 0,
        }
    }

    /// The groups a user may see and reach: its own, and those its group is allowed to connect to.
    pub async fn get_accessible_groups(&self, user_id: &UserId) -> Vec<Vec<u8>> {
        use sqlx::Row;
        let mut conn = self.pool.acquire().await.unwrap();
        let res = sqlx::query(
            r#"SELECT grp AS guid FROM "user" WHERE guid = ?
               UNION
               SELECT dst AS guid FROM grp_access
               WHERE src = (SELECT grp FROM "user" WHERE guid = ?)"#,
        )
        .bind(user_id)
        .bind(user_id)
        .fetch_all(&mut *conn)
        .await;
        match res {
            Ok(rows) => rows
                .iter()
                .map(|row| row.get::<Vec<u8>, _>("guid"))
                .collect(),
            Err(e) => {
                log::error!("get_accessible_groups error: {:?}", e);
                Vec::new()
            }
        }
    }

    /// The names of the groups a user may see and reach, see `get_accessible_groups`.
    pub async fn get_accessible_group_names(&self, user_id: &UserId) -> Vec<String> {
        use sqlx::Row;
        let groups = self.get_accessible_groups(user_id).await;
        let mut conn = self.pool.acquire().await.unwrap();
        let mut names = Vec::new();
        for guid in groups {
            let name = sqlx::query("SELECT name FROM grp WHERE guid = ?")
                .bind(&guid)
                .fetch_optional(&mut *conn)
                .await;
            if let Ok(Some(row)) = name {
                names.push(row.get::<String, _>("name"));
            }
        }
        names
    }

    /// The peers of the users that are in `groups`, or that are `user_id`.
    pub async fn get_peers_of_groups(
        &self,
        user_id: &UserId,
        groups: &[Vec<u8>],
    ) -> Option<Vec<Peer>> {
        use sqlx::Row;
        let marks = vec!["?"; groups.len()].join(",");
        let sql = format!(
            r#"SELECT guid, id, status, info, last_online FROM peer
               WHERE "user" = ? OR "user" IN (SELECT guid FROM "user" WHERE grp IN ({}))"#,
            if groups.is_empty() {
                "NULL"
            } else {
                marks.as_str()
            }
        );
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(user_id);
        for group in groups {
            query = query.bind(group);
        }
        let mut conn = self.pool.acquire().await.unwrap();
        let rows = query.fetch_all(&mut *conn).await.ok()?;
        let mut peers = Vec::new();
        for row in rows {
            let info: String = row.get("info");
            let mut peer_info = match serde_json::from_str::<utils::PeerInfo>(&info) {
                Ok(peer_info) => peer_info,
                Err(e) => {
                    log::error!("get_peers_of_groups error: {:?}", e);
                    return None;
                }
            };
            if let Some(ip) = peer_info.ip.as_deref() {
                peer_info.ip = Some(utils::normalize_ip(ip));
            }
            let last_online: String = row.get("last_online");
            let now_utc = chrono::Utc::now().timestamp();
            let online = crate::tenant::is_peer_online(&last_online, now_utc);
            peers.push(Peer {
                id: row.get("id"),
                guid: guid_into_uuid(row.get::<Vec<u8>, _>("guid")).unwrap_or_default(),
                info: peer_info,
                last_online: last_online.into(),
                status: row.get::<i64, _>("status") as i32,
                online,
                strategy_name: "-".to_string(),
                team_guid: None,
                team_name: None,
                managed_password_status: None,
            });
        }
        Some(peers)
    }

    /// Remembers that `username` is logged in on the device `device_id`: the device then belongs to that user, and
    /// is shown to the users that may reach the group of that user.
    #[cfg(test)]
    pub async fn set_peer_owner(&self, username: &str, device_id: &str) {
        if device_id.is_empty() {
            return;
        }
        let mut conn = self.pool.acquire().await.unwrap();
        let res = sqlx::query(
            r#"UPDATE peer
               SET "user" = (SELECT guid FROM "user" WHERE name = ?),
                   team_guid = COALESCE(team_guid, (SELECT team FROM "user" WHERE name = ?))
               WHERE id = ?"#,
        )
        .bind(username)
        .bind(username)
        .bind(device_id)
        .execute(&mut *conn)
        .await;
        if let Err(e) = res {
            log::error!("set_peer_owner error: {:?}", e);
        }
    }

    /// The groups a group may connect to (`outgoing`) and the groups that may connect to it (`incoming`), as uuids.
    pub async fn get_group_access(&self, guid: &[u8]) -> (Vec<String>, Vec<String>) {
        (
            self.read_group_links("SELECT dst AS guid FROM grp_access WHERE src = ?", guid)
                .await,
            self.read_group_links("SELECT src AS guid FROM grp_access WHERE dst = ?", guid)
                .await,
        )
    }

    async fn read_group_links(&self, sql: &'static str, guid: &[u8]) -> Vec<String> {
        use sqlx::Row;
        let mut conn = self.pool.acquire().await.unwrap();
        match sqlx::query(sql).bind(guid).fetch_all(&mut *conn).await {
            Ok(rows) => rows
                .iter()
                .filter_map(|row| guid_into_uuid(row.get::<Vec<u8>, _>("guid")))
                .collect(),
            Err(e) => {
                log::error!("read_group_links error: {:?}", e);
                Vec::new()
            }
        }
    }

    /// An existing group from a uuid or a name.
    pub async fn resolve_group(&self, entry: &str) -> Option<Vec<u8>> {
        use sqlx::Row;
        let mut conn = self.pool.acquire().await.unwrap();
        let row = match Uuid::parse_str(entry) {
            Ok(uuid) => {
                sqlx::query("SELECT guid FROM grp WHERE guid = ?")
                    .bind(uuid.as_bytes().to_vec())
                    .fetch_optional(&mut *conn)
                    .await
            }
            Err(_) => {
                sqlx::query("SELECT guid FROM grp WHERE name = ?")
                    .bind(entry)
                    .fetch_optional(&mut *conn)
                    .await
            }
        };
        row.ok().flatten().map(|row| row.get::<Vec<u8>, _>("guid"))
    }

    /// Replaces the access of a group: the groups it may connect to and the groups that may connect to it.
    /// Entries are uuids or names of existing groups; the others, and the group itself, are ignored.
    pub async fn set_group_access(
        &self,
        guid: &[u8],
        outgoing: &[String],
        incoming: &[String],
    ) -> Option<()> {
        let mut dst_guids = Vec::new();
        for entry in outgoing {
            if let Some(found) = self.resolve_group(entry).await {
                if found != guid {
                    dst_guids.push(found);
                }
            }
        }
        let mut src_guids = Vec::new();
        for entry in incoming {
            if let Some(found) = self.resolve_group(entry).await {
                if found != guid {
                    src_guids.push(found);
                }
            }
        }
        let mut tx = self.pool.begin().await.ok()?;
        sqlx::query("DELETE FROM grp_access WHERE src = ? OR dst = ?")
            .bind(guid)
            .bind(guid)
            .execute(&mut *tx)
            .await
            .ok()?;
        for dst in dst_guids {
            sqlx::query("INSERT OR IGNORE INTO grp_access (src, dst) VALUES (?, ?)")
                .bind(guid)
                .bind(dst)
                .execute(&mut *tx)
                .await
                .ok()?;
        }
        for src in src_guids {
            sqlx::query("INSERT OR IGNORE INTO grp_access (src, dst) VALUES (?, ?)")
                .bind(src)
                .bind(guid)
                .execute(&mut *tx)
                .await
                .ok()?;
        }
        tx.commit().await.ok()?;
        Some(())
    }
}

#[cfg(test)]
mod database_tests {
    use super::*;
    use crate::state::ApiState;

    #[tokio::test]
    async fn systeminfo_keeps_cloned_peers_hostnames_and_ips_separate() {
        let path = std::env::temp_dir().join(format!("systeminfo-{}.sqlite3", Uuid::new_v4()));
        let db = Database::open(&path).await;
        sqlx::query(
            r#"INSERT INTO peer (guid, id, uuid, pk, info) VALUES
               (randomblob(16), '123', X'11', X'21', '{"hostname":"desk","ip":"192.0.2.1"}'),
               (randomblob(16), '456', X'11', X'22', '{"ip":"192.0.2.2"}'),
               (randomblob(16), '789', X'12', X'23', '{}')"#,
        )
        .execute(&db.pool)
        .await
        .unwrap();
        let report = |id: Option<&str>, uuid: &str, hostname: &str| {
            serde_json::from_value(serde_json::json!({
                "id": id, "uuid": uuid, "hostname": hostname, "ip": "192.0.2.99"
            }))
            .unwrap()
        };
        db.update_systeminfo(report(Some("456"), "EQ==", "laptop"))
            .await
            .unwrap();
        db.update_systeminfo(report(None, "Eg==", "legacy"))
            .await
            .unwrap();

        let peers = db.get_all_peers().await.unwrap();
        let info = |id: &str| &peers.iter().find(|peer| peer.id == id).unwrap().info;
        assert_eq!(info("123").hostname.as_deref(), Some("desk"));
        assert_eq!(info("123").ip.as_deref(), Some("192.0.2.1"));
        assert_eq!(info("456").hostname.as_deref(), Some("laptop"));
        assert_eq!(info("456").ip.as_deref(), Some("192.0.2.2"));
        assert_eq!(info("789").hostname.as_deref(), Some("legacy"));

        for (id, uuid) in [
            (None, "EQ=="),
            (Some("123"), "Eg=="),
            (None, "!"),
            (None, ""),
        ] {
            assert!(db
                .update_systeminfo(report(id, uuid, "wrong"))
                .await
                .is_none());
        }
        db.pool.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn fresh_schema_includes_migrations_and_reopens_with_existing_records() {
        let path = std::env::temp_dir().join(format!("fresh-db-{}.sqlite3", Uuid::new_v4()));
        let db = Database::open(&path).await;
        sqlx::query("SELECT src, dst FROM grp_access")
            .fetch_all(&db.pool)
            .await
            .unwrap();
        sqlx::query("SELECT nonce, at FROM conn_history_nonce")
            .fetch_all(&db.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO conn_history (guid, device_id, conn_id, session_id, note, ended_at)
             VALUES (randomblob(16), 'test-device', 1, '123', 'test note', current_timestamp)",
        )
        .execute(&db.pool)
        .await
        .unwrap();
        let peer_index: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM sqlite_master WHERE name = 'index_peer_id')",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert!(peer_index);
        sqlx::query("SELECT request_id FROM policy_bootstrap")
            .fetch_all(&db.pool)
            .await
            .unwrap();

        // Run the same strict migration check as v1.1.16-tony.2.
        let previous = sqlx::migrate::Migrator::with_migrations(
            sqlx::migrate!("../api-server/db_v2/migrations/")
                .iter()
                .filter(|m| m.version <= 20261211090000)
                .cloned()
                .collect(),
        );
        previous.run(&db.pool).await.unwrap();
        db.pool.close().await;

        let db = Database::open(&path).await;
        let note: String =
            sqlx::query_scalar("SELECT note FROM conn_history WHERE device_id = 'test-device'")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert_eq!(note, "test note");
        db.pool.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn legacy_bootstrap_is_disabled_until_provisioned() {
        let path = std::env::temp_dir().join(format!("bootstrap-{}.sqlite3", Uuid::new_v4()));
        let state = ApiState::new_with_db(&path).await;
        let legacy = Uuid::parse_str("018f2556-2301-79eb-91a2-cffe5ced4236")
            .unwrap()
            .as_bytes()
            .to_vec();
        let old_hash = "$2b$12$.SfrHeV5frv0FQTM8X33OerLMu1YthqJdMP1oqpFUGh7dfgr41iGG";
        sqlx::query(
            "INSERT INTO user (guid, name, password, status, grp, team, role)
             VALUES (?, 'admin', ?, 1, (SELECT guid FROM grp WHERE name = 'Default'),
                     (SELECT guid FROM team WHERE name = 'Default'), 1)
             ON CONFLICT(guid) DO UPDATE SET password = excluded.password, status = 1",
        )
        .bind(&legacy)
        .bind(old_hash)
        .execute(&state.db.pool)
        .await
        .unwrap();

        let token = utils::Token::new_random();
        state
            .db
            .save_session(&token, &legacy, true, Some(old_hash))
            .await
            .unwrap();

        Database::provision_admin(&state.db.pool, None)
            .await
            .unwrap();
        assert!(state.find_session(&token).await.is_none());
        assert!(state
            .user_login(
                &"admin".to_string(),
                UserPasswordInfo::from_password("Hello,world!"),
                true,
            )
            .await
            .is_none());

        let supplied = "operator-bootstrap-password";
        Database::provision_admin(&state.db.pool, Some(supplied))
            .await
            .unwrap();
        let (_, token) = state
            .user_login(
                &"admin".to_string(),
                UserPasswordInfo::from_password(supplied),
                true,
            )
            .await
            .unwrap();
        Database::provision_admin(&state.db.pool, Some("another-bootstrap-password"))
            .await
            .unwrap();
        assert!(state.find_session(&token).await.is_some());
        assert!(state
            .user_login(
                &"admin".to_string(),
                UserPasswordInfo::from_password(supplied),
                true
            )
            .await
            .is_some());

        state.db.pool.close().await;
        let _ = std::fs::remove_file(path);
    }
}
