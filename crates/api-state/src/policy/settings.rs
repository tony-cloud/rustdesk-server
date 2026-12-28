use super::{
    store::{audit, bump, current_revision, PolicyStore},
    PolicyError, Scope,
};
use crate::bearer::AuthenticatedUserInfo;
use serde::Deserialize;
use serde_json::{json, Value};
use sqlx::SqliteConnection;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrollmentSettingsChange {
    base_revision: String,
    auto_approve_verified: bool,
}

pub(super) async fn auto_approve_verified(
    conn: &mut SqliteConnection,
) -> Result<bool, PolicyError> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM settings WHERE key = 'policy_auto_approve_verified' AND value = '1')",
    )
    .fetch_one(conn)
    .await?)
}

async fn require_system_admin(
    conn: &mut SqliteConnection,
    admin: &AuthenticatedUserInfo,
) -> Result<(), PolicyError> {
    let active: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM user WHERE guid = ? AND status = 1 AND role = 1)",
    )
    .bind(&admin.user_id)
    .fetch_one(conn)
    .await?;
    active.then_some(()).ok_or(PolicyError::Forbidden)
}

impl PolicyStore<'_> {
    pub async fn enrollment_settings(
        &self,
        admin: &AuthenticatedUserInfo,
    ) -> Result<Value, PolicyError> {
        if !admin.is_interactive() || !admin.is_system_admin() {
            return Err(PolicyError::Forbidden);
        }
        let mut tx = self.db.pool.begin().await?;
        require_system_admin(&mut tx, admin).await?;
        let enabled = auto_approve_verified(&mut tx).await?;
        let revision = current_revision(&mut tx).await?;
        tx.commit().await?;
        Ok(json!({"auto_approve_verified": enabled, "revision": revision.to_string()}))
    }

    pub async fn set_enrollment_settings(
        &self,
        admin: &AuthenticatedUserInfo,
        change: EnrollmentSettingsChange,
    ) -> Result<Value, PolicyError> {
        if !admin.is_interactive() || !admin.is_system_admin() {
            return Err(PolicyError::Forbidden);
        }
        let scope = Scope::global();
        let action = "set_enrollment_settings";
        let (mut tx, _) = self
            .edit(admin, &change.base_revision, action, &scope)
            .await?;
        require_system_admin(&mut tx, admin).await?;
        let enabled = change.auto_approve_verified;
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES ('policy_auto_approve_verified', ?)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(if enabled { "1" } else { "0" })
        .execute(&mut *tx)
        .await?;
        let revision = bump(&mut tx).await?;
        audit(
            &mut tx,
            &admin.username,
            action,
            &scope,
            revision,
            if enabled { "enabled" } else { "disabled" },
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(json!({"auto_approve_verified": enabled, "revision": revision.to_string()}))
    }
}
