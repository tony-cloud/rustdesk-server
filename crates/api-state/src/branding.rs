use crate::ApiState;
use sqlx::SqliteConnection;

pub const DEFAULT_TITLE: &str = "TcDesk";
pub const DEFAULT_COLOR: &str = "#007ACC";
pub const MAX_LOGO_BYTES: usize = 300 * 1024;

pub(crate) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS tenant_branding (
    team_guid BLOB PRIMARY KEY REFERENCES team(guid) ON DELETE CASCADE,
    web_title TEXT NOT NULL, client_title TEXT NOT NULL,
    accent_color TEXT NOT NULL, logo_png BLOB
) WITHOUT ROWID";

#[derive(sqlx::FromRow)]
pub struct Branding {
    pub web_title: String,
    pub client_title: String,
    pub accent_color: String,
    pub logo_png: Option<Vec<u8>>,
}

impl Default for Branding {
    fn default() -> Self {
        Self {
            web_title: DEFAULT_TITLE.into(),
            client_title: DEFAULT_TITLE.into(),
            accent_color: DEFAULT_COLOR.into(),
            logo_png: None,
        }
    }
}

pub(crate) async fn get(
    conn: &mut SqliteConnection,
    team: &[u8],
) -> Result<Option<Branding>, sqlx::Error> {
    sqlx::query_as(
        "SELECT web_title, client_title, accent_color, logo_png
         FROM tenant_branding WHERE team_guid = ?",
    )
    .bind(team)
    .fetch_optional(conn)
    .await
}

impl ApiState {
    pub async fn tenant_branding(&self, team: &[u8]) -> Result<Branding, sqlx::Error> {
        let mut conn = self.db.pool.acquire().await?;
        sqlx::query("SELECT 1 FROM team WHERE guid = ?")
            .bind(team)
            .fetch_one(&mut *conn)
            .await?;
        Ok(get(&mut conn, team).await?.unwrap_or_default())
    }

    pub async fn save_tenant_branding(
        &self,
        team: &[u8],
        web_title: &str,
        client_title: &str,
        accent_color: &str,
        logo: Option<Option<Vec<u8>>>,
    ) -> Result<Branding, sqlx::Error> {
        // A text-only edit must preserve even a logo replaced by a concurrent request.
        sqlx::query_as(
            "INSERT INTO tenant_branding (team_guid, web_title, client_title, accent_color, logo_png)
             SELECT guid, ?, ?, ?, ? FROM team WHERE guid = ?
             ON CONFLICT(team_guid) DO UPDATE SET
                web_title = excluded.web_title, client_title = excluded.client_title,
                accent_color = excluded.accent_color,
                logo_png = CASE WHEN ? THEN excluded.logo_png ELSE tenant_branding.logo_png END
             RETURNING web_title, client_title, accent_color, logo_png",
        )
        .bind(web_title)
        .bind(client_title)
        .bind(accent_color)
        .bind(logo.as_ref().and_then(Option::as_deref))
        .bind(team)
        .bind(logo.is_some())
        .fetch_one(&self.db.pool)
        .await
    }
}
