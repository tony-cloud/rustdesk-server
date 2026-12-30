use base64::{engine::general_purpose::STANDARD, Engine};
use hbb_common::{bail, log, toml::de, ResultType};
use sqlx::{
    sqlite::SqliteConnectOptions, ConnectOptions, Connection, Error as SqlxError, SqliteConnection,
};
use std::{ops::DerefMut, str::FromStr};
//use sqlx::postgres::PgPoolOptions;
//use sqlx::mysql::MySqlPoolOptions;

type Pool = deadpool::managed::Pool<DbPool>;

pub struct DbPool {
    url: String,
}

impl deadpool::managed::Manager for DbPool {
    type Type = SqliteConnection;
    type Error = SqlxError;
    async fn create(&self) -> Result<SqliteConnection, SqlxError> {
        let opt = SqliteConnectOptions::from_str(&self.url).unwrap();
        let opt = opt.log_statements(log::LevelFilter::Debug);
        SqliteConnection::connect_with(&opt).await
    }
    async fn recycle(
        &self,
        obj: &mut SqliteConnection,
        _:&deadpool::managed::Metrics
    ) -> deadpool::managed::RecycleResult<SqlxError> {
        Ok(obj.ping().await?)
    }
}

#[derive(Clone)]
pub struct Database {
    pool: Pool,
}

pub(crate) struct RoutePolicy {
    pub managed: bool,
    pub pk: Option<Vec<u8>>,
    pub replacement: Option<String>,
}

// A legacy enrollment may have no host snapshot. Anchor that lookup to the
// registered UUID, never to the UUID supplied by the replacement.
async fn route_policy(
    conn: &mut SqliteConnection,
    id: &str,
    guid: &[u8],
    uuid: &[u8],
) -> ResultType<RoutePolicy> {
    let (managed, blocked, pk, replacement): (bool, bool, Option<Vec<u8>>, Option<String>) =
        sqlx::query_as(
        "WITH active AS (
            SELECT e.id FROM policy_enrollment e
            WHERE e.device_guid = ?3 AND e.revoked_revision IS NULL
                AND NOT EXISTS (SELECT 1 FROM policy_enrollment_host h WHERE h.enrollment_id = e.id)
            UNION
            SELECT e.id FROM policy_enrollment_host h
            JOIN policy_enrollment e ON e.id = h.enrollment_id
            WHERE (h.peer_guid = ?2 OR h.peer_id = ?1) AND e.revoked_revision IS NULL
         )
         SELECT EXISTS (SELECT 1 FROM active),
            EXISTS (SELECT 1 FROM active a JOIN policy_recovery r ON r.enrollment_id = a.id
                    WHERE r.state = 'conflict')
            OR EXISTS (SELECT 1 FROM active a JOIN policy_enrollment_host h ON h.enrollment_id = a.id
                       WHERE (h.peer_guid = ?2 OR h.peer_id = ?1) AND
                           (h.peer_guid IS NOT p.guid OR h.peer_id IS NOT p.id
                            OR h.device_uuid IS NOT p.uuid OR h.peer_pk IS NOT p.pk
                            OR h.peer_team IS NOT p.team_guid)),
            p.pk,
            (SELECT a.id FROM active a JOIN policy_recovery r ON r.replacement_id = a.id)
         FROM (SELECT 1) LEFT JOIN peer p ON p.guid = ?2 AND p.id = ?1 AND p.uuid = ?4",
    )
    .bind(id)
    .bind(guid)
    .bind(STANDARD.encode(uuid))
    .bind(uuid)
    .fetch_one(conn)
    .await?;
    if blocked {
        bail!("Rendezvous registration no longer matches the enrolled host");
    }
    Ok(RoutePolicy {
        managed,
        pk,
        replacement,
    })
}

#[derive(Default)]
pub struct Peer {
    pub guid: Vec<u8>,
    pub id: String,
    pub uuid: Vec<u8>,
    pub pk: Vec<u8>,
    pub user: Option<Vec<u8>>,
    pub info: String,
    pub status: i64,
}

impl Database {
    pub async fn new(url: &str) -> ResultType<Database> {
        if !std::path::Path::new(url).exists() {
            std::fs::File::create(url).ok();
        }
        let deadpool_default_size = num_cpus::get()*4; // cf: https://docs.rs/deadpool/0.12.1/deadpool/managed/struct.PoolConfig.html#structfield.max_size
        let n: usize = std::env::var("MAX_DATABASE_CONNECTIONS")
            .unwrap_or_else(|_| deadpool_default_size.to_string().to_owned())
            .parse()
            .unwrap_or(1);
        log::info!("MAX_DATABASE_CONNECTIONS={}", n);

        let pool = Pool::builder(DbPool {
            url: url.to_owned(),
        }).max_size(n).build().unwrap();
        let _ = pool.get().await?; // test
        let db = Database { pool };
        db.create_tables().await?;
        Ok(db)
    }

    async fn create_tables(&self) -> ResultType<()> {
        sqlx::query!(
            "
            create table if not exists peer (
                guid blob primary key not null,
                id varchar(100) not null,
                uuid blob not null,
                pk blob not null,
                created_at datetime not null default(current_timestamp),
                user blob,
                status tinyint,
                note varchar(300),
                info text not null
            ) without rowid;
            create unique index if not exists index_peer_id on peer (id);
            create index if not exists index_peer_user on peer (user);
            create index if not exists index_peer_created_at on peer (created_at);
            create index if not exists index_peer_status on peer (status);
        "
        )
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(())
    }

    pub async fn get_peer(&self, id: &str) -> ResultType<Option<Peer>> {
        Ok(sqlx::query_as!(
            Peer,
            r#"select guid, id, uuid, pk, user, status, info as "info!: String" from peer where id = ?"#,
            id
        )
        .fetch_optional(self.pool.get().await?.deref_mut())
        .await?)
    }

    pub async fn redeem_switch_grant(
        &self,
        id: &str,
        code: &str,
        source: &str,
        allow_first_use: bool,
    ) -> ResultType<bool> {
        Ok(sctgdesk_api_server::redeem_switch_grant(
            self.pool.get().await?.deref_mut(),
            id,
            code,
            source,
            allow_first_use,
        )
        .await?)
    }

    pub async fn insert_peer(
        &self,
        id: &str,
        uuid: &[u8],
        pk: &[u8],
        info: &str,
    ) -> ResultType<Vec<u8>> {
        let guid = uuid::Uuid::new_v4().as_bytes().to_vec();
        sqlx::query!(
            "insert into peer(guid, id, uuid, pk, info) values(?, ?, ?, ?, ?)",
            guid,
            id,
            uuid,
            pk,
            info
        )
        .execute(self.pool.get().await?.deref_mut())
        .await?;
        Ok(guid)
    }

    pub(crate) async fn route_policy(
        &self,
        id: &str,
        guid: &[u8],
        uuid: &[u8],
    ) -> ResultType<RoutePolicy> {
        route_policy(self.pool.get().await?.deref_mut(), id, guid, uuid).await
    }

    pub async fn update_pk(
        &self,
        guid: &[u8],
        id: &str,
        uuid: &[u8],
        pk: &[u8],
        info: &str,
    ) -> ResultType<()> {
        let mut conn = self.pool.get().await?;
        let mut tx = conn.begin().await?;
        // Approval can commit between the initial route check and this write.
        let policy = route_policy(&mut tx, id, guid, uuid).await?;
        if policy.managed && policy.pk.as_deref() != Some(pk) {
            bail!("Managed key replacement requires approval");
        }
        // Registration supplies only the IP. Keep system info from the same device.
        sqlx::query(
            "UPDATE peer SET pk = ?1, info = CASE
                WHEN id = ?3 AND uuid = ?4 AND json_valid(info) THEN json_patch(info, ?2)
                ELSE ?2 END
             WHERE guid = ?5",
        )
        .bind(pk)
        .bind(info)
        .bind(id)
        .bind(uuid)
        .bind(guid)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use hbb_common::tokio;

    #[tokio::test]
    async fn registration_updates_ip_and_preserves_system_info() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite3");
        let _api = sctgdesk_api_server::ApiState::new_with_db(&path).await;
        let db = super::Database::new(path.to_str().unwrap()).await.unwrap();
        let guid = db
            .insert_peer(
                "123456789",
                b"device",
                b"key",
                r#"{"ip":"192.0.2.1","hostname":"office","username":"alex"}"#,
            )
            .await
            .unwrap();
        db.update_pk(
            &guid,
            "123456789",
            b"device",
            b"key",
            r#"{"ip":"192.0.2.2"}"#,
        )
        .await
        .unwrap();
        let peer = db.get_peer("123456789").await.unwrap().unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&peer.info).unwrap(),
            serde_json::json!({"ip":"192.0.2.2","hostname":"office","username":"alex"})
        );
    }

    #[test]
    fn test_insert() {
        insert();
    }

    #[tokio::main(flavor = "multi_thread")]
    async fn insert() {
        let db = super::Database::new("test.sqlite3").await.unwrap();
        let mut jobs = vec![];
        for i in 0..10000 {
            let cloned = db.clone();
            let id = i.to_string();
            let a = tokio::spawn(async move {
                let empty_vec = Vec::new();
                cloned
                    .insert_peer(&id, &empty_vec, &empty_vec, "")
                    .await
                    .unwrap();
            });
            jobs.push(a);
        }
        for i in 0..10000 {
            let cloned = db.clone();
            let id = i.to_string();
            let a = tokio::spawn(async move {
                cloned.get_peer(&id).await.unwrap();
            });
            jobs.push(a);
        }
        hbb_common::futures::future::join_all(jobs).await;
    }
}
