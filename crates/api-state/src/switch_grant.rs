use crate::ApiState;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use sodiumoxide::crypto::sign;
use sqlx::SqliteConnection;

const CLOCK_SKEW: i64 = 30;
const LIFETIME: i64 = 10;
const MAX_GRANTS: i64 = 4096;

#[derive(Deserialize)]
pub struct Registration {
    id: String,
    switch_code_verifier: String,
    timestamp: String,
    signature: String,
}

pub enum RegistrationResult {
    Accepted,
    Rejected,
    ClockSkew(i64),
}

pub(crate) async fn create_table(conn: &mut SqliteConnection) -> Result<(), sqlx::Error> {
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS switch_grant (
        target TEXT NOT NULL, verifier TEXT NOT NULL, pk BLOB NOT NULL,
        expires INTEGER NOT NULL, retain_until INTEGER NOT NULL, source TEXT,
        PRIMARY KEY (target, verifier)) WITHOUT ROWID",
    )
    .execute(conn)
    .await?;
    Ok(())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 44 && STANDARD.decode(value).is_ok_and(|bytes| bytes.len() == 32)
}

impl ApiState {
    pub async fn register_switch_grant(
        &self,
        request: &Registration,
    ) -> Result<RegistrationResult, sqlx::Error> {
        let mut conn = self.db.pool.acquire().await?;
        let now = sqlx::query_scalar::<_, i64>("SELECT unixepoch()")
            .fetch_one(&mut *conn)
            .await?;
        register(&mut conn, request, now).await
    }
}

async fn register(
    conn: &mut SqliteConnection,
    request: &Registration,
    now: i64,
) -> Result<RegistrationResult, sqlx::Error> {
    use RegistrationResult::*;
    if request.id.is_empty()
        || request.id.len() > 100
        || request.id.contains('\0')
        || !valid_digest(&request.switch_code_verifier)
        || request.signature.len() != 88
        || request.timestamp.len() > 20
    {
        return Ok(Rejected);
    }
    let Ok(timestamp) = request.timestamp.parse::<i64>() else {
        return Ok(Rejected);
    };
    if timestamp.to_string() != request.timestamp {
        return Ok(Rejected);
    }
    let Some(signature) = STANDARD
        .decode(&request.signature)
        .ok()
        .and_then(|v| sign::Signature::from_bytes(&v).ok())
    else {
        return Ok(Rejected);
    };
    let pk = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT pk FROM peer WHERE id = ? AND COALESCE(status, 1) = 1",
    )
    .bind(&request.id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(pk) = pk.and_then(|pk| sign::PublicKey::from_slice(&pk)) else {
        return Ok(Rejected);
    };
    let signed = [
        b"switch-grant\0",
        request.id.as_bytes(),
        b"\0",
        request.switch_code_verifier.as_bytes(),
        b"\0",
        request.timestamp.as_bytes(),
    ]
    .concat();
    if !sign::verify_detached(&signature, &signed, &pk) {
        return Ok(Rejected);
    }
    if now.abs_diff(timestamp) > CLOCK_SKEW as u64 {
        return Ok(ClockSkew(now));
    }

    sqlx::query("DELETE FROM switch_grant WHERE retain_until < ?")
        .bind(now)
        .execute(&mut *conn)
        .await?;
    // A duplicate registration cannot extend the grant. Keep its row until the
    // same signed timestamp falls outside the clock-skew window.
    sqlx::query(
        "INSERT OR IGNORE INTO switch_grant(target, verifier, pk, expires, retain_until)
        SELECT id, ?, pk, ?, ? FROM peer WHERE id = ? AND pk = ? AND COALESCE(status, 1) = 1
        AND (SELECT COUNT(*) FROM switch_grant) < ?",
    )
    .bind(&request.switch_code_verifier)
    .bind(now + LIFETIME)
    .bind((timestamp + CLOCK_SKEW).max(now + LIFETIME))
    .bind(&request.id)
    .bind(&pk.0[..])
    .bind(MAX_GRANTS)
    .execute(&mut *conn)
    .await?;
    let live = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(
        SELECT 1 FROM switch_grant WHERE target = ? AND verifier = ? AND pk = ? AND expires > ?)",
    )
    .bind(&request.id)
    .bind(&request.switch_code_verifier)
    .bind(&pk.0[..])
    .bind(now)
    .fetch_one(conn)
    .await?;
    Ok(if live { Accepted } else { Rejected })
}

pub async fn redeem_switch_grant(
    conn: &mut SqliteConnection,
    target: &str,
    code: &str,
    source: &str,
    allow_first_use: bool,
) -> Result<bool, sqlx::Error> {
    if !valid_digest(code) {
        return Ok(false);
    }
    let verifier = STANDARD.encode(
        Sha256::new()
            .chain_update(b"switch-grant-verifier\0")
            .chain_update(code.as_bytes())
            .finalize(),
    );
    // A punch and its relay retry use different sockets. Bind both to the
    // first source, without extending the target's ten-second switch window.
    let result = sqlx::query("UPDATE switch_grant SET source = ? WHERE target = ? AND verifier = ?
        AND expires > unixepoch() AND ((? AND source IS NULL) OR source = ?)
        AND EXISTS (SELECT 1 FROM peer WHERE id = target AND pk = switch_grant.pk AND COALESCE(status, 1) = 1)")
        .bind(source).bind(target).bind(verifier).bind(allow_first_use).bind(source).execute(conn).await?;
    Ok(result.rows_affected() == 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::Connection;

    #[tokio::test]
    async fn signed_registration_is_scoped_to_target_source_and_original_deadline() {
        let mut db = SqliteConnection::connect("sqlite::memory:").await.unwrap();
        sqlx::query("CREATE TABLE peer(id TEXT PRIMARY KEY, pk BLOB, status INTEGER)")
            .execute(&mut db)
            .await
            .unwrap();
        create_table(&mut db).await.unwrap();
        let (pk, sk) = sign::gen_keypair();
        sqlx::query("INSERT INTO peer VALUES ('target', ?, 1)")
            .bind(&pk.0[..])
            .execute(&mut db)
            .await
            .unwrap();
        let now: i64 = sqlx::query_scalar("SELECT unixepoch()")
            .fetch_one(&mut db)
            .await
            .unwrap();
        let code = STANDARD.encode([1; 32]);
        let verifier = STANDARD.encode(Sha256::digest(format!("switch-grant-verifier\0{code}")));
        let signed = |timestamp: i64| {
            let message = format!("switch-grant\0target\0{verifier}\0{timestamp}");
            Registration {
                id: "target".into(),
                switch_code_verifier: verifier.clone(),
                timestamp: timestamp.to_string(),
                signature: STANDARD.encode(sign::sign_detached(message.as_bytes(), &sk).to_bytes()),
            }
        };
        let mut forged = signed(now - 60);
        forged.timestamp = (now - 61).to_string();
        assert!(matches!(
            register(&mut db, &forged, now).await.unwrap(),
            RegistrationResult::Rejected
        ));
        assert!(
            matches!(register(&mut db, &signed(now - 60), now).await.unwrap(), RegistrationResult::ClockSkew(t) if t==now)
        );
        let request = signed(now);
        assert!(matches!(
            register(&mut db, &request, now).await.unwrap(),
            RegistrationResult::Accepted
        ));
        assert!(!redeem_switch_grant(&mut db, "other", &code, "A", true)
            .await
            .unwrap());
        assert!(redeem_switch_grant(&mut db, "target", &code, "A", true)
            .await
            .unwrap());
        assert!(redeem_switch_grant(&mut db, "target", &code, "A", true)
            .await
            .unwrap());
        assert!(!redeem_switch_grant(&mut db, "target", &code, "B", false)
            .await
            .unwrap());
        assert!(matches!(
            register(&mut db, &request, now + LIFETIME).await.unwrap(),
            RegistrationResult::Rejected
        ));
        sqlx::query("UPDATE peer SET pk = X'00'")
            .execute(&mut db)
            .await
            .unwrap();
        assert!(!redeem_switch_grant(&mut db, "target", &code, "A", true)
            .await
            .unwrap());
    }
}
