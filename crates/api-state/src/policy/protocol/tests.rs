use super::*;
use crate::{ApiState, UserPasswordInfo};
use std::path::PathBuf;
use utils::AddUserRequest;

const GUID: &str = "Zml4dHVyZS1tYWNoaW5lLWd1aWQ=";
const ORIGIN: &str = "https://policy.example.invalid";

struct Sandbox(PathBuf);

impl Sandbox {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("policy-{}", Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    async fn state(&self) -> ApiState {
        let state = ApiState::new_with_db(self.0.join("db.sqlite3")).await;
        state.policy().initialize_catalog().await.unwrap();
        state
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn fixture_signer() -> Signer {
    sodiumoxide::init().unwrap();
    let seed = sign::Seed(std::array::from_fn(|index| index as u8));
    let (public, secret) = sign::keypair_from_seed(&seed);
    Signer {
        authority: ORIGIN.into(),
        fingerprint: sha256_hex(public.as_ref()),
        public,
        secret,
    }
}

fn check_snapshot(snapshot: &Value, public: &sign::PublicKey) -> Option<Value> {
    let bytes = BASE64_STANDARD.decode(snapshot["payload"].as_str()?).ok()?;
    let signature = BASE64_STANDARD
        .decode(snapshot["signature"].as_str()?)
        .ok()?;
    let signature = sign::Signature::from_bytes(&signature).ok()?;
    sign::verify_detached(&signature, &signed_bytes(SNAPSHOT_PREFIX, &bytes), public)
        .then(|| serde_json::from_slice(&bytes).unwrap())
}

#[test]
fn policy_shared_wire_matches_signed_bytes_and_rejects_tampering() {
    let fixture: Value =
        serde_json::from_slice(include_bytes!("../../../policy/wire-v1.json")).unwrap();
    let signer = fixture_signer();
    let (proof, key) =
        verify_proof(serde_json::from_value(fixture["proof"].clone()).unwrap()).unwrap();
    assert_eq!(
        BASE64_STANDARD.encode(key.as_ref()),
        fixture["device_public_key"]
    );
    assert_eq!(proof.authority, fixture["authority"]);
    assert_eq!(proof.catalog_sha256, catalog().unwrap().sha256);
    assert_eq!(proof.device_guid, fixture["device_guid"]);
    assert_eq!(proof.applied_revision.as_deref(), Some("9007199254740993"));
    let challenge = Challenge {
        schema_version: SCHEMA,
        authority: proof.authority,
        operation: Operation::Sync,
        device_guid: proof.device_guid,
        enrollment_id: proof.enrollment_id,
        nonce: proof.nonce,
        expires_at: 2_000_000_090,
    };
    let envelope = Signed::sign(&signer, CHALLENGE_PREFIX, &challenge).unwrap();
    assert_eq!(
        serde_json::to_value(envelope).unwrap(),
        fixture["challenge"]
    );

    assert_eq!(
        BASE64_STANDARD.encode(signer.public.as_ref()),
        fixture["policy_public_key"]
    );
    let stored = check_snapshot(&fixture["snapshot"], &signer.public).unwrap();
    assert!(check_snapshot(&fixture["tampered_snapshot"], &signer.public).is_none());
    let mut rules = ResolvedRules::default();
    let device = Scope::parse("device", GUID).unwrap();
    rules.layer(
        &Scope::global(),
        serde_json::from_value(json!({
            "defaults": {"enable-confirm-closing-tabs": false, "show-remote-cursor": true, "view-style": "adaptive"},
            "enforced": {},
        }))
        .unwrap(),
    );
    rules.layer(
        &device,
        serde_json::from_value(json!({
            "defaults": {}, "enforced": {"enable-clipboard": false, "image-quality": "balanced"},
        }))
        .unwrap(),
    );
    let response = Snapshot {
        schema_version: SCHEMA,
        authority: &signer.authority,
        device_guid: GUID,
        enrollment_id: fixture["enrollment_id"].as_str().unwrap(),
        revision: "9007199254740993".into(),
        disposition: "active",
        catalog_sha256: &catalog().unwrap().sha256,
        rules,
        unsupported: Vec::new(),
    }
    .sign(&signer)
    .unwrap();
    assert_eq!(serde_json::to_value(response).unwrap(), fixture["snapshot"]);
    assert_eq!(stored["revision"], "9007199254740993");
}

fn challenge(signer: &Signer, operation: &str, id: Option<&str>) -> Value {
    signer.challenge(serde_json::from_value(json!({
        "operation": operation, "device_guid": GUID, "authority": ORIGIN, "enrollment_id": id
    })).unwrap()).unwrap()
}

fn device_proof(
    public: &sign::PublicKey,
    secret: &sign::SecretKey,
    challenge: &Value,
    ticket: Option<&str>,
    id: Option<&str>,
    applied: Option<(&str, Option<Value>)>,
    status: &str,
) -> Value {
    let revision = applied.as_ref().map(|(revision, _)| *revision);
    let mut proof = json!({
        "schema_version": SCHEMA, "operation": if id.is_some() { "sync" } else { "enroll" },
        "authority": ORIGIN, "device_guid": GUID, "enrollment_id": id, "nonce": challenge["nonce"],
        "public_key": BASE64_STANDARD.encode(public.as_ref()), "platform": "linux",
        "catalog_sha256": &catalog().unwrap().sha256, "applied_revision": revision, "status": status,
        "ticket_sha256": ticket.map(|ticket| sha256_hex(ticket.as_bytes())),
    });
    if let Some((_, Some(sources))) = applied {
        proof["effective_sources"] = sources;
    }
    let bytes = serde_json::to_vec(&proof).unwrap();
    let signature = sign::sign_detached(&signed_bytes(PROOF_PREFIX, &bytes), secret);
    let mut request = json!({ "payload": BASE64_STANDARD.encode(bytes), "signature": BASE64_STANDARD.encode(signature.to_bytes()), "challenge": challenge["challenge"] });
    if let Some(ticket) = ticket {
        request["ticket"] = json!(ticket);
    }
    request
}

#[cfg(unix)]
#[test]
fn policy_signer_survives_restart_and_requires_private_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let temp = Sandbox::new();
    let path = temp.0.join("policy_ed25519");
    let original = Signer::open(ORIGIN, &path, true).unwrap();
    let public_key = original.public;
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    drop(original);

    let reopened = Signer::open(ORIGIN, &path, false).unwrap();
    assert_eq!(reopened.public, public_key);
    let message = json!({"revision": "37"});
    let after = Signed::sign(&reopened, SNAPSHOT_PREFIX, &message).unwrap();
    assert_eq!(
        check_snapshot(&serde_json::to_value(after).unwrap(), &public_key),
        Some(message)
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        Signer::open(ORIGIN, &path, false),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied
    ));
    fs::remove_file(&path).unwrap();
    assert!(matches!(
        Signer::open(ORIGIN, &path, false),
        Err(error) if error.kind() == io::ErrorKind::NotFound
    ));
    assert!(!path.exists());
}

#[tokio::test]
async fn policy_enrollment_binds_key_uses_nonce_once_and_delivers_revocation() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    state
        .add_user(AddUserRequest {
            name: "policy-admin".into(),
            password: "test-password".into(),
            confirm_password: "test-password".into(),
            email: "admin@example.invalid".into(),
            is_admin: true,
            group_name: "Default".into(),
        })
        .await
        .unwrap();
    let (_, token) = state
        .user_login(
            &"policy-admin".into(),
            UserPasswordInfo::from_password("test-password"),
            true,
        )
        .await
        .unwrap();
    let admin = state.find_session(&token).await.unwrap();

    let signer = fixture_signer();
    let (public, secret) = sign::gen_keypair();
    let target = Scope::parse("device", GUID).unwrap();
    let changes = serde_json::from_value(json!({
        "base_revision": "0",
        "rules": { "defaults": {}, "enforced": { "enable-clipboard": false, "enable-remote-printer": false } }
    })).unwrap();
    state
        .policy()
        .publish(&admin, target, changes)
        .await
        .unwrap();
    let issue = || {
        serde_json::from_value(json!({
            "base_revision": "1", "public_key": BASE64_STANDARD.encode(public.as_ref()),
            "fingerprint": sha256_hex(public.as_ref())
        }))
        .unwrap()
    };
    let expired = state
        .policy()
        .ticket(&admin, &signer, GUID, issue())
        .await
        .unwrap();
    let expired_nonce = challenge(&signer, "enroll", None);
    sqlx::query("UPDATE policy_ticket SET expires_at = unixepoch()")
        .execute(&state.db.pool)
        .await
        .unwrap();
    let request = device_proof(
        &public,
        &secret,
        &expired_nonce,
        expired["ticket"].as_str(),
        None,
        None,
        "enrolling",
    );
    assert!(matches!(
        state
            .policy()
            .enroll(&signer, serde_json::from_value(request).unwrap())
            .await,
        Err(PolicyError::Forbidden)
    ));

    let ticket = state
        .policy()
        .ticket(&admin, &signer, GUID, issue())
        .await
        .unwrap();
    let ticket = ticket["ticket"].as_str();
    let nonce = challenge(&signer, "enroll", None);
    // Additional callers can request envelopes for this GUID without reserving device slots.
    for _ in 0..32 {
        challenge(&signer, "enroll", None);
    }
    let (wrong_key, wrong_secret) = sign::gen_keypair();
    let wrong = device_proof(
        &wrong_key,
        &wrong_secret,
        &nonce,
        ticket,
        None,
        None,
        "enrolling",
    );
    assert!(matches!(
        state
            .policy()
            .enroll(&signer, serde_json::from_value(wrong).unwrap())
            .await,
        Err(PolicyError::Forbidden)
    ));

    let enroll = device_proof(&public, &secret, &nonce, ticket, None, None, "enrolling");
    let mut swapped = enroll.clone();
    swapped["challenge"] = challenge(&signer, "enroll", None)["challenge"].clone();
    assert!(matches!(
        state
            .policy()
            .enroll(&signer, serde_json::from_value(swapped).unwrap())
            .await,
        Err(PolicyError::Forbidden)
    ));

    let mut expired = enroll.clone();
    let signed: Signed = serde_json::from_value(expired["challenge"].clone()).unwrap();
    let (bytes, _) = signed.decode(2048).unwrap();
    let mut past: Challenge = serde_json::from_slice(&bytes).unwrap();
    past.expires_at = now().unwrap() - 1;
    expired["challenge"] =
        serde_json::to_value(Signed::sign(&signer, CHALLENGE_PREFIX, &past).unwrap()).unwrap();
    assert!(matches!(
        state
            .policy()
            .enroll(&signer, serde_json::from_value(expired).unwrap())
            .await,
        Err(PolicyError::Forbidden)
    ));
    let enrolled = state
        .policy()
        .enroll(&signer, serde_json::from_value(enroll.clone()).unwrap())
        .await
        .unwrap();
    let id = enrolled["enrollment_id"].as_str().unwrap();
    let snapshot = check_snapshot(&enrolled["snapshot"], &signer.public).unwrap();
    assert_eq!(snapshot["enforced"]["enable-clipboard"]["value"], false);
    assert_eq!(snapshot["unsupported"], json!(["enable-remote-printer"]));
    assert_eq!(snapshot["revision"], "2");
    assert!(matches!(
        state
            .policy()
            .enroll(&signer, serde_json::from_value(enroll).unwrap())
            .await,
        Err(PolicyError::Forbidden)
    ));

    let retry_nonce = challenge(&signer, "enroll", None);
    let retry = device_proof(
        &public,
        &secret,
        &retry_nonce,
        ticket,
        None,
        None,
        "enrolling",
    );
    assert_eq!(
        enrolled,
        state
            .policy()
            .enroll(&signer, serde_json::from_value(retry).unwrap())
            .await
            .unwrap()
    );
    let nonce = challenge(&signer, "sync", Some(id));
    let impossible_source = device_proof(
        &public,
        &secret,
        &nonce,
        None,
        Some(id),
        Some((
            "2",
            Some(json!({"enable-remote-printer":"permission_ceiling"})),
        )),
        "applied",
    );
    assert!(matches!(
        state
            .policy()
            .sync(&signer, serde_json::from_value(impossible_source).unwrap())
            .await,
        Err(PolicyError::Forbidden)
    ));
    let sync = device_proof(
        &public,
        &secret,
        &nonce,
        None,
        Some(id),
        Some(("2", Some(json!({"enable-clipboard":"permission_ceiling"})))),
        "applied",
    );
    let synced = state
        .policy()
        .sync(&signer, serde_json::from_value(sync.clone()).unwrap())
        .await
        .unwrap();
    assert_eq!(serde_json::to_value(synced).unwrap(), enrolled["snapshot"]);
    assert!(matches!(
        state
            .policy()
            .sync(&signer, serde_json::from_value(sync).unwrap())
            .await,
        Err(PolicyError::Forbidden)
    ));
    assert_eq!(
        state.policy().status(GUID).await.unwrap()["enrollment"]["status"],
        "unsupported"
    );

    let scope_reply = state
        .policy()
        .scope(Scope::parse("device", GUID).unwrap())
        .await
        .unwrap();
    assert_eq!(scope_reply["effective_report"]["revision"], "2");
    assert_eq!(
        scope_reply["effective_report"]["sources"]["enable-clipboard"],
        "permission_ceiling"
    );
    state.policy().publish(&admin, Scope::parse("device", GUID).unwrap(), serde_json::from_value(json!({
        "base_revision": "2", "rules": {"defaults": {"view-style": "adaptive"}, "enforced": {}}
    })).unwrap()).await.unwrap();
    let scope_reply = state
        .policy()
        .scope(Scope::parse("device", GUID).unwrap())
        .await
        .unwrap();
    assert!(scope_reply["effective_report"].is_null());
    assert_eq!(
        state.policy().status(GUID).await.unwrap()["enrollment"]["effective_report"]["revision"],
        "2"
    );

    let nonce = challenge(&signer, "sync", Some(id));
    let request = device_proof(
        &public,
        &secret,
        &nonce,
        None,
        Some(id),
        Some(("2", None)),
        "applied",
    );
    let sent = state
        .policy()
        .sync(&signer, serde_json::from_value(request).unwrap())
        .await
        .unwrap();
    let sent = check_snapshot(&serde_json::to_value(sent).unwrap(), &signer.public).unwrap();
    assert_eq!(sent["defaults"]["view-style"]["value"], "adaptive");
    assert!(sent["unsupported"].is_null());

    let nonce = challenge(&signer, "sync", Some(id));
    let request = device_proof(
        &public,
        &secret,
        &nonce,
        None,
        Some(id),
        Some(("3", Some(json!({"view-style": "unsupported"})))),
        "applied",
    );
    state
        .policy()
        .sync(&signer, serde_json::from_value(request).unwrap())
        .await
        .unwrap();
    let status = state.policy().status(GUID).await.unwrap();
    let enrollment = &status["enrollment"];
    assert_eq!(enrollment["applied_revision"], "3");
    assert_eq!(enrollment["status"], "unsupported");
    assert_eq!(enrollment["unsupported"], json!([]));
    assert_eq!(
        enrollment["effective_report"]["sources"]["view-style"],
        "unsupported"
    );

    state
        .policy()
        .publish(
            &admin,
            Scope::parse("device", GUID).unwrap(),
            serde_json::from_value(json!({
                "base_revision": "3", "rules": {"defaults": {}, "enforced": {}}
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let nonce = challenge(&signer, "sync", Some(id));
    let request = device_proof(
        &public,
        &secret,
        &nonce,
        None,
        Some(id),
        Some(("3", None)),
        "applied",
    );
    let cleared = state
        .policy()
        .sync(&signer, serde_json::from_value(request).unwrap())
        .await
        .unwrap();
    let cleared = check_snapshot(&serde_json::to_value(cleared).unwrap(), &signer.public).unwrap();
    assert_eq!(cleared["defaults"], json!({}));

    let nonce = challenge(&signer, "sync", Some(id));
    let request = device_proof(
        &public,
        &secret,
        &nonce,
        None,
        Some(id),
        Some(("4", Some(json!({"view-style": "unsupported"})))),
        "applied",
    );
    state
        .policy()
        .sync(&signer, serde_json::from_value(request).unwrap())
        .await
        .unwrap();
    let status = state.policy().status(GUID).await.unwrap();
    assert_eq!(status["enrollment"]["applied_revision"], "4");
    assert_eq!(status["enrollment"]["status"], "applied");
    assert_eq!(
        status["enrollment"]["effective_report"]["sources"],
        json!({})
    );

    state
        .policy()
        .revoke(
            &admin,
            GUID,
            serde_json::from_value(json!({"base_revision": "4"})).unwrap(),
        )
        .await
        .unwrap();
    drop(state);
    let state = temp.state().await;
    let nonce = challenge(&signer, "sync", Some(id));
    let request = device_proof(
        &public,
        &secret,
        &nonce,
        None,
        Some(id),
        Some(("4", None)),
        "applied",
    );
    let revoked = state
        .policy()
        .sync(&signer, serde_json::from_value(request).unwrap())
        .await
        .unwrap();
    let revoked = check_snapshot(&serde_json::to_value(revoked).unwrap(), &signer.public).unwrap();
    assert_eq!(revoked["revision"], "5");
    assert_eq!(revoked["disposition"], "revoked");
    assert_eq!(revoked["enforced"], json!({}));
    let nonce = challenge(&signer, "sync", Some(id));
    let ack = device_proof(
        &public,
        &secret,
        &nonce,
        None,
        Some(id),
        Some(("5", None)),
        "revoked",
    );
    state
        .policy()
        .sync(&signer, serde_json::from_value(ack).unwrap())
        .await
        .unwrap();
    assert_eq!(
        state.policy().status(GUID).await.unwrap()["enrollment"]["status"],
        "revoked"
    );
}

#[tokio::test]
async fn policy_migration_upgrades_a_database_with_existing_peers() {
    use sqlx::{sqlite::SqliteConnectOptions, SqlitePool};
    let temp = Sandbox::new();
    let path = temp.0.join("db.sqlite3");
    let db = SqlitePool::connect_with(
        SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true),
    )
    .await
    .unwrap();
    let (old_schema, _) = include_str!("../../../../api-server/db_v2/create/db.sql")
        .split_once("CREATE TABLE IF NOT EXISTS policy_authority")
        .unwrap();
    sqlx::raw_sql(old_schema).execute(&db).await.unwrap();
    sqlx::query("INSERT INTO peer (guid, id, uuid, pk) VALUES (randomblob(16), 'existing-device', randomblob(16), randomblob(32))")
        .execute(&db).await.unwrap();
    db.close().await;
    let state = temp.state().await;
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM peer WHERE id = 'existing-device')"
    )
    .fetch_one(&state.db.pool)
    .await
    .unwrap());
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM _sqlx_migrations WHERE version = 20261201090000 AND success)"
    )
    .fetch_one(&state.db.pool)
    .await
    .unwrap());
    assert_eq!(state.policy().groups().await.unwrap()["revision"], "0");
}
