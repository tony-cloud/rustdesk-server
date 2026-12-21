use super::*;

type Pair = (sign::PublicKey, sign::SecretKey);

fn request(
    signer: &Signer,
    key: &Pair,
    host: Option<(&str, &Pair)>,
    id: Option<&str>,
    instance: &str,
    revision: Option<&str>,
) -> DeviceRequest {
    let operation = if host.is_some() { "recover" } else { "sync" };
    let challenge = challenge(signer, operation, id);
    let hash = &catalog().unwrap().sha256;
    let mut proof = json!({
        "schema_version":1, "operation":operation, "authority":ORIGIN, "device_guid":GUID,
        "enrollment_id":id, "platform":"linux", "catalog_sha256":hash, "nonce":challenge["nonce"],
        "instance_id":instance, "public_key":BASE64_STANDARD.encode(key.0.as_ref()),
        "applied_revision":revision, "status": "applied"
    });
    if let Some((peer_id, host)) = host {
        let pk = BASE64_STANDARD.encode(host.0.as_ref());
        let payload = serde_json::to_vec(&json!([
            ORIGIN,
            GUID,
            "linux",
            hash,
            challenge["nonce"],
            sha256_hex(key.0.as_ref()),
            peer_id,
            pk,
            id,
            instance,
            false
        ]))
        .unwrap();
        let signature = sign::sign_detached(
            &signed_bytes(b"TcDesk/policy/v1/recover-host\0", &payload),
            &host.1,
        );
        proof["status"] = json!("recover-host");
        proof["bootstrap_host"] = json!({
            "peer_id":peer_id, "peer_public_key":pk, "signature":BASE64_STANDARD.encode(signature.to_bytes())
        });
    }
    let bytes = serde_json::to_vec(&proof).unwrap();
    DeviceRequest {
        payload: BASE64_STANDARD.encode(&bytes),
        signature: BASE64_STANDARD
            .encode(sign::sign_detached(&signed_bytes(PROOF_PREFIX, &bytes), &key.1).to_bytes()),
        challenge: serde_json::from_value(challenge["challenge"].clone()).unwrap(),
    }
}

async fn setup(
    state: &ApiState,
    signer: &Signer,
    key: &Pair,
    host: &Pair,
) -> (crate::AuthenticatedUserInfo, String) {
    let admin = bootstrap_admin(state).await;
    let store = state.policy();
    sqlx::query("INSERT INTO peer(guid,id,uuid,pk) VALUES(randomblob(16),'Host',?,?)")
        .bind(BASE64_STANDARD.decode(GUID).unwrap())
        .bind(host.0.as_ref())
        .execute(&state.db.pool)
        .await
        .unwrap();
    let poll = || store.bootstrap(signer, host_proof(signer, key, "Host", host));
    poll().await.unwrap();
    let request = &store.status(GUID).await.unwrap()["bootstrap_requests"][0];
    store.approve_bootstrap(&admin, signer, GUID, serde_json::from_value(json!({
        "request_id": request["request_id"], "base_revision":"0", "platform":"linux", "peer_id":"Host"
    })).unwrap()).await.unwrap();
    (
        admin,
        poll().await.unwrap()["enrollment_id"]
            .as_str()
            .unwrap()
            .to_owned(),
    )
}

#[tokio::test]
async fn policy_recovery_rotates_only_with_bound_host_and_retries_lost_receipt() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let signer = fixture_signer();
    let (old, new, host) = (
        sign::gen_keypair(),
        sign::gen_keypair(),
        sign::gen_keypair(),
    );
    let (_, id) = setup(&state, &signer, &old, &host).await;
    let instance = Uuid::new_v4().to_string();
    let recover = || {
        request(
            &signer,
            &new,
            Some(("Host", &host)),
            Some(&id),
            &instance,
            Some("2"),
        )
    };
    let original = recover();
    let replay = serde_json::to_value(&original).unwrap();
    let result = store.recover(&signer, original).await.unwrap();
    assert_ne!(result["enrollment_id"], id);
    assert_eq!(
        check_snapshot(&result["snapshot"], &signer.public).unwrap()["revision"],
        "3"
    );
    let confirmation: Signed = serde_json::from_value(result["confirmation"].clone()).unwrap();
    let (bytes, sig) = confirmation.decode(2048).unwrap();
    assert!(sign::verify_detached(
        &sig,
        &signed_bytes(b"TcDesk/policy/v1/recover-confirmation\0", &bytes),
        &signer.public
    ));
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap()["instance_id"],
        instance
    );
    assert!(store
        .recover(&signer, serde_json::from_value(replay).unwrap())
        .await
        .is_err());
    assert_eq!(
        store.recover(&signer, recover()).await.unwrap()["enrollment_id"],
        result["enrollment_id"]
    );
    assert!(store
        .recover(
            &signer,
            request(&signer, &old, Some(("Host", &host)), None, &instance, None)
        )
        .await
        .is_err());
    store
        .sync(
            &signer,
            request(
                &signer,
                &new,
                None,
                result["enrollment_id"].as_str(),
                &instance,
                Some("3"),
            ),
        )
        .await
        .unwrap();
    assert!(store.recover(&signer, recover()).await.is_err());
}

#[tokio::test]
async fn policy_recovery_unknown_keys_require_current_interactive_approval() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let signer = fixture_signer();
    let (key, host) = (sign::gen_keypair(), sign::gen_keypair());
    let (admin, id) = setup(&state, &signer, &key, &host).await;
    let (other, fresh) = (sign::gen_keypair(), sign::gen_keypair());
    let instance = Uuid::new_v4().to_string();
    let poll = || {
        store.recover(
            &signer,
            request(
                &signer,
                &other,
                Some(("Host", &fresh)),
                None,
                &instance,
                None,
            ),
        )
    };
    let pending = poll().await.unwrap();
    assert_eq!(pending["state"], "pending");
    let alias = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO peer(guid,id,uuid,pk) VALUES(randomblob(16),'Alias',?,?)")
        .bind(BASE64_STANDARD.decode(GUID).unwrap())
        .bind(fresh.0.as_ref())
        .execute(&state.db.pool)
        .await
        .unwrap();
    let alias_reply = store
        .recover(
            &signer,
            request(&signer, &other, Some(("Alias", &fresh)), None, &alias, None),
        )
        .await
        .unwrap();
    assert_eq!(alias_reply["state"], "pending");
    let status = store.status(GUID).await.unwrap();
    let alias_status = status["recovery_requests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["peer_id"] == "Alias")
        .unwrap();
    assert_eq!(alias_status["current_peer_id"], "Host");
    assert_eq!(
        alias_status["registered_fingerprint"],
        sha256_hex(host.0.as_ref())
    );
    let decide = |base: &str| {
        serde_json::from_value(json!({
            "request_id":pending["request_id"],"action":"replace","base_revision":base
        }))
        .unwrap()
    };
    assert!(matches!(
        store
            .decide_recovery(&admin, &signer, GUID, decide("1"))
            .await,
        Err(PolicyError::Conflict(_))
    ));
    assert_eq!(poll().await.unwrap(), pending);
    let mut noninteractive = admin.clone();
    noninteractive.api_key_id = Some(vec![0; 16]);
    assert!(matches!(
        store
            .decide_recovery(&noninteractive, &signer, GUID, decide("2"))
            .await,
        Err(PolicyError::Forbidden)
    ));
    store
        .decide_recovery(&admin, &signer, GUID, decide("2"))
        .await
        .unwrap();
    let approved = poll().await.unwrap();
    assert_ne!(approved["enrollment_id"], id);
    assert_eq!(
        check_snapshot(&approved["snapshot"], &signer.public).unwrap()["revision"],
        "3"
    );
    assert!(store
        .decide_recovery(&admin, &signer, GUID, decide("3"))
        .await
        .is_err());
}

#[tokio::test]
async fn policy_recovery_clone_stays_blocked_until_replacement_and_restored_sync_preserves_revision(
) {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let signer = fixture_signer();
    let (key, host) = (sign::gen_keypair(), sign::gen_keypair());
    let (admin, id) = setup(&state, &signer, &key, &host).await;
    let owner = Uuid::new_v4().to_string();
    let clone = Uuid::new_v4().to_string();
    let sync = |instance: &str, rev: &str| {
        store.sync(
            &signer,
            request(&signer, &key, None, Some(&id), instance, Some(rev)),
        )
    };
    let recover = || {
        store.recover(
            &signer,
            request(
                &signer,
                &key,
                Some(("Host", &host)),
                Some(&id),
                &clone,
                Some("2"),
            ),
        )
    };
    sync(&owner, "2").await.unwrap();
    let short_lived = Uuid::new_v4().to_string();
    for other in [&short_lived, &clone] {
        let pending = store
            .recover(
                &signer,
                request(
                    &signer,
                    &key,
                    Some(("Host", &host)),
                    Some(&id),
                    other,
                    Some("2"),
                ),
            )
            .await
            .unwrap();
        assert_eq!(pending["state"], "pending");
    }
    sqlx::query("UPDATE policy_instance SET expires_at=0")
        .execute(&state.db.pool)
        .await
        .unwrap();
    let owner = Uuid::new_v4().to_string();
    sync(&owner, "2").await.unwrap();
    let stale = sync(&owner, "1").await.unwrap();
    assert_eq!(
        store.status(GUID).await.unwrap()["recovery_requests"],
        json!([])
    );
    assert_eq!(
        check_snapshot(&json!(stale), &signer.public).unwrap()["revision"],
        "2"
    );
    assert_eq!(
        store.status(GUID).await.unwrap()["enrollment"]["applied_revision"],
        "2"
    );
    assert!(matches!(
        sync(&clone, "2").await,
        Err(PolicyError::InstanceConflict)
    ));
    let pending = recover().await.unwrap();
    assert_eq!(pending["state"], "pending");
    sync(&owner, "2").await.unwrap();
    assert_eq!(recover().await.unwrap()["state"], "conflict");
    let replace = || {
        store.decide_recovery(
            &admin,
            &signer,
            GUID,
            serde_json::from_value(json!({
                "request_id":pending["request_id"],"action":"replace","base_revision":"2"
            }))
            .unwrap(),
        )
    };
    assert!(matches!(
        replace().await,
        Err(PolicyError::InstanceConflict)
    ));
    sqlx::query("UPDATE policy_instance SET expires_at=0")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert!(matches!(
        sync(&clone, "2").await,
        Err(PolicyError::InstanceConflict)
    ));
    replace().await.unwrap();
    assert!(matches!(
        sync(&clone, "2").await,
        Err(PolicyError::RecoveryNeeded)
    ));
    let retired = sync(&owner, "2").await.unwrap();
    assert_eq!(
        check_snapshot(&json!(retired), &signer.public).unwrap()["disposition"],
        "revoked"
    );
    let replacement = recover().await.unwrap();
    assert_ne!(replacement["enrollment_id"], id);
    sqlx::query("UPDATE policy_instance SET expires_at=0")
        .execute(&state.db.pool)
        .await
        .unwrap();
    let retired = store
        .recover(
            &signer,
            request(&signer, &key, Some(("Host", &host)), None, &owner, None),
        )
        .await
        .unwrap();
    assert_eq!(retired["state"], "pending");
}
