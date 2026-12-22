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

async fn unbound(
    state: &ApiState,
    signer: &Signer,
    key: &Pair,
    host: &Pair,
    instance: &str,
) -> (crate::AuthenticatedUserInfo, String, Value) {
    let store = state.policy();
    let admin = bootstrap_admin(state).await;
    sqlx::query("INSERT INTO peer(guid,id,uuid,pk,team_guid) VALUES(randomblob(16),'Host',?,?,?)")
        .bind(BASE64_STANDARD.decode(GUID).unwrap())
        .bind(host.0.as_ref())
        .bind(crate::DEFAULT_TEAM_GUID_BYTES.as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
    let ticket = store
        .ticket(
            &admin,
            signer,
            GUID,
            serde_json::from_value(json!({
                "base_revision":"0", "public_key":BASE64_STANDARD.encode(key.0.as_ref()),
                "fingerprint":sha256_hex(key.0.as_ref())
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let enrollment = device_proof(
        &key.0,
        &key.1,
        &challenge(signer, "enroll", None),
        ticket["ticket"].as_str(),
        None,
        None,
        "enrolling",
    );
    let receipt = store
        .enroll(signer, serde_json::from_value(enrollment).unwrap())
        .await
        .unwrap();
    let id = receipt["enrollment_id"].as_str().unwrap();
    store
        .sync(
            signer,
            request(signer, key, None, Some(id), instance, Some("1")),
        )
        .await
        .unwrap();
    let status = store.status(GUID).await.unwrap();
    let choice = &status["host_verification"]["choices"][0];
    assert_eq!(choice["peer_fingerprint"], sha256_hex(host.0.as_ref()));
    (
        admin,
        id.to_owned(),
        json!({
            "base_revision":status["revision"],"peer_id":"Host","selection":choice["selection"]
        }),
    )
}

#[tokio::test]
async fn policy_verify_host_requests_one_proof_and_leaves_password_delivery_to_policy() {
    for allow in [false, true] {
        let temp = Sandbox::new();
        let state = temp.state().await;
        let mut signer = fixture_signer();
        signer.password_key = Some(hmacsha256::gen_key());
        let store = state.policy();
        let (key, host) = (sign::gen_keypair(), sign::gen_keypair());
        let owner = Uuid::new_v4().to_string();
        if allow {
            sqlx::query("INSERT INTO policy_password_scope VALUES('tenant',?,'allow',7200,1)")
                .bind(Uuid::from_bytes(crate::DEFAULT_TEAM_GUID_BYTES).to_string())
                .execute(&state.db.pool)
                .await
                .unwrap();
        }
        let (admin, id, body) = unbound(&state, &signer, &key, &host, &owner).await;
        let verify = || serde_json::from_value(body.clone()).unwrap();
        let mut token = admin.clone();
        token.api_key_id = Some(vec![1; 16]);
        assert!(matches!(
            store.verify_host(&token, &signer, GUID, verify()).await,
            Err(PolicyError::Forbidden)
        ));
        store
            .verify_host(&admin, &signer, GUID, verify())
            .await
            .unwrap();
        let manual = device_proof(
            &key.0,
            &key.1,
            &challenge(&signer, "sync", Some(&id)),
            None,
            Some(&id),
            Some(("1", None)),
            "applied",
        );
        store
            .sync(&signer, serde_json::from_value(manual).unwrap())
            .await
            .unwrap();
        let sync = || {
            store.sync(
                &signer,
                request(&signer, &key, None, Some(&id), &owner, Some("1")),
            )
        };
        assert!(matches!(sync().await, Err(PolicyError::InstanceConflict)));
        if !allow {
            sync().await.unwrap();
        }
        assert_eq!(
            store.password_inventory(&signer, &admin).await.unwrap()["hosts"],
            json!([])
        );
        let proof = request(
            &signer,
            &key,
            Some(("Host", &host)),
            Some(&id),
            &owner,
            Some(if allow { "1" } else { "2" }),
        );
        let result = store.recover(&signer, proof).await.unwrap();
        assert_eq!(result["enrollment_id"], id);
        assert!(store.status(GUID).await.unwrap()["host_verification"].is_null());
        let hosts = store.password_inventory(&signer, &admin).await.unwrap();
        let bound = &hosts["hosts"][0];
        assert_eq!(bound["peer_id"], "Host");
        assert_eq!(bound["enabled"], allow);
        assert_eq!(bound["can_reveal"], false);
        let revision =
            check_snapshot(&result["snapshot"], &signer.public).unwrap()["revision"].clone();
        let nonce = challenge(&signer, "password_v2", Some(&id));
        let payload = serde_json::to_vec(&json!({
            "schema_version":1,"operation":"password_v2","authority":ORIGIN,"device_guid":GUID,
            "enrollment_id":id,"platform":"linux","nonce":nonce["nonce"],"status":"sync",
            "catalog_sha256":catalog().unwrap().sha256,"public_key":BASE64_STANDARD.encode(key.0.as_ref()),
            "applied_revision":revision,"password_v2":{"peer_id":"Host","peer_public_key":BASE64_STANDARD.encode(host.0.as_ref()),
            "delivery_revision":"0","password_epoch":0}
        })).unwrap();
        let reply = store
            .device_password_v2(
                &signer,
                DeviceRequest {
                    payload: BASE64_STANDARD.encode(&payload),
                    signature: BASE64_STANDARD.encode(
                        sign::sign_detached(&signed_bytes(PROOF_PREFIX, &payload), &key.1)
                            .to_bytes(),
                    ),
                    challenge: serde_json::from_value(nonce["challenge"].clone()).unwrap(),
                },
            )
            .await
            .unwrap();
        let delivery: Value = serde_json::from_slice(&reply.decode(4096).unwrap().0).unwrap();
        assert_eq!(delivery["enabled"], allow);
        assert_eq!(delivery["sealed_password"].is_string(), allow);
    }
}

#[tokio::test]
async fn policy_verify_host_rejects_stale_selection_wrong_key_and_clone() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let signer = fixture_signer();
    let store = state.policy();
    let (key, host, wrong) = (
        sign::gen_keypair(),
        sign::gen_keypair(),
        sign::gen_keypair(),
    );
    let owner = Uuid::new_v4().to_string();
    let (admin, id, body) = unbound(&state, &signer, &key, &host, &owner).await;
    let mut stale = body.clone();
    stale["selection"] = json!("old");
    assert!(store
        .verify_host(
            &admin,
            &signer,
            GUID,
            serde_json::from_value(stale).unwrap()
        )
        .await
        .is_err());
    store
        .verify_host(&admin, &signer, GUID, serde_json::from_value(body).unwrap())
        .await
        .unwrap();
    let sync = || {
        store.sync(
            &signer,
            request(&signer, &key, None, Some(&id), &owner, Some("1")),
        )
    };
    assert!(matches!(sync().await, Err(PolicyError::InstanceConflict)));
    let clone = Uuid::new_v4().to_string();
    let proof = request(
        &signer,
        &key,
        Some(("Host", &host)),
        Some(&id),
        &clone,
        Some("1"),
    );
    assert_eq!(
        store.recover(&signer, proof).await.unwrap()["state"],
        "pending"
    );
    let proof = request(
        &signer,
        &key,
        Some(("Host", &wrong)),
        Some(&id),
        &owner,
        Some("1"),
    );
    assert!(matches!(
        store.recover(&signer, proof).await,
        Err(PolicyError::Forbidden)
    ));
    sync().await.unwrap();
    assert_eq!(
        store.password_inventory(&signer, &admin).await.unwrap()["hosts"],
        json!([])
    );
    assert_eq!(
        store.status(GUID).await.unwrap()["host_verification"]["choices"],
        json!([])
    );
}

#[tokio::test]
async fn policy_verify_host_rejects_another_registered_alias_without_requesting_replacement() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let signer = fixture_signer();
    let store = state.policy();
    let (key, host, alias) = (
        sign::gen_keypair(),
        sign::gen_keypair(),
        sign::gen_keypair(),
    );
    let owner = Uuid::new_v4().to_string();
    let (admin, id, body) = unbound(&state, &signer, &key, &host, &owner).await;
    sqlx::query("INSERT INTO peer(guid,id,uuid,pk,team_guid) SELECT randomblob(16),'Alias',uuid,?,team_guid FROM peer WHERE id = 'Host'")
        .bind(alias.0.as_ref()).execute(&state.db.pool).await.unwrap();
    let verify =
        |body| store.verify_host(&admin, &signer, GUID, serde_json::from_value(body).unwrap());
    let sync = || {
        store.sync(
            &signer,
            request(&signer, &key, None, Some(&id), &owner, Some("1")),
        )
    };
    let recover = || {
        request(
            &signer,
            &key,
            Some(("Alias", &alias)),
            Some(&id),
            &owner,
            Some("1"),
        )
    };
    verify(body).await.unwrap();
    assert!(matches!(sync().await, Err(PolicyError::InstanceConflict)));
    let original = recover();
    let replay = serde_json::to_value(&original).unwrap();
    assert!(matches!(
        store.recover(&signer, original).await,
        Err(PolicyError::Forbidden)
    ));
    sync().await.unwrap();
    let status = store.status(GUID).await.unwrap();
    assert_eq!(status["recovery_requests"], json!([]));
    assert!(status["host_verification"]["pending"].is_null());
    let choice = &status["host_verification"]["choices"][0];
    assert_eq!(choice["peer_id"], "Alias");
    verify(json!({"base_revision":status["revision"],"peer_id":"Alias","selection":choice["selection"]})).await.unwrap();
    assert!(matches!(sync().await, Err(PolicyError::InstanceConflict)));
    assert!(store
        .recover(&signer, serde_json::from_value(replay).unwrap())
        .await
        .is_err());
    assert_eq!(
        store.password_inventory(&signer, &admin).await.unwrap()["hosts"],
        json!([])
    );
    assert_eq!(
        store.recover(&signer, recover()).await.unwrap()["enrollment_id"],
        id
    );
    assert_eq!(
        store.password_inventory(&signer, &admin).await.unwrap()["hosts"][0]["peer_id"],
        "Alias"
    );
    sqlx::query("UPDATE peer SET status = 0 WHERE id = 'Alias'")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert_eq!(
        store.status(GUID).await.unwrap()["host_verification"]["invalid"],
        true
    );
}
