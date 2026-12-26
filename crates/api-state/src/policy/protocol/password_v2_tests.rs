use super::*;
use sodiumoxide::crypto::sealedbox;

fn decode(reply: Signed, signer: &Signer) -> Value {
    let (bytes, signature) = reply.decode(4096).unwrap();
    assert!(sign::verify_detached(
        &signature,
        &signed_bytes(b"TcDesk/policy/v2/device-password\0", &bytes),
        &signer.public
    ));
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn policy_password_v2_rotation_delivery_and_revocation() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let mut signer = fixture_signer();
    signer.password_key = Some(hmacsha256::gen_key());
    let admin = bootstrap_admin(&state).await;
    let key = sign::gen_keypair();
    let host = sign::gen_keypair();
    let peer = Uuid::new_v4();
    let team = Uuid::from_bytes(crate::DEFAULT_TEAM_GUID_BYTES);
    sqlx::query("INSERT INTO peer(guid,id,uuid,pk,team_guid) VALUES(?,'host',?,?,?)")
        .bind(peer.as_bytes().as_slice())
        .bind(BASE64_STANDARD.decode(GUID).unwrap())
        .bind(host.0.as_ref())
        .bind(team.as_bytes().as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
    let poll = || store.bootstrap(&signer, host_proof(&signer, &key, "host", &host));
    poll().await.unwrap();
    let pending = &store.status(GUID).await.unwrap()["bootstrap_requests"][0];
    store.approve_bootstrap(&admin,&signer,GUID,serde_json::from_value(json!({
        "base_revision":"0", "request_id":pending["request_id"],"platform":"linux","peer_id":"host"
    })).unwrap()).await.unwrap();
    let receipt = poll().await.unwrap();
    let id = receipt["enrollment_id"].as_str().unwrap();
    let snapshot = check_snapshot(&receipt["snapshot"], &signer.public).unwrap();

    assert_eq!(
        store.status(GUID).await.unwrap()["managed_password"]["state"],
        "not_issued"
    );
    assert!(state
        .get_scoped_peers(&admin)
        .await
        .iter()
        .any(|p| p.id == "host" && p.managed_password_status.as_deref() == Some("not_issued")));

    let group = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO policy_group(id,name) VALUES(?,'test')")
        .bind(&group)
        .execute(&state.db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE policy_device SET group_id = ? WHERE guid = ?")
        .bind(&group)
        .bind(GUID)
        .execute(&state.db.pool)
        .await
        .unwrap();
    let request = |status: &str, delivery: &str, epoch: i64| {
        let challenge = challenge(&signer, "password_v2", Some(id));
        let payload = serde_json::to_vec(&json!({
            "schema_version":1, "operation":"password_v2", "authority":ORIGIN, "device_guid":GUID,
            "enrollment_id":id, "platform":"linux","nonce":challenge["nonce"],
            "catalog_sha256":catalog().unwrap().sha256, "public_key":BASE64_STANDARD.encode(key.0.as_ref()),
            "applied_revision":snapshot["revision"],"status":status,
            "password_v2":{"peer_id":"host","peer_public_key":BASE64_STANDARD.encode(host.0.as_ref()),
                "delivery_revision":delivery, "password_epoch":epoch}
        })).unwrap();
        DeviceRequest {
            payload: BASE64_STANDARD.encode(&payload),
            signature: BASE64_STANDARD.encode(
                sign::sign_detached(&signed_bytes(PROOF_PREFIX, &payload), &key.1).to_bytes(),
            ),
            challenge: serde_json::from_value(challenge["challenge"].clone()).unwrap(),
        }
    };
    let send = |status: &str, rev: &str, epoch| {
        store.device_password_v2(&signer, request(status, rev, epoch))
    };
    sqlx::query(
        "INSERT INTO policy_device_password(enrollment_id,device_uuid,approved_team,peer_guid,peer_id,peer_pk,peer_team)
         SELECT enrollment_id,device_uuid,peer_team,peer_guid,peer_id,peer_pk,peer_team
         FROM policy_enrollment_host WHERE enrollment_id = ?",
    )
    .bind(id)
    .execute(&state.db.pool)
    .await
    .unwrap();
    let inactive = decode(send("sync", "0", 0).await.unwrap(), &signer);
    assert_eq!(inactive["activated"], false);
    let inventory = || store.password_inventory(&signer, &admin);
    let change = |body: Value, apply| {
        store.change_password_policy(
            &signer,
            &admin,
            serde_json::from_value(body).unwrap(),
            apply,
        )
    };
    let mut body = json!({"base_revision":inventory().await.unwrap()["revision"],
        "scope_kind":"tenant","scope_id":team.to_string(),"effect":"allow",
        "interval_seconds":7200, "activate":true});
    body["preview"] = change(body.clone(), false).await.unwrap()["preview"].clone();
    change(body.clone(), true).await.unwrap();

    let first = decode(send("sync", "0", 0).await.unwrap(), &signer);
    assert_eq!(first["password_epoch"], 1);
    assert_eq!(
        store.status(GUID).await.unwrap()["managed_password"]["state"],
        "pending"
    );
    assert!(state
        .get_scoped_peers(&admin)
        .await
        .iter()
        .any(|p| p.id == "host" && p.managed_password_status.as_deref() == Some("pending")));
    let reveal_request = PasswordReveal {
        peer_guid: peer.to_string(),
    };
    let reveal = || store.reveal_password_v2(&signer, &admin, &reveal_request);
    let offered = || store.reveal_offered_password_v2(&signer, &admin, &reveal_request);
    assert!(reveal().await.is_err());
    let initial = offered().await.unwrap();
    assert_eq!(initial["offered_epoch"], 1);
    assert!(initial["confirmed_epoch"].is_null());
    let ack = decode(send("ack", "1", 1).await.unwrap(), &signer);
    assert!(offered().await.is_err());
    assert_eq!(initial["password"], reveal().await.unwrap()["password"]);
    for field in [
        "delivery_revision",
        "issued_at",
        "password_deadline",
        "sealed_password",
        "lease_expires_at",
    ] {
        assert_eq!(first[field], ack[field]);
    }
    let sealed = BASE64_STANDARD
        .decode(first["sealed_password"].as_str().unwrap())
        .unwrap();
    let password = sealedbox::open(
        &sealed,
        &sign::to_curve25519_pk(&host.0).unwrap(),
        &sign::to_curve25519_sk(&host.1).unwrap(),
    )
    .unwrap();
    assert!(
        reveal().await.unwrap()["password"]
            .as_str()
            .unwrap()
            .as_bytes()
            == password
    );
    assert_eq!(
        store.status(GUID).await.unwrap()["managed_password"]["state"],
        "active"
    );
    assert!(store
        .reveal_device_password(
            &signer,
            &admin,
            PasswordReveal {
                peer_guid: peer.to_string()
            }
        )
        .await
        .is_ok());
    let owner_request = |view: &Value, user: &Value, verified: bool| {
        serde_json::from_value(json!({
            "base_revision":view["revision"], "peer_guid":peer.to_string(),
            "enrollment_id":id, "user_guid":user, "verified":verified
        }))
        .unwrap()
    };
    for approved in [true, false] {
        let user = Uuid::new_v4();
        let tenant = if approved { team } else { Uuid::new_v4() };
        if !approved {
            sqlx::query("INSERT INTO team(guid,name,email,info) VALUES(?,'Other','other','{}')")
                .bind(tenant.as_bytes().as_slice())
                .execute(&state.db.pool)
                .await
                .unwrap();
        }
        sqlx::query(
            "INSERT INTO user(guid,name,password,status,grp,team,role)
            VALUES(?,?,'!',1,randomblob(16),?,2)",
        )
        .bind(user.as_bytes().as_slice())
        .bind(user.to_string())
        .bind(tenant.as_bytes().as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
        let token = Token::new_random();
        state
            .db
            .save_session(&token, &user.as_bytes().to_vec(), false, None)
            .await
            .unwrap();
        let actor = state.find_session(&token).await.unwrap();
        let peers = state.get_scoped_peers(&actor).await;
        let visible = peers
            .iter()
            .any(|p| p.id == "host" && p.managed_password_status.as_deref() == Some("active"));
        assert_eq!(visible, approved);
        assert_eq!(
            store
                .reveal_password_v2(&signer, &actor, &reveal_request)
                .await
                .is_ok(),
            approved
        );
        assert!(store
            .change_password_policy(
                &signer,
                &actor,
                serde_json::from_value(body.clone()).unwrap(),
                false
            )
            .await
            .is_err());
        if approved {
            sqlx::query("UPDATE peer SET user = ? WHERE id = 'host'")
                .bind(&actor.user_id)
                .execute(&state.db.pool)
                .await
                .unwrap();
            let view = inventory().await.unwrap();
            let owner = &view["hosts"][0]["owner"];
            assert_eq!(owner["verified"], false);
            assert_eq!(owner["username"], user.to_string());
            assert_eq!(owner["user_guid"], user.to_string());
            let tenant_view = store.password_inventory(&signer, &actor).await.unwrap();
            assert!(tenant_view["hosts"][0].get("owner").is_none());
            let verify = || owner_request(&view, &owner["user_guid"], true);
            assert!(matches!(
                store
                    .confirm_password_owner(&signer, &actor, verify())
                    .await,
                Err(PolicyError::Forbidden)
            ));
            let wrong_user = owner_request(&view, &json!(Uuid::new_v4().to_string()), true);
            assert!(store
                .confirm_password_owner(&signer, &admin, wrong_user)
                .await
                .is_err());
            store
                .confirm_password_owner(&signer, &admin, verify())
                .await
                .unwrap();
            assert_eq!(
                inventory().await.unwrap()["hosts"][0]["owner"]["verified"],
                true
            );
            let stale = owner_request(&view, &owner["user_guid"], false);
            assert!(matches!(
                store.confirm_password_owner(&signer, &admin, stale).await,
                Err(PolicyError::Conflict(_))
            ));
        }
    }
    assert!(store
        .challenge(
            &signer,
            serde_json::from_value(json!({"operation":"password",
        "device_guid":GUID,"authority":ORIGIN,"enrollment_id":id}))
            .unwrap()
        )
        .await
        .is_err());
    body = json!({"base_revision":inventory().await.unwrap()["revision"],
        "scope_kind":"group","scope_id":group,"effect":"allow",
        "interval_seconds":3600, "activate":true});
    let preview = change(body.clone(), false).await.unwrap();
    assert_eq!(preview["hosts"][0]["interval_seconds"], 3600);
    body["preview"] = preview["preview"].clone();
    change(body.clone(), true).await.unwrap();
    let short = decode(send("sync", "1", 1).await.unwrap(), &signer);
    assert_eq!(
        short["password_deadline"],
        first["issued_at"].as_i64().unwrap() + 3600
    );
    assert_eq!(short["password_epoch"], 1);
    let rotate = |rev: &str, epoch: i64, revoke: bool| {
        store.rotate_password(
            &signer,
            &admin,
            serde_json::from_value(json!({"peer_guid":peer.to_string(),"base_revision":rev,
            "expected_epoch":epoch,"revoke_access":revoke}))
            .unwrap(),
        )
    };
    assert_eq!(rotate("2", 1, false).await.unwrap()["password_epoch"], 2);
    assert!(rotate("2", 1, false).await.is_err());
    assert!(offered().await.is_err());

    let rotated = decode(send("ack", "1", 1).await.unwrap(), &signer);
    assert_eq!(rotated["access_generation"], first["access_generation"]);
    let pending = reveal().await.unwrap();
    assert_eq!(pending["password"].as_str().unwrap().as_bytes(), password);
    assert_eq!(pending["confirmed_epoch"], 1);
    assert_eq!(pending["offered_epoch"], 2);
    let replacement = offered().await.unwrap();
    assert_ne!(replacement["password"], pending["password"]);
    assert_eq!(pending["rotation_pending"], true);
    assert_eq!(rotate("3", 2, false).await.unwrap()["password_epoch"], 2);
    sqlx::query(
        "UPDATE policy_password_v2 SET issued_at=unixepoch()-7201,
            password_deadline=unixepoch()-3601, lease_expires_at=unixepoch()-1",
    )
    .execute(&state.db.pool)
    .await
    .unwrap();
    let authority = password_v2::Authority::from(&signer);
    authority.rotate_due(&state.db.pool).await.unwrap();
    assert_eq!(reveal().await.unwrap(), pending);
    let status = &store.status(GUID).await.unwrap()["managed_password"];
    assert_eq!(status["state"], "active");
    assert_eq!(status["expires_at"], Value::Null);
    let inventory_host = &inventory().await.unwrap()["hosts"][0];
    assert_eq!(inventory_host["can_reveal"], true);
    assert_eq!(inventory_host["confirmed_epoch"], 1);
    assert_eq!(inventory_host["offered_epoch"], 2);
    assert_eq!(inventory_host["rotation_pending"], true);
    let expired = decode(send("ack", "3", 2).await.unwrap(), &signer);
    assert_eq!(expired["delivery_revision"], "3");
    let installed = reveal().await.unwrap();
    assert_eq!(installed["password"], replacement["password"]);
    assert!(offered().await.is_err());
    assert_ne!(installed["password"], pending["password"]);
    assert_eq!(installed["confirmed_epoch"], 2);
    assert_eq!(installed["expires_at"], Value::Null);
    assert_eq!(installed["rotation_pending"], true);
    let (task, a, b) = tokio::join!(
        authority.rotate_due(&state.db.pool),
        send("sync", "3", 2),
        send("sync", "3", 2)
    );
    task.unwrap();
    let a = decode(a.unwrap(), &signer);
    let b = decode(b.unwrap(), &signer);
    assert_eq!(a["password_epoch"], 3);
    assert_eq!(a["sealed_password"], b["sealed_password"]);
    assert_eq!(a["delivery_revision"], "4");
    assert_eq!(a["access_generation"], first["access_generation"]);
    assert_eq!(reveal().await.unwrap()["password"], installed["password"]);
    // The host persisted the delivery but its ACK never arrived.
    send("sync", "4", 3).await.unwrap();
    let confirmed = reveal().await.unwrap();
    assert_eq!(confirmed["confirmed_epoch"], 3);
    assert_eq!(confirmed["rotation_pending"], false);
    assert_ne!(confirmed["password"], installed["password"]);
    rotate("4", 3, true).await.unwrap();
    assert!(reveal().await.is_err());
    assert!(offered().await.is_err());
    let incident = decode(send("sync", "4", 3).await.unwrap(), &signer);
    assert_eq!(incident["access_generation"], 1);
    assert_eq!(incident["password_epoch"], 4);
    send("ack", "5", 4).await.unwrap();
    assert!(reveal().await.is_ok());
    let blocked = decode(send("block", "5", 4).await.unwrap(), &signer);
    assert_eq!(blocked["enabled"], false);
    assert_eq!(
        store.status(GUID).await.unwrap()["managed_password"]["state"],
        "inactive"
    );
    assert!(state
        .get_scoped_peers(&admin)
        .await
        .iter()
        .any(|p| p.id == "host" && p.managed_password_status.is_none()));
    assert!(store
        .reveal_device_password(
            &signer,
            &admin,
            PasswordReveal {
                peer_guid: peer.to_string()
            }
        )
        .await
        .is_err());
    let view = inventory().await.unwrap();
    let owner = &view["hosts"][0]["owner"];
    let revoke = owner_request(&view, &owner["user_guid"], false);
    store
        .confirm_password_owner(&signer, &admin, revoke)
        .await
        .unwrap();
    let view = inventory().await.unwrap();
    assert_eq!(view["hosts"][0]["owner"]["verified"], false);
    let verify = owner_request(&view, &owner["user_guid"], true);
    assert!(store
        .confirm_password_owner(&signer, &admin, verify)
        .await
        .is_err());
    assert_eq!(blocked["access_generation"], 2);
    let stale = decode(send("unblock", "5", 4).await.unwrap(), &signer);
    assert_eq!(stale["local_blocked"], true);
    let resumed = decode(send("unblock", "6", 4).await.unwrap(), &signer);
    assert_eq!(resumed["password_epoch"], 5);
    send("ack", "7", 5).await.unwrap();
    assert!(reveal().await.is_ok());
    body["base_revision"] = inventory().await.unwrap()["revision"].clone();
    body["effect"] = json!("deny");
    body["interval_seconds"] = Value::Null;
    let preview = change(body.clone(), false).await.unwrap();
    assert_eq!(preview["hosts"][0]["enabled"], false);
    body["preview"] = preview["preview"].clone();
    change(body, true).await.unwrap();
    assert!(reveal().await.is_err());
    let denied = decode(send("sync", "7", 5).await.unwrap(), &signer);
    assert_eq!(denied["enabled"], false);
    assert!(offered().await.is_err());
    assert_eq!(denied["access_generation"], 3);
    assert!(denied["sealed_password"].is_null());

    sqlx::query("UPDATE policy_device SET group_id = NULL WHERE guid = ?")
        .bind(GUID)
        .execute(&state.db.pool)
        .await
        .unwrap();
    let inherited = decode(send("sync", "8", 5).await.unwrap(), &signer);
    assert_eq!(inherited["enabled"], true);
    assert_eq!(inherited["password_epoch"], 6);
    assert_eq!(inherited["access_generation"], 4);
    send("ack", "10", 6).await.unwrap();
    assert!(reveal().await.is_ok());
    sqlx::raw_sql("INSERT INTO peer(guid,id,uuid,pk,status)
                    SELECT randomblob(16),'collision',uuid,randomblob(32),0 FROM peer WHERE id='host';
                  DELETE FROM peer WHERE id='collision';")
        .execute(&state.db.pool).await.unwrap();
    assert!(reveal().await.is_err());
    let replaced = decode(send("sync", "10", 6).await.unwrap(), &signer);
    assert_eq!(replaced["access_generation"], 5);
    assert_eq!(replaced["password_epoch"], 7);
    assert_eq!(offered().await.unwrap()["offered_epoch"], 7);
    sqlx::raw_sql(
        "INSERT INTO policy_recovery(request_id,enrollment_id,instance_id,public_key,
        peer_guid,peer_id,peer_pk,registered_pk,reason,state,expires_at)
        SELECT 'case',enrollment_id,'other',randomblob(32),peer_guid,peer_id,peer_pk,peer_pk,
            'duplicate','waiting',unixepoch()+60 FROM policy_enrollment_host;
        UPDATE policy_recovery SET state = 'conflict' WHERE request_id = 'case';
        DELETE FROM policy_recovery WHERE request_id = 'case';",
    )
    .execute(&state.db.pool)
    .await
    .unwrap();
    assert!(offered().await.is_err());
    let resolved = decode(send("sync", "12", 7).await.unwrap(), &signer);
    assert_eq!(resolved["access_generation"], 6);
    assert_eq!(resolved["password_epoch"], 8);
    sqlx::query("UPDATE policy_password_v2 SET password_deadline=unixepoch()-1")
        .execute(&state.db.pool)
        .await
        .unwrap();
    authority.rotate_due(&state.db.pool).await.unwrap();
    let retry = decode(send("sync", "12", 7).await.unwrap(), &signer);
    assert_eq!(retry["sealed_password"], resolved["sealed_password"]);
    assert!(retry["password_deadline"].as_i64().unwrap() > now().unwrap());
    assert!(reveal().await.is_err());
    for status in [0, 1] {
        sqlx::query("UPDATE peer SET status = ? WHERE id = 'host'")
            .bind(status)
            .execute(&state.db.pool)
            .await
            .unwrap();
    }
    let invalid = decode(send("sync", "14", 8).await.unwrap(), &signer);
    assert_eq!(invalid["activated"], true);
    assert_eq!(invalid["enabled"], false);
    assert!(invalid["sealed_password"].is_null());
}

#[tokio::test]
async fn policy_password_v2_ticket_needs_explicit_host_approval() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let mut signer = fixture_signer();
    signer.password_key = Some(hmacsha256::gen_key());
    let admin = bootstrap_admin(&state).await;
    let (public, secret) = sign::gen_keypair();
    let (peer, _) = sign::gen_keypair();
    sqlx::query("INSERT INTO peer(guid,id,uuid,pk) VALUES(randomblob(16),'manual',?,?)")
        .bind(BASE64_STANDARD.decode(GUID).unwrap())
        .bind(peer.as_ref())
        .execute(&state.db.pool)
        .await
        .unwrap();
    let ticket = store
        .ticket(
            &admin,
            &signer,
            GUID,
            serde_json::from_value(json!({
                "base_revision":"0","public_key":BASE64_STANDARD.encode(public.as_ref()),
                "fingerprint":sha256_hex(public.as_ref())
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let request = device_proof(
        &public,
        &secret,
        &challenge(&signer, "enroll", None),
        ticket["ticket"].as_str(),
        None,
        None,
        "enrolling",
    );
    let receipt = store
        .enroll(&signer, serde_json::from_value(request).unwrap())
        .await
        .unwrap();
    let id = receipt["enrollment_id"].as_str().unwrap();
    let snapshot = check_snapshot(&receipt["snapshot"], &signer.public).unwrap();
    let request = |op: &str, status: &str, field: &str, data: Value, challenge: Value| {
        let payload = serde_json::to_vec(&json!({
            "schema_version":1,"authority":ORIGIN,"device_guid":GUID,"enrollment_id":id,
            "operation":op,"platform":"linux","catalog_sha256":catalog().unwrap().sha256,
            "public_key":BASE64_STANDARD.encode(public.as_ref()),"applied_revision":snapshot["revision"],
            "nonce":challenge["nonce"],"status":status,(field):data
        })).unwrap();
        DeviceRequest {
            signature: BASE64_STANDARD.encode(
                sign::sign_detached(&signed_bytes(PROOF_PREFIX, &payload), &secret).to_bytes(),
            ),
            payload: BASE64_STANDARD.encode(payload),
            challenge: serde_json::from_value(challenge["challenge"].clone()).unwrap(),
        }
    };

    let sync = |pk: &sign::PublicKey| {
        store.device_password_v2(
            &signer,
            request(
                "password_v2",
                "sync",
                "password_v2",
                json!({"peer_id":"manual","peer_public_key":BASE64_STANDARD.encode(pk.as_ref()),
            "delivery_revision":"0","password_epoch":0}),
                challenge(&signer, "password_v2", Some(id)),
            ),
        )
    };
    assert!(sync(&public).await.is_err());
    let reply = decode(sync(&peer).await.unwrap(), &signer);
    assert_eq!(reply["activated"], false);
    assert_eq!(reply["enabled"], false);
    assert!(reply["sealed_password"].is_null());
    let inventory = || store.password_inventory(&signer, &admin);
    assert_eq!(inventory().await.unwrap()["hosts"], json!([]));
    let nonce = store
        .challenge(
            &signer,
            serde_json::from_value(json!({
                "operation":"password","authority":ORIGIN,"device_guid":GUID,"enrollment_id":id
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let enable = request(
        "password",
        "enable",
        "device_password",
        json!({
            "peer_id":"manual","peer_public_key":BASE64_STANDARD.encode(peer.as_ref()),
            "consent_id":Uuid::new_v4().to_string(),"tenant_guid":null
        }),
        nonce,
    );
    store.device_password(&signer, enable).await.unwrap();
    assert_eq!(
        inventory().await.unwrap()["hosts"][0]["delivery_status"],
        "legacy"
    );
    assert_eq!(
        decode(sync(&peer).await.unwrap(), &signer)["activated"],
        false
    );
}
