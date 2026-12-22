use super::*;
use base64::prelude::BASE64_URL_SAFE_NO_PAD;

fn signature(key: &sign::SecretKey, domain: &str, data: &[u8]) -> String {
    let bytes = signed_bytes(format!("TcDesk/remember/v2/{domain}\0").as_bytes(), data);
    BASE64_STANDARD.encode(sign::sign_detached(&bytes, key).to_bytes())
}

fn signed(key: &sign::SecretKey, domain: &str, body: &Value) -> Value {
    let bytes = serde_json::to_vec(body).unwrap();
    json!({"payload":BASE64_STANDARD.encode(&bytes),"signature":signature(key,domain,&bytes)})
}

async fn call(
    store: &PolicyStore<'_>,
    signer: &Signer,
    host: &sign::SecretKey,
    body: &mut Value,
    allowed: bool,
) -> Value {
    body["nonce"] = json!(Token::new_random().to_base64());
    body["issued_at"] = json!(now().unwrap());
    let request = signed(host, "host", body);
    let (ok, reply) = store
        .remember_host(signer, serde_json::from_value(request).unwrap())
        .await
        .unwrap();
    assert_eq!(
        ok, allowed,
        "{} returned unexpected decision",
        body["operation"]
    );
    let domain = if allowed { "decision" } else { "denial" };
    let (payload, sig) = reply.decode(4096).unwrap();
    assert!(sign::verify_detached(
        &sig,
        &signed_bytes(
            format!("TcDesk/remember/v2/{domain}\0").as_bytes(),
            &payload
        ),
        &signer.public
    ));
    let claims: Value = serde_json::from_slice(&payload).unwrap();
    assert_eq!(
        claims["request_hash"],
        sha256_hex(&serde_json::to_vec(&body).unwrap())
    );
    body["decision"] = serde_json::to_value(reply).unwrap();
    claims
}

#[tokio::test]
async fn remembered_connections_survive_rotation_and_revoke_independently() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let mut signer = fixture_signer();
    signer.password_key = Some(hmacsha256::gen_key());
    let admin = bootstrap_admin(&state).await;
    let user = Uuid::from_slice(&admin.user_id).unwrap().to_string();
    let (machine, host, client, proof_key) = (
        sign::gen_keypair(),
        sign::gen_keypair(),
        sign::gen_keypair(),
        sign::gen_keypair(),
    );
    let peer = Uuid::new_v4();
    let team = Uuid::from_bytes(crate::DEFAULT_TEAM_GUID_BYTES);
    sqlx::query("INSERT INTO peer(guid,id,uuid,pk,team_guid) VALUES(?,'host',?,?,?), (randomblob(16),'client',randomblob(16),?,NULL)")
        .bind(peer.as_bytes().as_slice()).bind(BASE64_STANDARD.decode(GUID).unwrap()).bind(host.0.as_ref())
        .bind(team.as_bytes().as_slice()).bind(client.0.as_ref()).execute(&state.db.pool).await.unwrap();
    let poll = || store.bootstrap(&signer, host_proof(&signer, &machine, "host", &host));
    poll().await.unwrap();
    let pending = &store.status(GUID).await.unwrap()["bootstrap_requests"][0];
    store.approve_bootstrap(&admin,&signer,GUID,serde_json::from_value(json!({
        "base_revision":"0","request_id":pending["request_id"],"platform":"linux","peer_id":"host"
    })).unwrap()).await.unwrap();
    let enrollment = poll().await.unwrap()["enrollment_id"].clone();
    sqlx::query("INSERT INTO policy_password_scope(scope_kind,scope_id,effect,activated) VALUES ('tenant',?,'allow',1)")
        .bind(team.to_string()).execute(&state.db.pool).await.unwrap();
    let rotate = |epoch: i64, revoke: bool| {
        store.rotate_password(&signer,&admin,serde_json::from_value(json!({
        "peer_guid":peer.to_string(),"base_revision":epoch.to_string(),"expected_epoch":epoch,"revoke_access":revoke
    })).unwrap())
    };
    rotate(0, false).await.unwrap();
    sqlx::query("UPDATE policy_password_v2 SET ack_revision=delivery_revision")
        .execute(&state.db.pool)
        .await
        .unwrap();
    let book = Uuid::new_v4();
    sqlx::query("INSERT INTO ab(guid,name,owner,personal,info) VALUES(?,'Test',?,1,'{}')")
        .bind(book.as_bytes().as_slice())
        .bind(&admin.user_id)
        .execute(&state.db.pool)
        .await
        .unwrap();
    let book = book.to_string();
    let entry = |alias: &str| {
        serde_json::from_value(json!({"id":"host","alias":alias,"tags":["lab"]})).unwrap()
    };
    state.add_ab_peer(&book, entry("Original")).await.unwrap();
    let account = |body: Value| {
        store.remember_account(&signer, &admin, serde_json::from_value(body).unwrap())
    };
    let scope = Token::new_random().to_base64();
    let mut renewals = Vec::new();
    let mut password_session = Value::Null;
    let revoke = |body: Value, apply| {
        store.remember_revoke(&admin, serde_json::from_value(body).unwrap(), apply)
    };
    for destination in ["client", "account"] {
        let cloud = destination == "account";
        let mut id = Value::Null;
        for pass in ["remove", "issue", "use", "revoke"] {
            if !cloud && pass == "remove" {
                continue;
            }
            let save = pass != "use";
            if save {
                id = Value::Null;
            }
            let challenge=format!("TC2.{}",BASE64_URL_SAFE_NO_PAD.encode(serde_json::to_vec(&json!({
                "nonce":Token::new_random().to_base64(),"peer_id":"host","peer_public_key":BASE64_STANDARD.encode(host.0.as_ref()),
                "authority":ORIGIN,"enrollment_id":enrollment,"peer_guid":peer.to_string()
            })).unwrap()));
            let attempt = json!({"challenge":challenge,"client_id":"client","client_public_key":BASE64_STANDARD.encode(client.0.as_ref()),
                "proof_public_key":BASE64_STANDARD.encode(proof_key.0.as_ref()),"session_id":"42","mode":"desktop","scope":scope,
                "action":if save{"remember"}else{"use"},"destination":destination,"management_id":if cloud{Value::Null}else{id.clone()}});
            let payload = serde_json::to_vec(&attempt).unwrap();
            let proof = json!({"attempt":signed(&proof_key.1,"controller",&attempt),
                "registration_signature":signature(&client.1,"registration",&payload)});
            let grant = if cloud {
                account(json!({"operation":"grant","proof":proof}))
                    .await
                    .unwrap()
            } else {
                if save {
                    id = json!(Uuid::new_v4().to_string());
                }
                Value::Null
            };
            let mut req = json!({"operation":"check","authority":ORIGIN,"enrollment_id":enrollment,
                "peer_guid":peer.to_string(),"peer_id":"host","challenge":challenge,"session_id":"42",
                "mode":"desktop","scope":scope,"source":"managed","password_epoch":save.then_some(1),
                "access_generation":0,"reset_generation":0,"personal_generation":0,
                "management_id":id,"proof":proof,"account_grant":grant,"decision":null,"receipt":null});
            let checked = call(&store, &signer, &host.1, &mut req, true).await;
            id = checked["management_id"].clone();
            req["management_id"] = id.clone();
            req["operation"] = json!("admit");
            let admission = call(&store, &signer, &host.1, &mut req, true).await;
            if save {
                let mut receipt = json!({"attempt_hash":sha256_hex(&payload),"decision_nonce":admission["nonce"],
                    "user_guid":cloud.then_some(&user),"issued_at":admission["issued_at"],"expires_at":admission["expires_at"]});
                for field in [
                    "authority",
                    "enrollment_id",
                    "peer_guid",
                    "session_id",
                    "challenge",
                    "mode",
                    "scope",
                    "source",
                    "password_epoch",
                    "access_generation",
                    "reset_generation",
                    "personal_generation",
                    "management_id",
                ] {
                    receipt[field] = req[field].clone();
                }
                let envelope = signed(&host.1, "receipt", &receipt);
                if pass == "revoke" {
                    let mut selector = json!({"token_type":destination,"management_id":id});
                    let preview = revoke(selector.clone(), false).await.unwrap();
                    assert_eq!(preview["count"], 1);
                    selector["preview"] = preview["preview"].clone();
                    assert_eq!(revoke(selector, true).await.unwrap()["revoked"], 1);
                } else {
                    password_session = req.clone();
                    password_session["operation"] = json!("renew");
                    for key in ["management_id", "password_epoch", "account_grant", "proof"] {
                        password_session[key] = Value::Null;
                    }
                }
                if cloud {
                    let claim = json!({"operation":"issue","receipt":envelope,"proof":proof,
                        "signature":signature(&proof_key.1,"claim",&serde_json::to_vec(&receipt).unwrap())});
                    if pass != "revoke" {
                        assert_eq!(account(claim.clone()).await.unwrap()["management_id"], id);
                    }
                    assert!(account(claim).await.is_err());
                    if pass == "remove" {
                        let eligible = json!({"operation":"eligible","peer_guid":peer.to_string(),"peer_id":"host",
                            "peer_public_key":BASE64_STANDARD.encode(host.0.as_ref()),"mode":"desktop","scope":scope});
                        state.add_ab_peer(&book, entry("Renamed")).await.unwrap();
                        assert_eq!(
                            state
                                .get_ab_peer(&book, "host")
                                .await
                                .unwrap()
                                .alias
                                .as_deref(),
                            Some("Renamed")
                        );
                        assert_eq!(
                            account(eligible.clone()).await.unwrap()["management_id"],
                            id
                        );
                        state
                            .delete_ab_peer(&book, vec!["host".into()])
                            .await
                            .unwrap();
                        state.add_ab_peer(&book, entry("Restored")).await.unwrap();
                        let result = account(eligible).await.unwrap();
                        assert_eq!(result["eligible"], true);
                        assert_eq!(result["saved"], false);
                    }
                } else {
                    req["operation"] = json!("register");
                    req["receipt"] = envelope;
                    if pass != "revoke" {
                        call(&store, &signer, &host.1, &mut req, true).await;
                    }
                    call(&store, &signer, &host.1, &mut req, false).await;
                }
            } else {
                req["proof"] = Value::Null;
                req["account_grant"] = Value::Null;
                req["operation"] = json!("renew");
                renewals.push(req);
            }
        }
    }
    let list = store.remember_tokens(&admin).await.unwrap();
    assert_eq!(
        list["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t["status"] == "active")
            .count(),
        2
    );
    for name in [
        "account_box",
        "proof_pk",
        "handle",
        "signature",
        "password",
        "nonce",
    ] {
        assert!(!list.to_string().contains(name));
    }
    rotate(1, false).await.unwrap();
    state
        .sign_out_everywhere(&admin, Uuid::parse_str(&user).unwrap())
        .await
        .unwrap();
    assert!(state.find_session(&admin.access_token).await.is_none());
    assert!(store.remember_tokens(&admin).await.is_err());
    for req in &mut renewals {
        call(&store, &signer, &host.1, req, true).await;
    }
    let (_, login) = state
        .user_login(
            &"approver".into(),
            UserPasswordInfo::from_password("test-password"),
            true,
        )
        .await
        .unwrap();
    let admin = state.find_session(&login).await.unwrap();
    let revoke = |body: Value, apply| {
        store.remember_revoke(&admin, serde_json::from_value(body).unwrap(), apply)
    };
    assert!(matches!(
        revoke(json!({"token_type":"client","client_id":"unknown"}), false).await,
        Err(PolicyError::NotFound)
    ));
    assert!(matches!(
        revoke(json!({"token_type":"account","client_id":"client"}), false).await,
        Err(PolicyError::Invalid(_))
    ));
    for (i, mut selector) in [
        json!({"token_type":"client","client_id":"client"}),
        json!({"token_type":"account","user_guid":user}),
    ]
    .into_iter()
    .enumerate()
    {
        let preview = revoke(selector.clone(), false).await.unwrap();
        assert_eq!(preview["count"], 1);
        selector["preview"] = preview["preview"].clone();
        for _ in 0..2 {
            assert_eq!(revoke(selector.clone(), true).await.unwrap()["revoked"], 1);
        }
        assert!(state.find_session(&admin.access_token).await.is_some());
        call(&store, &signer, &host.1, &mut renewals[i], false).await;
        if i == 0 {
            call(&store, &signer, &host.1, &mut renewals[1], true).await;
        }
    }
    call(&store, &signer, &host.1, &mut password_session, true).await;
    store.rotate_password(&signer,&admin,serde_json::from_value(json!({
        "peer_guid":peer.to_string(),"base_revision":"2","expected_epoch":2,"revoke_access":true
    })).unwrap()).await.unwrap();
    call(&store, &signer, &host.1, &mut password_session, false).await;
}
