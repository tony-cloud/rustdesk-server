use super::*;

fn metadata(reply: &Value, signer: &Signer) -> Value {
    let signed: Signed = serde_json::from_value(reply["branding"].clone()).unwrap();
    let (bytes, signature) = signed.decode(4096).unwrap();
    assert!(sign::verify_detached(
        &signature,
        &signed_bytes(b"TcDesk/policy/v1/branding\0", &bytes),
        &signer.public
    ));
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn policy_branding_follows_active_enrollment_and_verified_team() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let signer = fixture_signer();
    let (public, secret) = sign::gen_keypair();
    let id = Uuid::new_v4().to_string();
    let team = Uuid::from_bytes(crate::DEFAULT_TEAM_GUID_BYTES);
    let pool = &state.db.pool;
    sqlx::query("INSERT INTO policy_device(guid) VALUES(?)")
        .bind(GUID)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO policy_enrollment(id, device_guid, public_key, authority, signer_sha256,
         platform, catalog_sha256, delivered_revision) VALUES(?,?,?,?,?,'linux',?,2)",
    )
    .bind(&id)
    .bind(GUID)
    .bind(public.as_ref())
    .bind(ORIGIN)
    .bind(&signer.fingerprint)
    .bind(&catalog().unwrap().sha256)
    .execute(pool)
    .await
    .unwrap();
    let peer: Vec<u8> = sqlx::query_scalar(
        "INSERT INTO peer(guid,id,uuid,pk,team_guid) VALUES(randomblob(16),'host',?,randomblob(32),?)
         RETURNING guid",
    )
    .bind(BASE64_STANDARD.decode(GUID).unwrap())
    .bind(team.as_bytes().as_slice())
    .fetch_one(pool)
    .await
    .unwrap();
    let request = |revision: &str| {
        let challenge = challenge(&signer, "branding", Some(&id));
        let payload = serde_json::to_vec(&json!({
            "schema_version":1, "operation":"branding", "authority":ORIGIN, "device_guid":GUID,
            "enrollment_id":id, "platform":"linux", "nonce":challenge["nonce"],
            "public_key":BASE64_STANDARD.encode(public.as_ref()), "catalog_sha256":catalog().unwrap().sha256,
            "applied_revision":revision, "status":"applied"
        })).unwrap();
        DeviceRequest {
            payload: BASE64_STANDARD.encode(&payload),
            signature: BASE64_STANDARD.encode(
                sign::sign_detached(&signed_bytes(PROOF_PREFIX, &payload), &secret).to_bytes(),
            ),
            challenge: serde_json::from_value(challenge["challenge"].clone()).unwrap(),
        }
    };
    let fetch = || store.branding(&signer, request("2"), None);
    assert!(matches!(
        store.branding(&signer, request("1"), None).await,
        Err(PolicyError::Forbidden)
    ));
    let defaults = metadata(&fetch().await.unwrap(), &signer);
    assert_eq!(defaults["tenant_guid"], team.to_string());
    assert_eq!(defaults["client_title"], "TcDesk");

    recovery::bind_host(&mut pool.acquire().await.unwrap(), &id, &peer)
        .await
        .unwrap();
    let logo = b"stored logo";
    sqlx::query(
        "INSERT INTO tenant_branding(team_guid,web_title,client_title,accent_color,logo_png)
         VALUES(?,'Web','Client','#AABBCC',?)",
    )
    .bind(team.as_bytes().as_slice())
    .bind(logo.as_slice())
    .execute(pool)
    .await
    .unwrap();
    let proof = request("2");
    let replay = serde_json::to_value(&proof).unwrap();
    let payload: Value =
        serde_json::from_slice(&BASE64_STANDARD.decode(&proof.payload).unwrap()).unwrap();
    let reply = store.branding(&signer, proof, None).await.unwrap();
    let hash = sha256_hex(logo);
    assert_eq!(reply["logo_png"], BASE64_STANDARD.encode(logo));
    assert_eq!(
        metadata(&reply, &signer),
        json!({
            "schema_version":1, "authority":ORIGIN, "device_guid":GUID, "enrollment_id":id,
            "nonce":payload["nonce"], "tenant_guid":team.to_string(), "client_title":"Client",
            "accent_color":"#AABBCC", "logo_sha256":hash
        })
    );
    assert!(matches!(
        store
            .branding(&signer, serde_json::from_value(replay).unwrap(), None)
            .await,
        Err(PolicyError::Forbidden)
    ));
    let cached = store
        .branding(&signer, request("2"), Some(&hash))
        .await
        .unwrap();
    assert!(cached["logo_png"].is_null());
    assert_eq!(metadata(&cached, &signer)["logo_sha256"], hash);

    let other: Vec<u8> = sqlx::query_scalar(
        "INSERT INTO team(guid,name,email,info) VALUES(randomblob(16),'Other','Other','{}')
         RETURNING guid",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO peer(guid,id,uuid,pk,team_guid)
         SELECT randomblob(16),'alias',uuid,randomblob(32),? FROM peer WHERE guid = ?",
    )
    .bind(other)
    .bind(&peer)
    .execute(pool)
    .await
    .unwrap();
    let conflict = fetch().await.unwrap();
    assert!(metadata(&conflict, &signer)["tenant_guid"].is_null());
    assert!(conflict["logo_png"].is_null());
    sqlx::query("UPDATE peer SET team_guid = NULL WHERE id = 'alias'")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE tenant_branding SET logo_png = NULL")
        .execute(pool)
        .await
        .unwrap();
    let cleared = store
        .branding(&signer, request("2"), Some(&hash))
        .await
        .unwrap();
    let result = metadata(&cleared, &signer);
    assert_eq!(result["tenant_guid"], team.to_string());
    assert!(result["logo_sha256"].is_null());
    assert!(cleared["logo_png"].is_null());

    sqlx::query("UPDATE peer SET pk = randomblob(32) WHERE guid = ?")
        .bind(&peer)
        .execute(pool)
        .await
        .unwrap();
    let stale = metadata(&fetch().await.unwrap(), &signer);
    assert!(stale["tenant_guid"].is_null());
    assert_eq!(stale["client_title"], "TcDesk");
    assert_eq!(stale["accent_color"], "#007ACC");
    sqlx::query("UPDATE policy_enrollment SET revoked_revision = 3")
        .execute(pool)
        .await
        .unwrap();
    assert!(matches!(fetch().await, Err(PolicyError::Forbidden)));
}
