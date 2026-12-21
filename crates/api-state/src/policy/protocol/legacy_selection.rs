use super::*;

#[tokio::test]
async fn policy_bootstrap_legacy_selection_requires_confirmation_and_binds_the_chosen_id() {
    for duplicate in [false, true] {
        let temp = Sandbox::new();
        let state = temp.state().await;
        let store = state.policy();
        let signer = fixture_signer();
        let admin = bootstrap_admin(&state).await;
        let key = sign::gen_keypair();
        let host = sign::gen_keypair();
        let other = sign::gen_keypair();
        for (id, pk) in [("Chosen", &host.0), ("Alias", &other.0)] {
            sqlx::query("INSERT INTO peer(guid,id,uuid,pk) VALUES(randomblob(16),?,?,?)")
                .bind(id)
                .bind(BASE64_STANDARD.decode(GUID).unwrap())
                .bind(pk.as_ref())
                .execute(&state.db.pool)
                .await
                .unwrap();
            if !duplicate {
                break;
            }
        }
        let poll = || store.bootstrap(&signer, bootstrap_proof(&signer, &key));
        assert_eq!(poll().await.unwrap(), json!({"state":"pending"}));
        let status = store.status(GUID).await.unwrap();
        let choice = json!({
            "base_revision":status["revision"], "platform":"linux", "peer_id":"Chosen",
            "request_id":status["bootstrap_requests"][0]["request_id"], "confirm_legacy":true
        });
        let approve = |body| {
            store.approve_bootstrap(&admin, &signer, GUID, serde_json::from_value(body).unwrap())
        };
        for (field, value) in [
            ("peer_id", json!("chosen")),
            ("confirm_legacy", json!(false)),
            ("platform", json!("windows")),
            ("request_id", json!("stale")),
        ] {
            let mut invalid = choice.clone();
            invalid[field] = value;
            assert!(approve(invalid).await.is_err());
        }
        let mut invalid = choice.clone();
        invalid["managed_password"] = json!(true);
        assert!(serde_json::from_value::<BootstrapApproval>(invalid).is_err());
        approve(choice).await.unwrap();
        if duplicate {
            let wrong = host_proof(&signer, &key, "Alias", &other);
            assert!(matches!(
                store.bootstrap(&signer, wrong).await,
                Err(PolicyError::Forbidden)
            ));
        }
        let enrolled = poll().await.unwrap();
        assert!(enrolled["enrollment_id"].is_string());
        let correct = host_proof(&signer, &key, "Chosen", &host);
        assert_eq!(store.bootstrap(&signer, correct).await.unwrap(), enrolled);
    }
}
