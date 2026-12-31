use super::*;
use crate::{ApiState, UserPasswordInfo};
use std::path::PathBuf;
use utils::AddUserRequest;

#[path = "branding_tests.rs"]
mod branding_tests;

#[path = "legacy_selection.rs"]
mod legacy_selection;

#[path = "recovery_tests.rs"]
mod recovery_tests;

#[path = "password_v2_tests.rs"]
mod password_v2_tests;

#[path = "remembered/tests.rs"]
mod remembered_tests;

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
        let _ = fs::remove_dir_all(&self.0);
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
        password_key: None,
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
        password_epoch: None,
        instance_tracking: None,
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
    let predecessor = check_snapshot(&fixture["predecessor_snapshot"], &signer.public).unwrap();
    assert_eq!(predecessor["catalog_sha256"], PREDECESSOR_CATALOG_SHA256);
    let predecessor_23 =
        check_snapshot(&fixture["predecessor_23_snapshot"], &signer.public).unwrap();
    assert_eq!(predecessor_23["catalog_sha256"], CATALOG_23_SHA256);
    let predecessor_33 =
        check_snapshot(&fixture["predecessor_33_snapshot"], &signer.public).unwrap();
    assert_eq!(predecessor_33["catalog_sha256"], CATALOG_33_SHA256);
    let predecessor_38 =
        check_snapshot(&fixture["predecessor_38_snapshot"], &signer.public).unwrap();
    assert_eq!(predecessor_38["catalog_sha256"], CATALOG_38_SHA256);
    let predecessor_50 =
        check_snapshot(&fixture["predecessor_50_snapshot"], &signer.public).unwrap();
    assert_eq!(predecessor_50["catalog_sha256"], CATALOG_50_SHA256);
    let predecessor_54 =
        check_snapshot(&fixture["predecessor_54_snapshot"], &signer.public).unwrap();
    assert_eq!(predecessor_54["catalog_sha256"], CATALOG_54_SHA256);
    let predecessor_59 =
        check_snapshot(&fixture["predecessor_59_snapshot"], &signer.public).unwrap();
    assert_eq!(predecessor_59["catalog_sha256"], CATALOG_59_SHA256);
    assert_eq!(predecessor_59["revision"], "9007199254740993");
    assert_eq!(predecessor_59["disposition"], "active");
    let predecessor_72 =
        check_snapshot(&fixture["predecessor_72_snapshot"], &signer.public).unwrap();
    assert_eq!(predecessor_72["catalog_sha256"], CATALOG_72_SHA256);
    assert_eq!(predecessor_72["revision"], "9007199254740993");
    assert_eq!(predecessor_72["disposition"], "active");
    let predecessor_136 =
        check_snapshot(&fixture["predecessor_136_snapshot"], &signer.public).unwrap();
    assert_eq!(predecessor_136["catalog_sha256"], CATALOG_136_SHA256);
    assert_eq!(predecessor_136["revision"], "9007199254740993");
    assert_eq!(predecessor_136["disposition"], "active");
    let mut rules = ResolvedRules::default();
    let template = Scope::parse("template", crate::policy::store::DEFAULT_TEMPLATE_ID).unwrap();
    let device = Scope::parse("device", GUID).unwrap();
    rules.layer(
        &Scope::global(),
        serde_json::from_value(json!({
            "defaults": {"allow-always-software-render": true, "allow-remove-wallpaper": true, "codec-preference": "vp9",
                "collapse-toolbar": true, "custom-image-quality": 2000,
                "displays-as-individual-windows": true, "edge-scroll-edge-thickness": 20, "enable-abr": false,
                "enable-confirm-closing-tabs": false, "enable-udp-punch": true,
                "follow-remote-cursor": true,
                "lang": "default", "peer-sorting": "Status", "relay-fallback-delay": 0.3,
                "reverse-mouse-wheel": false, "scroll-style": "scrolledge",
                "show-connection-ip": true,
                "show-monitors-toolbar": true, "show-remote-cursor": true, "sync-ab-tags": true,
                "theme": "system", "use-texture-render": false, "view-style": "adaptive", "zoom-cursor": true},
            "enforced": {},
        }))
        .unwrap(),
    );
    rules.layer(
        &template,
        serde_json::from_value(json!({
            "defaults": {
                "allow-hide-cm": true,
                "hide-recording-button": true,
                "whitelist": "10.0.0.0/8"
            },
            "enforced": {
                "access-mode": "full",
                "direct-access-port": 21118,
                "hide-stop-service": true,
                "temporary-password-length": 8
            },
        }))
        .unwrap(),
    );
    rules.layer(
        &device,
        serde_json::from_value(json!({
            "defaults": {}, "enforced": {"allow-auto-disconnect": true, "allow-auto-record-incoming": false,
                "allow-auto-record-outgoing": false, "auto-disconnect-timeout": 7,
                "custom-fps": 120, "disable-audio": true, "disable-clipboard": true, "i444": false,
                "enable-clipboard": false, "enable-file-copy-paste": false, "enable-hwcodec": false, "enable-ipv6-punch": true,
                "enable-tcp-punch": false, "enable-webrtc": false, "filter-ab-by-intersection": false,
                "follow-remote-window": false,
                "image-quality": "balanced", "keep-awake-during-incoming-sessions": false,
                "lock-after-session-end": true, "one-way-clipboard-redirection": true, "one-way-file-transfer": true,
                "mask-connection-ip": true, "show-connection-location": false,
                "peer-card-ui-type": "2", "privacy-mode": false, "show-quality-monitor": true,
                "swap-left-right-mouse": true, "trackpad-speed": 1000,
                "sync-ab-with-recent-sessions": false, "sync-init-clipboard": false, "terminal-persistent": false,
                "use-all-my-displays-for-the-remote-session": false, "view-only": true},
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
        unsupported: vec!["main-window-always-on-top".into()],
        restart_nonce: None,
    }
    .sign(&signer)
    .unwrap();
    assert_eq!(serde_json::to_value(response).unwrap(), fixture["snapshot"]);
    assert_eq!(stored["revision"], "9007199254740993");
    let predecessor_revocation = Snapshot {
        schema_version: SCHEMA,
        authority: &signer.authority,
        device_guid: GUID,
        enrollment_id: fixture["enrollment_id"].as_str().unwrap(),
        revision: "9007199254740994".into(),
        disposition: "revoked",
        catalog_sha256: CATALOG_59_SHA256,
        rules: ResolvedRules::default(),
        unsupported: Vec::new(),
        restart_nonce: None,
    }
    .sign(&signer)
    .unwrap();
    assert_eq!(
        serde_json::to_value(predecessor_revocation).unwrap(),
        fixture["predecessor_59_revocation"]
    );
    let predecessor_72_revocation = Snapshot {
        schema_version: SCHEMA,
        authority: &signer.authority,
        device_guid: GUID,
        enrollment_id: fixture["enrollment_id"].as_str().unwrap(),
        revision: "9007199254740994".into(),
        disposition: "revoked",
        catalog_sha256: CATALOG_72_SHA256,
        rules: ResolvedRules::default(),
        unsupported: Vec::new(),
        restart_nonce: None,
    }
    .sign(&signer)
    .unwrap();
    assert_eq!(
        serde_json::to_value(predecessor_72_revocation).unwrap(),
        fixture["predecessor_72_revocation"]
    );
    let predecessor_136_revocation =
        check_snapshot(&fixture["predecessor_136_revocation"], &signer.public).unwrap();
    assert_eq!(
        predecessor_136_revocation["catalog_sha256"],
        CATALOG_136_SHA256
    );
    assert_eq!(predecessor_136_revocation["revision"], "9007199254740994");
    assert_eq!(predecessor_136_revocation["disposition"], "revoked");
}

#[test]
fn policy_session_rules_reject_defaults_opposite_polarity_and_string_booleans() {
    let catalog = catalog().unwrap();
    assert_eq!(catalog.schema_version, 1);
    assert_eq!(catalog.entries.len(), 152);
    assert_eq!(
        catalog
            .entries
            .iter()
            .filter(|entry| !entry.modes.is_empty())
            .count(),
        139
    );
    let check = |input| {
        serde_json::from_value::<Rules>(input)
            .unwrap()
            .validate(catalog)
            .is_ok()
    };
    assert!(check(
        json!({"defaults": {"show-remote-cursor": false, "allow-hide-cm": true, "hide-recording-button": true, "hide-stop-service": true, "whitelist": "10.0.0.0/8", "direct-access-port": 21118, "temporary-password-length": 8, "access-mode": "view", "approve-mode": "password", "conn-type": "incoming", "disable-settings": true}, "enforced": {"hide-stop-service": true, "allow-hide-cm": true, "hide-recording-button": false, "hide-tray": true}})
    ));
    assert!(!check(
        json!({"defaults": {"direct-access-port": 0}, "enforced": {}})
    ));
    assert!(!check(
        json!({"defaults": {"direct-access-port": 65536}, "enforced": {}})
    ));
    assert!(!check(
        json!({"defaults": {"temporary-password-length": 7}, "enforced": {}})
    ));
    assert!(!check(
        json!({"defaults": {"approve-mode": "invalid"}, "enforced": {}})
    ));
    assert!(!check(
        json!({"defaults": {"whitelist": "bad\nline"}, "enforced": {}})
    ));
    assert!(!check(
        json!({"defaults": {"app-name": "Other"}, "enforced": {}})
    ));
    for key in [
        "show-connection-ip",
        "mask-connection-ip",
        "show-connection-location",
    ] {
        let entry = catalog.entry(key).unwrap();
        assert_eq!(entry.classification, "runtime");
        assert_eq!(entry.value_type, "boolean");
        assert_eq!(entry.platforms, ["windows", "macos", "linux"]);
        assert_eq!(entry.details["domain"], "local-ui");
        assert_eq!(entry.details["effect"], "next-connection");
        for value in [true, false] {
            assert!(check(json!({"defaults": {(key): value}, "enforced": {}})));
            assert!(check(json!({"defaults": {}, "enforced": {(key): value}})));
        }
        assert!(!check(json!({"defaults": {(key): "Y"}, "enforced": {}})));
    }
    for (key, allowed, domain, effect) in [
        (
            "allow-auto-record-incoming",
            false,
            "host",
            "next-connection",
        ),
        (
            "allow-auto-record-outgoing",
            false,
            "local-ui",
            "next-connection",
        ),
        ("disable-audio", true, "session", "next-connection"),
        ("disable-clipboard", true, "session", "next-connection"),
        (
            "enable-file-copy-paste",
            false,
            "session",
            "next-connection",
        ),
        ("lock-after-session-end", true, "session", "next-connection"),
        (
            "one-way-clipboard-redirection",
            true,
            "host",
            "next-connection",
        ),
        ("one-way-file-transfer", true, "host", "next-connection"),
        ("privacy-mode", false, "session", "next-connection"),
        (
            "sync-ab-with-recent-sessions",
            false,
            "local-ui",
            "next-use",
        ),
        ("sync-init-clipboard", false, "session", "next-connection"),
        ("terminal-persistent", false, "session", "next-connection"),
        ("view-only", true, "session", "next-connection"),
    ] {
        let entry = catalog.entry(key).unwrap();
        assert_eq!(entry.classification, "restrict-only");
        assert_eq!(entry.value_type, "boolean");
        assert_eq!(entry.allowed_values, [json!(allowed)]);
        assert_eq!(entry.modes, ["enforced"]);
        assert_eq!(entry.platforms, ["windows", "macos", "linux"]);
        assert_eq!(entry.details["domain"], domain);
        assert_eq!(entry.details["effect"], effect);
        assert!(check(json!({"defaults": {}, "enforced": {(key): allowed}})));
        assert!(!check(
            json!({"defaults": {(key): allowed}, "enforced": {}})
        ));
        assert!(!check(
            json!({"defaults": {}, "enforced": {(key): !allowed}})
        ));
        assert!(!check(
            json!({"defaults": {}, "enforced": {(key): allowed.to_string()}})
        ));
    }
}

#[test]
fn policy_idle_disconnect_accepts_only_restrictive_enable_and_bounded_minutes() {
    let check = |input: &str| {
        let rules: Rules = serde_json::from_str(input).unwrap();
        rules.validate(catalog().unwrap()).is_ok()
    };
    assert!(check(
        r#"{"defaults":{"auto-disconnect-timeout":1},
                   "enforced":{"allow-auto-disconnect":true,"auto-disconnect-timeout":65535}}"#
    ));
    assert!(!check(
        r#"{"defaults":{},"enforced":{"allow-auto-disconnect":false}}"#
    ));
    assert!(!check(
        r#"{"defaults":{"allow-auto-disconnect":true},"enforced":{}}"#
    ));
    for value in ["0", "-1", "65536", "1.0", "12.5", "\"10\"", "true"] {
        assert!(
            !check(&format!(
                r#"{{"defaults":{{}},"enforced":{{"auto-disconnect-timeout":{value}}}}}"#
            )),
            "accepted {value}",
        );
    }
    let wallpaper = catalog().unwrap().entry("allow-remove-wallpaper").unwrap();
    assert!(wallpaper.supported_on("windows") && wallpaper.supported_on("linux"));
    assert!(!wallpaper.supported_on("macos"));
}

#[test]
fn policy_peer_navigation_rejects_invalid_styles_and_speeds() {
    let check = |value| {
        let rules: Rules = serde_json::from_value(value).unwrap();
        rules.validate(catalog().unwrap()).is_ok()
    };
    assert!(check(json!({
        "defaults": {"scroll-style": "scrollbar", "edge-scroll-edge-thickness": 20},
        "enforced": {"trackpad-speed": 1000, "reverse-mouse-wheel": false}
    })));
    for (key, value) in [
        ("scroll-style", json!("adaptive")),
        ("edge-scroll-edge-thickness", json!(19)),
        ("edge-scroll-edge-thickness", json!(151)),
        ("trackpad-speed", json!(9)),
        ("trackpad-speed", json!(1001)),
        ("trackpad-speed", json!(10.0)),
        ("reverse-mouse-wheel", json!("Y")),
        ("touch-mode", json!(true)),
    ] {
        assert!(!check(json!({"defaults": {}, "enforced": {(key): value}})));
    }
}

#[test]
fn policy_video_rejects_invalid_values_and_keeps_custom_mode_local() {
    let check = |value| {
        let rules: Rules = serde_json::from_value(value).unwrap();
        rules.validate(catalog().unwrap()).is_ok()
    };
    assert!(check(json!({
        "defaults": {"custom-image-quality": 10, "custom-fps": 120, "i444": true},
        "enforced": {"custom-image-quality": 2000, "custom-fps": 5,
            "codec-preference": "h265"}
    })));
    for (key, value) in [
        ("custom-image-quality", json!(9)),
        ("custom-image-quality", json!(2001)),
        ("custom-fps", json!(4)),
        ("custom-fps", json!(121)),
        ("custom-fps", json!(30.0)),
        ("codec-preference", json!("VP9")),
        ("i444", json!("Y")),
        ("image-quality", json!("custom")),
    ] {
        assert!(!check(json!({"defaults": {}, "enforced": {(key): value}})));
    }
}

#[test]
fn policy_backend_preferences_reject_unsafe_polarity_in_both_modes() {
    let catalog = catalog().unwrap();
    for mode in ["defaults", "enforced"] {
        for (key, yes, no) in [
            ("use-texture-render", true, true),
            ("enable-directx-capture", true, true),
            ("allow-d3d-render", true, true),
            ("allow-always-software-render", true, false),
            ("enable-hwcodec", false, true),
        ] {
            let check = |value| {
                let mut input = json!({"defaults": {}, "enforced": {}});
                input[mode] = json!({(key): value});
                serde_json::from_value::<Rules>(input)
                    .unwrap()
                    .validate(catalog)
                    .is_ok()
            };
            assert_eq!(check(json!(true)), yes, "{mode} {key} true");
            assert_eq!(check(json!(false)), no, "{mode} {key} false");
            assert!(!check(json!("Y")), "{mode} {key} string");
        }
    }
}

#[test]
fn policy_relay_delay_accepts_only_tenths_between_point_one_and_ninety_nine_point_nine() {
    let check = |value: &str| {
        let rules: Rules = serde_json::from_str(&format!(
            r#"{{"defaults": {{"relay-fallback-delay": {value}}}, "enforced": {{}}}}"#
        ))
        .unwrap();
        rules.validate(catalog().unwrap()).is_ok()
    };
    for tenth in 1..=999 {
        let value = format!("{}.{}", tenth / 10, tenth % 10);
        assert!(check(&value), "rejected {value}");
    }
    for value in ["0", "100", "0.01", "99.91", "\"0.3\"", "null", "true"] {
        assert!(!check(value), "accepted {value}");
    }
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
        "schema_version": SCHEMA, "operation": if id.is_some() { "sync" } else if ticket.is_some() { "enroll" } else { "bootstrap" },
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
            role: None,
            team_guid: None,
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
        "base_revision": "2", "rules": {
            "defaults": {"view-style": "adaptive", "show-monitors-toolbar": true, "sync-ab-tags": true},
            "enforced": {"filter-ab-by-intersection": false}
        }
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
    assert_eq!(sent["defaults"]["show-monitors-toolbar"]["value"], true);
    assert_eq!(sent["defaults"]["sync-ab-tags"]["value"], true);
    assert_eq!(
        sent["enforced"]["filter-ab-by-intersection"]["value"],
        false
    );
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
async fn policy_catalog_upgrade_syncs_existing_enrollments_and_preserves_revocations() {
    let signer = fixture_signer();
    let (public, secret) = sign::gen_keypair();
    let id = "64b50163-f885-46d5-92b0-48dad72e4f4a";
    for (old_catalog, revocation) in [
        (PREDECESSOR_CATALOG_SHA256, None),
        (PREDECESSOR_CATALOG_SHA256, Some(41_i64)),
        (CATALOG_23_SHA256, None),
        (CATALOG_23_SHA256, Some(41_i64)),
        (CATALOG_33_SHA256, None),
        (CATALOG_33_SHA256, Some(41_i64)),
        (CATALOG_38_SHA256, None),
        (CATALOG_38_SHA256, Some(41_i64)),
        (CATALOG_50_SHA256, None),
        (CATALOG_50_SHA256, Some(41_i64)),
        (CATALOG_54_SHA256, None),
        (CATALOG_54_SHA256, Some(41_i64)),
        (CATALOG_59_SHA256, None),
        (CATALOG_59_SHA256, Some(41_i64)),
        (CATALOG_72_SHA256, None),
        (CATALOG_72_SHA256, Some(41_i64)),
        (CATALOG_136_SHA256, None),
        (CATALOG_136_SHA256, Some(41_i64)),
    ] {
        let temp = Sandbox::new();
        let state = temp.state().await;
        let old_revision = revocation.unwrap_or(40);
        sqlx::query("UPDATE policy_authority SET revision = ?, catalog_sha256 = ? WHERE id = 1")
            .bind(old_revision)
            .bind(old_catalog)
            .execute(&state.db.pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO policy_device (guid) VALUES (?)")
            .bind(GUID)
            .execute(&state.db.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO policy_enrollment (id, device_guid, public_key, authority, signer_sha256,
                platform, catalog_sha256, applied_revision, delivered_revision, revoked_revision)
             VALUES (?, ?, ?, ?, ?, 'linux', ?, 40, 40, ?)",
        )
        .bind(id)
        .bind(GUID)
        .bind(public.as_ref())
        .bind(ORIGIN)
        .bind(&signer.fingerprint)
        .bind(old_catalog)
        .bind(revocation)
        .execute(&state.db.pool)
        .await
        .unwrap();
        state.policy().initialize_catalog().await.unwrap();
        state.policy().initialize_catalog().await.unwrap();
        assert_eq!(
            state.policy().groups().await.unwrap()["revision"],
            (old_revision + 1).to_string()
        );

        let make_request = |applied: &str, status: &str| {
            let nonce = challenge(&signer, "sync", Some(id));
            device_proof(
                &public,
                &secret,
                &nonce,
                None,
                Some(id),
                Some((applied, None)),
                status,
            )
        };
        let mut old_request = make_request("40", "applied");
        let bytes = BASE64_STANDARD
            .decode(old_request["payload"].as_str().unwrap())
            .unwrap();
        let mut proof: Value = serde_json::from_slice(&bytes).unwrap();
        proof["catalog_sha256"] = old_catalog.into();
        let bytes = serde_json::to_vec(&proof).unwrap();
        let signature = sign::sign_detached(&signed_bytes(PROOF_PREFIX, &bytes), &secret);
        old_request["payload"] = BASE64_STANDARD.encode(bytes).into();
        old_request["signature"] = BASE64_STANDARD.encode(signature.to_bytes()).into();
        let old_reply = state
            .policy()
            .sync(&signer, serde_json::from_value(old_request).unwrap())
            .await;

        let reply = state
            .policy()
            .sync(
                &signer,
                serde_json::from_value(make_request("40", "applied")).unwrap(),
            )
            .await
            .unwrap();
        let signed = serde_json::to_value(reply).unwrap();
        let delivered = check_snapshot(&signed, &signer.public).unwrap();
        assert_eq!(delivered["revision"], "41");
        if revocation.is_some() {
            assert_eq!(serde_json::to_value(old_reply.unwrap()).unwrap(), signed);
            assert_eq!(delivered["catalog_sha256"], old_catalog);
            assert_eq!(delivered["disposition"], "revoked");
            let ack = state
                .policy()
                .sync(
                    &signer,
                    serde_json::from_value(make_request("41", "revoked")).unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(serde_json::to_value(ack).unwrap(), signed);
        } else {
            assert!(matches!(old_reply, Err(PolicyError::CatalogMismatch)));
            assert_eq!(delivered["catalog_sha256"], catalog().unwrap().sha256);
            assert_eq!(delivered["disposition"], "active");
        }
    }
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

#[tokio::test]
async fn policy_restart_nonce_delivered_once_and_cleared_after_apply() {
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
            role: None,
            team_guid: None,
        })
        .await
        .unwrap();
    let (_, token) = state
        .user_login(
            &"policy-admin".to_string(),
            UserPasswordInfo::from_password("test-password"),
            false,
        )
        .await
        .unwrap();
    let admin = state.find_session(&token).await.unwrap();
    let signer = fixture_signer();
    let (device_public, device_secret) = sign::gen_keypair();
    let public_key = BASE64_STANDARD.encode(device_public.as_ref());
    let fingerprint = sha256_hex(device_public.as_ref());

    // Enroll device at revision 1.
    let issued = state
        .policy()
        .ticket(
            &admin,
            &signer,
            GUID,
            serde_json::from_value(json!({
                "base_revision": "0",
                "public_key": public_key,
                "fingerprint": fingerprint,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let ticket = issued["ticket"].as_str().unwrap().to_string();
    let enroll_challenge = signer
        .challenge(
            serde_json::from_value(json!({
                "operation": "enroll",
                "authority": signer.authority,
                "device_guid": GUID,
                "enrollment_id": null,
            }))
            .unwrap(),
        )
        .unwrap();
    let enroll_proof_bytes = serde_json::to_vec(&json!({
        "schema_version": SCHEMA,
        "operation": "enroll",
        "authority": signer.authority,
        "device_guid": GUID,
        "enrollment_id": null,
        "nonce": enroll_challenge["nonce"],
        "public_key": public_key,
        "catalog_sha256": catalog().unwrap().sha256,
        "applied_revision": null,
        "status": "enrolling",
        "ticket_sha256": sha256_hex(ticket.as_bytes()),
        "platform": "linux",
        "effective_sources": null,
    }))
    .unwrap();
    let enroll_sig = sign::sign_detached(
        &signed_bytes(PROOF_PREFIX, &enroll_proof_bytes),
        &device_secret,
    );
    let enrolled = state
        .policy()
        .enroll(
            &signer,
            serde_json::from_value(json!({
                "payload": BASE64_STANDARD.encode(&enroll_proof_bytes),
                "signature": BASE64_STANDARD.encode(enroll_sig.to_bytes()),
                "challenge": enroll_challenge["challenge"],
                "ticket": ticket,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let enrollment_id = enrolled["enrollment_id"].as_str().unwrap().to_string();
    let first_snap = check_snapshot(&enrolled["snapshot"], &signer.public).unwrap();
    assert!(first_snap.get("restart_nonce").is_none());
    let rev1 = first_snap["revision"].as_str().unwrap().to_string();

    // Publish global next-app-start setting with request_restart: true -> rev 2.
    let published = state
        .policy()
        .publish(
            &admin,
            Scope::global(),
            serde_json::from_value(json!({
                "base_revision": rev1,
                "rules": { "defaults": {}, "enforced": { "hide-tray": true } },
                "request_restart": true,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let expected_nonce = published["restart_nonce"].as_str().unwrap().to_string();
    let rev2 = published["revision"].as_str().unwrap().to_string();

    let make_sync = |applied_rev: &str| {
        let ch = signer
            .challenge(
                serde_json::from_value(json!({
                    "operation": "sync",
                    "authority": signer.authority,
                    "device_guid": GUID,
                    "enrollment_id": enrollment_id,
                }))
                .unwrap(),
            )
            .unwrap();
        let proof_bytes = serde_json::to_vec(&json!({
            "schema_version": SCHEMA,
            "operation": "sync",
            "authority": signer.authority,
            "device_guid": GUID,
            "enrollment_id": enrollment_id,
            "nonce": ch["nonce"],
            "public_key": public_key,
            "catalog_sha256": catalog().unwrap().sha256,
            "applied_revision": applied_rev,
            "status": "applied",
            "ticket_sha256": null,
            "platform": "linux",
            "effective_sources": null,
        }))
        .unwrap();
        let sig = sign::sign_detached(&signed_bytes(PROOF_PREFIX, &proof_bytes), &device_secret);
        serde_json::from_value(json!({
            "payload": BASE64_STANDARD.encode(proof_bytes),
            "signature": BASE64_STANDARD.encode(sig.to_bytes()),
            "challenge": ch["challenge"],
        }))
        .unwrap()
    };

    // Sync from rev 1 receives restart_nonce.
    let reply = state
        .policy()
        .sync(&signer, make_sync(&rev1))
        .await
        .unwrap();
    let snap = check_snapshot(&serde_json::to_value(reply).unwrap(), &signer.public).unwrap();
    assert_eq!(snap["revision"], rev2);
    assert_eq!(snap["restart_nonce"], expected_nonce);

    // Status reports pending_restart = true while applied_revision is still rev 1.
    let status = state.policy().status(GUID).await.unwrap();
    assert_eq!(status["enrollment"]["pending_restart"], true);

    // Once device restarts and syncs applied_revision = rev 2, restart_nonce is omitted!
    let reply2 = state
        .policy()
        .sync(&signer, make_sync(&rev2))
        .await
        .unwrap();
    let snap2 = check_snapshot(&serde_json::to_value(reply2).unwrap(), &signer.public).unwrap();
    assert!(snap2.get("restart_nonce").is_none());
    let status2 = state.policy().status(GUID).await.unwrap();
    assert_eq!(status2["enrollment"]["pending_restart"], false);
}

#[tokio::test]
async fn policy_device_password_requires_live_machine_consent_and_interactive_admin() {
    use sodiumoxide::crypto::sealedbox;
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let mut signer = fixture_signer();
    signer.password_key = Some(hmacsha256::gen_key());
    let admin = |name: &'static str, role: i64, team: Uuid| {
        let state = &state;
        async move {
            let guid = Uuid::new_v4().as_bytes().to_vec();
            sqlx::query(
                "INSERT INTO user(guid, name, password, status, grp, team, role)
                         VALUES (?, ?, '!', 1, randomblob(16), ?, ?)",
            )
            .bind(&guid)
            .bind(name)
            .bind(team.as_bytes().as_slice())
            .bind(role)
            .execute(&state.db.pool)
            .await
            .unwrap();
            let token = Token::new_random();
            state
                .db
                .save_session(&token, &guid, role == 1, None)
                .await
                .unwrap();
            state.find_session(&token).await.unwrap()
        }
    };
    let team = Uuid::from_bytes(crate::DEFAULT_TEAM_GUID_BYTES);
    let foreign_team = Uuid::new_v4();
    sqlx::query("INSERT INTO team(guid,name,email,info) VALUES (?, 'Other', 'other', '{}')")
        .bind(foreign_team.as_bytes().as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
    let system = admin("system", 1, foreign_team).await;
    let tenant = admin("tenant", 2, team).await;
    let other = admin("other", 2, foreign_team).await;
    let (public, secret) = sign::gen_keypair();
    let (pk, sk) = sign::gen_keypair();
    let peer = Uuid::new_v4();
    sqlx::query("INSERT INTO peer(guid, id, uuid, pk, team_guid) VALUES (?, '123456789', ?, ?, ?)")
        .bind(peer.as_bytes().as_slice())
        .bind(BASE64_STANDARD.decode(GUID).unwrap())
        .bind(pk.as_ref())
        .bind(team.as_bytes().as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
    let ticket = store
        .ticket(
            &system,
            &signer,
            GUID,
            serde_json::from_value(json!({
                "base_revision":"0", "public_key":BASE64_STANDARD.encode(public.as_ref()),
                "fingerprint":sha256_hex(public.as_ref())
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let enrollment = device_proof(
        &public,
        &secret,
        &challenge(&signer, "enroll", None),
        ticket["ticket"].as_str(),
        None,
        None,
        "enrolling",
    );
    let enrolled = store
        .enroll(&signer, serde_json::from_value(enrollment).unwrap())
        .await
        .unwrap();
    let id = enrolled["enrollment_id"].as_str().unwrap();
    let snapshot = check_snapshot(&enrolled["snapshot"], &signer.public).unwrap();
    let mut consent = json!({
        "peer_id":"123456789","peer_public_key":BASE64_STANDARD.encode(pk.as_ref()),
        "consent_id":Uuid::new_v4().to_string(),"tenant_guid":null,
    });
    let request = |status: &'static str, consent: Value| {
        let (store, signer, secret, snapshot) = (&store, &signer, &secret, &snapshot);
        async move {
            let nonce = store.challenge(signer, serde_json::from_value(json!({
                "operation":"password","authority":ORIGIN,"device_guid":GUID,"enrollment_id":id
            })).unwrap()).await.unwrap();
            let bytes = serde_json::to_vec(&json!({
                "schema_version":1,"operation":"password","authority":ORIGIN,"platform":"linux",
                "device_guid":GUID,"enrollment_id":id,"nonce":nonce["nonce"],
                "public_key":BASE64_STANDARD.encode(public.as_ref()),"catalog_sha256":catalog().unwrap().sha256,
                "applied_revision":snapshot["revision"], "status":status, "device_password":consent
            })).unwrap();
            let signature = sign::sign_detached(&signed_bytes(PROOF_PREFIX, &bytes), secret);
            json!({"payload":BASE64_STANDARD.encode(bytes),"signature":BASE64_STANDARD.encode(signature.to_bytes()),
                "challenge":nonce["challenge"]})
        }
    };
    let send =
        |value: Value| store.device_password(&signer, serde_json::from_value(value).unwrap());
    let reveal = |actor| {
        store.reveal_device_password(
            &signer,
            actor,
            PasswordReveal {
                peer_guid: peer.to_string(),
            },
        )
    };
    let lease = |signed: Signed| {
        let (bytes, signature) = signed.decode(4096).unwrap();
        assert!(sign::verify_detached(
            &signature,
            &signed_bytes(b"TcDesk/policy/v1/device-password\0", &bytes),
            &signer.public
        ));
        serde_json::from_slice::<Value>(&bytes).unwrap()
    };
    for (field, value) in [
        ("peer_id", "different".to_string()),
        ("peer_public_key", BASE64_STANDARD.encode(public.as_ref())),
        ("tenant_guid", foreign_team.to_string()),
    ] {
        let mut mismatch = consent.clone();
        mismatch[field] = json!(value);
        let reply = lease(send(request("enable", mismatch).await).await.unwrap());
        assert!(reply["sealed_password"].is_null());
        assert!(reveal(&system).await.is_err());
    }
    let provision = send(request("provision", consent.clone()).await)
        .await
        .unwrap();
    assert!(lease(provision)["sealed_password"].is_null());
    let enable = request("enable", consent.clone()).await;
    let before = now().unwrap();
    let reply = lease(send(enable.clone()).await.unwrap());
    let expires_at = reply["expires_at"].as_i64().unwrap();
    assert!((before..=now().unwrap()).contains(&(expires_at - (7 * 86400 - 300))));
    assert!(send(enable).await.is_err());
    let sealed = BASE64_STANDARD
        .decode(reply["sealed_password"].as_str().unwrap())
        .unwrap();
    let password = sealedbox::open(
        &sealed,
        &sign::to_curve25519_pk(&pk).unwrap(),
        &sign::to_curve25519_sk(&sk).unwrap(),
    )
    .unwrap();
    let password = std::str::from_utf8(&password).unwrap();
    assert_eq!(password.len(), 24);
    assert_eq!(reveal(&system).await.unwrap()["password"], password);
    assert!(reveal(&tenant).await.is_err());
    assert!(!reply.to_string().contains(password));
    assert!(!store
        .audit_log()
        .await
        .unwrap()
        .to_string()
        .contains(password));
    assert!(!store
        .devices()
        .await
        .unwrap()
        .to_string()
        .contains(password));
    let old = consent.clone();
    consent["tenant_guid"] = json!(team.to_string());
    consent["consent_id"] = json!(Uuid::new_v4().to_string());
    send(request("enable", consent.clone()).await)
        .await
        .unwrap();
    let current = reveal(&tenant).await.unwrap();
    assert_ne!(current["password"], password);
    let provision = send(request("provision", old.clone()).await).await.unwrap();
    assert!(lease(provision)["sealed_password"].is_null());
    assert_eq!(current, reveal(&system).await.unwrap());
    assert!(reveal(&other).await.is_err());
    assert!(
        lease(send(request("sync", old.clone()).await).await.unwrap())["sealed_password"].is_null()
    );
    send(request("disable", old).await).await.unwrap();
    let sync = request("sync", consent.clone()).await;
    send(sync.clone()).await.unwrap();
    assert!(send(sync).await.is_err());
    assert_eq!(
        reveal(&tenant).await.unwrap()["password"],
        current["password"]
    );
    let pending = request("enable", consent.clone()).await;
    send(request("disable", consent.clone()).await)
        .await
        .unwrap();
    assert!(send(pending).await.is_err());
    assert!(reveal(&system).await.is_err());
    assert!(
        lease(send(request("sync", consent.clone()).await).await.unwrap())["sealed_password"]
            .is_null()
    );
    for change in [
        "UPDATE peer SET team_guid = NULL; UPDATE peer SET team_guid = X'018f255622f77778a006702ca5c23714'",
        "UPDATE peer SET id = 'changed'; UPDATE peer SET id = '123456789'",
        "UPDATE peer SET status = 0; UPDATE peer SET status = 1",
        "UPDATE peer SET pk = randomblob(32)",
        "UPDATE peer SET uuid = randomblob(16)",
        "UPDATE policy_device_password SET expires_at = unixepoch()",
    ] {
        consent["consent_id"] = json!(Uuid::new_v4().to_string());
        send(request("enable", consent.clone()).await).await.unwrap();
        assert!(reveal(&tenant).await.is_ok());
        let pending = request("enable", consent.clone()).await;
        sqlx::raw_sql(change).execute(&state.db.pool).await.unwrap();
        sqlx::query("UPDATE peer SET pk = ?, uuid = ?").bind(pk.as_ref())
            .bind(BASE64_STANDARD.decode(GUID).unwrap()).execute(&state.db.pool).await.unwrap();
        if !change.contains("expires_at") {
            assert!(send(pending).await.is_err());
        }
        assert!(reveal(&system).await.is_err());
        assert!(lease(send(request("sync", consent.clone()).await).await.unwrap())["sealed_password"].is_null());
    }
    consent["consent_id"] = json!(Uuid::new_v4().to_string());
    send(request("enable", consent).await).await.unwrap();
    assert!(reveal(&tenant).await.is_ok());
    sqlx::query("UPDATE user SET role = 0 WHERE name = 'tenant'")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert!(reveal(&tenant).await.is_err());
    sqlx::query("UPDATE policy_enrollment SET revoked_revision = 2")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert!(reveal(&system).await.is_err());
}

#[cfg(unix)]
#[tokio::test]
async fn policy_password_key_is_pinned_independently_of_policy_signing() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let mut signer = fixture_signer();
    let path = temp.0.join("policy_device_password_key");
    store
        .configure_password_key(&mut signer, &path)
        .await
        .unwrap();
    let first = signer.password_key.take().unwrap();
    store
        .configure_password_key(&mut signer, &path)
        .await
        .unwrap();
    assert!(signer.password_key.as_ref() == Some(&first));
    fs::rename(&path, temp.0.join("original")).unwrap();
    assert!(store
        .configure_password_key(&mut signer, &path)
        .await
        .is_err());
    assert!(!path.exists());
    create_seed(&path).unwrap();
    assert!(store
        .configure_password_key(&mut signer, &path)
        .await
        .is_err());
    assert!(signer.password_key.is_none());
    assert!(challenge(&signer, "enroll", None)["nonce"].is_string());
}

fn bootstrap_proof(signer: &Signer, key: &(sign::PublicKey, sign::SecretKey)) -> DeviceRequest {
    serde_json::from_value(device_proof(
        &key.0,
        &key.1,
        &challenge(signer, "bootstrap", None),
        None,
        None,
        None,
        "enrolling",
    ))
    .unwrap()
}

async fn bootstrap_admin(state: &ApiState) -> crate::AuthenticatedUserInfo {
    state
        .add_user(AddUserRequest {
            name: "approver".into(),
            password: "test-password".into(),
            confirm_password: "test-password".into(),
            email: "admin@example.invalid".into(),
            is_admin: true,
            group_name: "Default".into(),
            role: None,
            team_guid: None,
        })
        .await
        .unwrap();
    let (_, token) = state
        .user_login(
            &"approver".into(),
            UserPasswordInfo::from_password("test-password"),
            true,
        )
        .await
        .unwrap();
    state.find_session(&token).await.unwrap()
}

#[tokio::test]
async fn policy_bootstrap_requires_approval_and_recovers_only_until_first_sync() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let signer = fixture_signer();
    let key = sign::gen_keypair();
    let other = sign::gen_keypair();
    let fingerprint = sha256_hex(key.0.as_ref());
    let poll = || store.bootstrap(&signer, bootstrap_proof(&signer, &key));
    let admin = bootstrap_admin(&state).await;
    let approve = |base: &str, platform: &str, id: &Value| {
        let request = serde_json::from_value(json!({
            "base_revision":base, "fingerprint":fingerprint, "platform":platform, "request_id":id
        }))
        .unwrap();
        store.approve_bootstrap(&admin, &signer, GUID, request)
    };
    let revoke = |base: &str| {
        store.revoke(
            &admin,
            GUID,
            serde_json::from_value(json!({"base_revision":base})).unwrap(),
        )
    };
    assert!(matches!(poll().await, Err(PolicyError::Forbidden)));
    sqlx::query("INSERT INTO peer(guid, id, uuid, pk) VALUES (randomblob(16), 'registered', ?, randomblob(32))")
        .bind(BASE64_STANDARD.decode(GUID).unwrap())
        .execute(&state.db.pool)
        .await
        .unwrap();
    let pending = json!({"state":"pending"});
    let initial = bootstrap_proof(&signer, &key);
    let replay = serde_json::to_value(&initial).unwrap();
    assert_eq!(store.bootstrap(&signer, initial).await.unwrap(), pending);
    assert!(matches!(
        store
            .bootstrap(&signer, serde_json::from_value(replay).unwrap())
            .await,
        Err(PolicyError::Forbidden)
    ));
    let request_id = || async {
        store.status(GUID).await.unwrap()["bootstrap_requests"][0]["request_id"].clone()
    };
    let first_id = request_id().await;
    assert_eq!(poll().await.unwrap(), pending);
    let requests = &store.status(GUID).await.unwrap()["bootstrap_requests"];
    assert_eq!(requests[0]["request_id"], first_id);
    assert_eq!(requests.as_array().unwrap().len(), 1);
    assert_eq!(requests[0]["fingerprint"], fingerprint);
    assert_eq!(requests[0]["approved"], false);
    assert!(matches!(
        approve("1", "linux", &first_id).await,
        Err(PolicyError::Conflict(0))
    ));
    assert!(matches!(
        approve("0", "macos", &first_id).await,
        Err(PolicyError::NotFound)
    ));
    assert_eq!(
        approve("0", "linux", &first_id).await.unwrap()["revision"],
        "1"
    );
    assert_eq!(
        store.status(GUID).await.unwrap()["bootstrap_requests"][0]["approved"],
        true
    );
    assert!(matches!(
        store
            .bootstrap(&signer, bootstrap_proof(&signer, &other))
            .await,
        Err(PolicyError::Forbidden)
    ));
    assert!(store
        .ticket(
            &admin,
            &signer,
            GUID,
            serde_json::from_value(json!({
                "base_revision":"1", "public_key":BASE64_STANDARD.encode(other.0.as_ref()),
                "fingerprint":sha256_hex(other.0.as_ref())
            }))
            .unwrap()
        )
        .await
        .is_err());
    revoke("1").await.unwrap();
    assert_eq!(poll().await.unwrap(), pending);
    approve("2", "linux", &request_id().await).await.unwrap();
    let (first, retry) = tokio::join!(poll(), poll());
    let enrolled = first.unwrap();
    assert_eq!(enrolled, retry.unwrap());
    let id = enrolled["enrollment_id"].as_str().unwrap();
    let snapshot = check_snapshot(&enrolled["snapshot"], &signer.public).unwrap();
    assert_eq!(snapshot["enrollment_id"], id);
    assert_eq!(snapshot["revision"], "4");
    assert_eq!(snapshot["disposition"], "active");
    let sync = device_proof(
        &key.0,
        &key.1,
        &challenge(&signer, "sync", Some(id)),
        None,
        Some(id),
        Some(("4", None)),
        "applied",
    );
    store
        .sync(&signer, serde_json::from_value(sync).unwrap())
        .await
        .unwrap();
    assert!(matches!(poll().await, Err(PolicyError::Forbidden)));
    revoke("4").await.unwrap();
    assert_eq!(poll().await.unwrap(), pending);
    assert_eq!(
        store.status(GUID).await.unwrap()["enrollment"]["disposition"],
        "revoked"
    );
    let old_id = request_id().await;
    approve("5", "linux", &old_id).await.unwrap();
    sqlx::query("UPDATE peer SET team_guid = ?")
        .bind(crate::DEFAULT_TEAM_GUID_BYTES.as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE peer SET team_guid = NULL")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert_eq!(poll().await.unwrap(), pending);
    assert_ne!(old_id, request_id().await);
    assert!(matches!(
        approve("6", "linux", &old_id).await,
        Err(PolicyError::NotFound)
    ));
    store
        .ticket(
            &admin,
            &signer,
            GUID,
            serde_json::from_value(json!({
                "base_revision":"6", "public_key":BASE64_STANDARD.encode(other.0.as_ref()),
                "fingerprint":sha256_hex(other.0.as_ref())
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    assert!(matches!(poll().await, Err(PolicyError::Forbidden)));
    assert_eq!(
        store.status(GUID).await.unwrap()["bootstrap_requests"],
        json!([])
    );

    // v1.1.16-tony.2 can renew a manual ticket without checking bootstrap approvals.
    sqlx::query("UPDATE policy_ticket SET expires_at = unixepoch()")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert_eq!(poll().await.unwrap(), pending);
    approve("6", "linux", &request_id().await).await.unwrap();
    sqlx::query(
        "INSERT INTO policy_ticket (token_hash, device_guid, public_key, authority, signer_sha256, expires_at)
         VALUES (randomblob(32), ?, randomblob(32), ?, ?, unixepoch() + 600)
         ON CONFLICT (device_guid) DO UPDATE SET token_hash = excluded.token_hash, expires_at = excluded.expires_at",
    )
    .bind(GUID)
    .bind(ORIGIN)
    .bind(&signer.fingerprint)
    .execute(&state.db.pool)
    .await
    .unwrap();
    assert!(matches!(poll().await, Err(PolicyError::Forbidden)));
}

#[tokio::test]
async fn policy_bootstrap_bounds_requests_and_invalidates_stale_peer_bindings() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let signer = fixture_signer();
    let poll = || store.bootstrap(&signer, bootstrap_proof(&signer, &sign::gen_keypair()));
    sqlx::query("INSERT INTO peer(guid, id, uuid, pk) VALUES (randomblob(16), 'registered', ?, randomblob(32))")
        .bind(BASE64_STANDARD.decode(GUID).unwrap())
        .execute(&state.db.pool)
        .await
        .unwrap();
    for _ in 0..4 {
        assert_eq!(poll().await.unwrap(), json!({"state":"pending"}));
    }
    assert!(matches!(poll().await, Err(PolicyError::Forbidden)));
    sqlx::query("UPDATE policy_bootstrap SET expires_at = unixepoch()")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert_eq!(
        store.status(GUID).await.unwrap()["bootstrap_requests"],
        json!([])
    );
    assert_eq!(poll().await.unwrap(), json!({"state":"pending"}));
    sqlx::raw_sql(
        "PRAGMA foreign_keys=OFF;
         CREATE TEMP TABLE saved_peer AS SELECT * FROM peer;
         DELETE FROM peer;
         INSERT INTO peer SELECT * FROM saved_peer;",
    )
    .execute(&state.db.pool)
    .await
    .unwrap();
    assert_eq!(
        store.status(GUID).await.unwrap()["bootstrap_requests"],
        json!([])
    );
    assert_eq!(poll().await.unwrap(), json!({"state":"pending"}));
    sqlx::query("UPDATE peer SET status = 0")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert!(matches!(poll().await, Err(PolicyError::Forbidden)));
    assert_eq!(
        store.status(GUID).await.unwrap()["bootstrap_requests"],
        json!([])
    );
    sqlx::query("UPDATE peer SET status = 1")
        .execute(&state.db.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO policy_device(guid,team_guid) VALUES (?, ?)")
        .bind(GUID)
        .bind(crate::DEFAULT_TEAM_GUID_BYTES.as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert!(matches!(poll().await, Err(PolicyError::Forbidden)));
}

#[tokio::test]
async fn policy_bootstrap_duplicates_require_independent_host_and_policy_keys() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let signer = fixture_signer();
    let admin = bootstrap_admin(&state).await;
    let key = sign::gen_keypair();
    let fingerprint = sha256_hex(key.0.as_ref());
    let poll = || store.bootstrap(&signer, bootstrap_proof(&signer, &key));
    let pending = json!({"state":"pending"});
    let uuid = BASE64_STANDARD.decode(GUID).unwrap();
    sqlx::query("INSERT INTO peer(guid,id,uuid,pk) VALUES(randomblob(16),'old',?,zeroblob(32))")
        .bind(&uuid)
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert_eq!(poll().await.unwrap(), pending);
    let status = store.status(GUID).await.unwrap();
    assert_eq!(status["registrations"]["reason"], "unique");
    let singleton = json!({
        "base_revision":"0", "request_id":status["bootstrap_requests"][0]["request_id"],
        "fingerprint":fingerprint, "platform":"linux"
    });
    let approve = |request| {
        store.approve_bootstrap(
            &admin,
            &signer,
            GUID,
            serde_json::from_value(request).unwrap(),
        )
    };
    approve(singleton).await.unwrap();
    // Simulate a second registration on a server predating peer-set invalidation.
    sqlx::query("DROP TRIGGER invalidate_bootstrap_set_insert")
        .execute(&state.db.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO peer(guid,id,uuid,pk) VALUES(randomblob(16),'new',?,?)")
        .bind(&uuid)
        .bind([0xabu8; 32].as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert!(matches!(poll().await, Err(PolicyError::Forbidden)));
    drop(temp.state().await);
    let initial = bootstrap_proof(&signer, &key);
    let replay = serde_json::to_value(&initial).unwrap();
    assert_eq!(store.bootstrap(&signer, initial).await.unwrap(), pending);
    assert!(matches!(
        store
            .bootstrap(&signer, serde_json::from_value(replay).unwrap())
            .await,
        Err(PolicyError::Forbidden)
    ));
    let status = store.status(GUID).await.unwrap();
    assert_eq!(
        status["registrations"],
        json!({
            "peers":[
                {"id":"new","enabled":true,"selectable":true,"host_check":"abab abab … abab abab"},
                {"id":"old","enabled":true,"selectable":true,"host_check":"0000 0000 … 0000 0000"}
            ],
            "same_team":true,"reason":"duplicate"
        })
    );
    let devices = store.devices().await.unwrap();
    let device = &devices["devices"][0];
    assert!(device["peer_id"].is_null() && device["peer_guid"].is_null());
    assert_eq!(device["aliases"].as_array().unwrap().len(), 2);
    let request = &status["bootstrap_requests"][0];
    assert_eq!(request["requires_peer"], true);
    assert_eq!(request["approved"], false);
    let choice = json!({
        "base_revision":"1", "request_id":request["request_id"], "platform":"linux",
        "fingerprint":fingerprint, "peer_id":"new", "peer_fingerprint":"aBab ".repeat(16)
    });
    for (field, value) in [
        ("peer_id", Value::Null),
        ("peer_fingerprint", Value::Null),
        ("peer_id", json!("old")),
        ("peer_fingerprint", json!("00".repeat(32))),
        ("fingerprint", json!("ab".repeat(32))),
        ("platform", json!("macos")),
    ] {
        let mut invalid = choice.clone();
        invalid[field] = value;
        assert!(matches!(approve(invalid).await, Err(PolicyError::NotFound)));
    }
    let api_key = state
        .create_api_key(
            &admin,
            &serde_json::from_value(json!({"name":"test","scopes":["policy:write"]})).unwrap(),
            false,
        )
        .await
        .unwrap();
    let principal = state.authenticate_api_key(&api_key.secret).await.unwrap();
    assert!(principal.is_system_admin() && principal.has_scope("policy:write"));
    assert!(matches!(
        store
            .approve_bootstrap(
                &principal,
                &signer,
                GUID,
                serde_json::from_value(choice.clone()).unwrap(),
            )
            .await,
        Err(PolicyError::Forbidden)
    ));
    assert_eq!(approve(choice).await.unwrap()["revision"], "2");
    drop(temp.state().await);
    assert!(matches!(
        store
            .bootstrap(&signer, bootstrap_proof(&signer, &sign::gen_keypair()))
            .await,
        Err(PolicyError::Forbidden)
    ));
    let enrolled = poll().await.unwrap();
    assert_eq!(poll().await.unwrap(), enrolled);
    let id = enrolled["enrollment_id"].as_str().unwrap();
    let sync = device_proof(
        &key.0,
        &key.1,
        &challenge(&signer, "sync", Some(id)),
        None,
        Some(id),
        Some(("3", None)),
        "applied",
    );
    store
        .sync(&signer, serde_json::from_value(sync).unwrap())
        .await
        .unwrap();
    assert!(matches!(poll().await, Err(PolicyError::Forbidden)));
    assert_eq!(
        store.status(GUID).await.unwrap()["bootstrap_requests"],
        json!([])
    );
}

#[tokio::test]
async fn policy_bootstrap_duplicate_changes_invalidate_pending_and_approved_requests() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let signer = fixture_signer();
    let admin = bootstrap_admin(&state).await;
    let key = sign::gen_keypair();
    let poll = || store.bootstrap(&signer, bootstrap_proof(&signer, &key));
    let pending = json!({"state":"pending"});
    sqlx::query("INSERT INTO peer(guid,id,uuid,pk) VALUES(randomblob(16),'a',?1,zeroblob(32)),(randomblob(16),'b',?1,randomblob(32))")
        .bind(BASE64_STANDARD.decode(GUID).unwrap())
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert_eq!(poll().await.unwrap(), pending);
    let request_id = || async {
        store.status(GUID).await.unwrap()["bootstrap_requests"][0]["request_id"].clone()
    };
    let stale = request_id().await;
    let approve = |id: Value| {
        let request = json!({
            "base_revision":"0", "request_id":id, "platform":"linux",
            "fingerprint":sha256_hex(key.0.as_ref()), "peer_id":"a", "peer_fingerprint":"00".repeat(32)
        });
        store.approve_bootstrap(
            &admin,
            &signer,
            GUID,
            serde_json::from_value(request).unwrap(),
        )
    };
    for _ in 0..3 {
        assert_eq!(
            store
                .bootstrap(&signer, bootstrap_proof(&signer, &sign::gen_keypair()))
                .await
                .unwrap(),
            pending
        );
    }
    assert!(matches!(
        store
            .bootstrap(&signer, bootstrap_proof(&signer, &sign::gen_keypair()))
            .await,
        Err(PolicyError::Forbidden)
    ));
    assert_eq!(poll().await.unwrap(), pending);
    sqlx::query("UPDATE peer SET status = 0 WHERE id = 'b'")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert!(matches!(poll().await, Err(PolicyError::Forbidden)));
    assert_eq!(
        store.status(GUID).await.unwrap()["registrations"]["reason"],
        "disabled"
    );
    let foreign = Uuid::new_v4();
    sqlx::query("INSERT INTO team(guid,name,email,info) VALUES (?, 'Other', 'other', '{}')")
        .bind(foreign.as_bytes().as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE peer SET status = 1, team_guid = CASE id WHEN 'b' THEN ? ELSE ? END")
        .bind(crate::DEFAULT_TEAM_GUID_BYTES.as_slice())
        .bind(foreign.as_bytes().as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert!(matches!(poll().await, Err(PolicyError::Forbidden)));
    let status = store.status(GUID).await.unwrap();
    assert_eq!(status["registrations"]["reason"], "team_mismatch");
    assert_eq!(status["registrations"]["same_team"], false);
    sqlx::query("INSERT INTO policy_device(guid,team_guid) VALUES (?, ?)")
        .bind(GUID)
        .bind(foreign.as_bytes().as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE peer SET team_guid = NULL WHERE id = 'a'")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert!(matches!(poll().await, Err(PolicyError::Forbidden)));
    sqlx::query("UPDATE peer SET team_guid = NULL")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert!(matches!(poll().await, Err(PolicyError::Forbidden)));
    sqlx::query("UPDATE policy_device SET team_guid = NULL")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert_eq!(poll().await.unwrap(), pending);
    assert!(matches!(approve(stale).await, Err(PolicyError::NotFound)));
    approve(request_id().await).await.unwrap();
    sqlx::raw_sql("PRAGMA foreign_keys=OFF; UPDATE peer SET pk = randomblob(32) WHERE id = 'b';")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert_eq!(poll().await.unwrap(), pending);
    assert_eq!(
        store.status(GUID).await.unwrap()["bootstrap_requests"][0]["approved"],
        false
    );
}

#[tokio::test]
async fn policy_bootstrap_legacy_alias_cannot_be_selected_over_assigned_peers() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let signer = fixture_signer();
    let admin = bootstrap_admin(&state).await;
    let key = sign::gen_keypair();
    let poll = || store.bootstrap(&signer, bootstrap_proof(&signer, &key));
    let team = crate::DEFAULT_TEAM_GUID_BYTES;
    sqlx::query(
        "INSERT INTO peer(guid,id,uuid,pk,team_guid) VALUES
         (randomblob(16),'a',?1,zeroblob(32),NULL),
         (randomblob(16),'b',?1,?2,?3),
         (randomblob(16),'c',?1,zeroblob(32),?3)",
    )
    .bind(BASE64_STANDARD.decode(GUID).unwrap())
    .bind([0xabu8; 32].as_slice())
    .bind(team.as_slice())
    .execute(&state.db.pool)
    .await
    .unwrap();
    assert_eq!(poll().await.unwrap(), json!({"state":"pending"}));
    sqlx::query("INSERT INTO policy_device(guid,team_guid) VALUES (?, ?)")
        .bind(GUID)
        .bind(team.as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert_eq!(poll().await.unwrap(), json!({"state":"pending"}));
    let status = store.status(GUID).await.unwrap();
    assert_eq!(
        status["registrations"],
        json!({
            "reason":"duplicate","same_team":false,
            "peers":[
                {"id":"a","enabled":true,"selectable":false},
                {"id":"b","enabled":true,"selectable":true,"host_check":"abab abab … abab abab"},
                {"id":"c","enabled":true,"selectable":true,"host_check":"0000 0000 … 0000 0000"}
            ]
        })
    );
    let approve = |id: &str, host: &str| {
        let request = json!({
            "base_revision":"0","request_id":status["bootstrap_requests"][0]["request_id"],
            "fingerprint":sha256_hex(key.0.as_ref()),"platform":"linux",
            "peer_id":id,"peer_fingerprint":host
        });
        store.approve_bootstrap(
            &admin,
            &signer,
            GUID,
            serde_json::from_value(request).unwrap(),
        )
    };
    assert!(matches!(
        approve("a", &"00".repeat(32)).await,
        Err(PolicyError::NotFound)
    ));
    approve("b", &"ab".repeat(32)).await.unwrap();
    let enrolled = poll().await.unwrap();
    assert!(enrolled["enrollment_id"].is_string());
    assert_eq!(poll().await.unwrap(), enrolled);
}

#[test]
fn policy_bootstrap_host_matches_client_wire_vector() {
    let mut proof: Proof = serde_json::from_value(json!({
        "schema_version":1, "operation":"bootstrap", "status":"enrolling-host",
        "authority":"https://policy.example", "device_guid":"dGVzdC1tYWNoaW5l", "platform":"linux",
        "catalog_sha256":"0f061cdc29e87193015456d9e5066307317728ca859b1e3c8cf67e36cf12bbd8",
        "nonce":"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM",
        "public_key":"oJql9HpnWYAv+VX43C0qFKXJnSO+l/hkEn/5ODRVpPA=",
        "bootstrap_host":{
            "peer_id":"7654321","peer_public_key":"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc=",
            "signature":"nm2byHRyBrvKw+BStp7ol+qbnFBTwmRFW2ywNt7LOX2/nWQnDtSx/xhhFDNBYo+CITkRlKpZ1zvMWd4nzh6MBA=="
        }
    })).unwrap();
    let fingerprint = sha256_hex(decode_public_key(&proof.public_key).unwrap().as_ref());
    let host = proof.bootstrap_host.take().unwrap();
    assert!(host.verify(&proof, &fingerprint).is_ok());
    assert!(host.verify(&proof, &"0".repeat(64)).is_err());
    proof.nonce = Token::new_random().to_base64();
    assert!(host.verify(&proof, &fingerprint).is_err());
}

fn host_proof(
    signer: &Signer,
    key: &(sign::PublicKey, sign::SecretKey),
    id: &str,
    host: &(sign::PublicKey, sign::SecretKey),
) -> DeviceRequest {
    host_request(signer, key, id, host, false)
}

fn host_request(
    signer: &Signer,
    key: &(sign::PublicKey, sign::SecretKey),
    id: &str,
    host: &(sign::PublicKey, sign::SecretKey),
    fleet: bool,
) -> DeviceRequest {
    let challenge = challenge(signer, "bootstrap", None);
    let catalog_hash = &catalog().unwrap().sha256;
    let pk = BASE64_STANDARD.encode(host.0.as_ref());
    let payload = serde_json::to_vec(&json!([
        ORIGIN,
        GUID,
        "linux",
        catalog_hash,
        challenge["nonce"],
        sha256_hex(key.0.as_ref()),
        id,
        pk
    ]))
    .unwrap();
    let (status, prefix): (_, &[u8]) = if fleet {
        (
            "enrolling-host-fleet",
            b"TcDesk/policy/v1/bootstrap-host-fleet\0",
        )
    } else {
        ("enrolling-host", b"TcDesk/policy/v1/bootstrap-host\0")
    };
    let signature = sign::sign_detached(&signed_bytes(prefix, &payload), &host.1);
    let bytes = serde_json::to_vec(&json!({
        "schema_version":1, "operation":"bootstrap", "status":status, "authority":ORIGIN,
        "device_guid":GUID, "platform":"linux", "catalog_sha256":catalog_hash, "nonce":challenge["nonce"],
        "public_key":BASE64_STANDARD.encode(key.0.as_ref()),
        "bootstrap_host":{"peer_id":id,"peer_public_key":pk,"signature":BASE64_STANDARD.encode(signature.to_bytes())}
    })).unwrap();
    DeviceRequest {
        payload: BASE64_STANDARD.encode(&bytes),
        signature: BASE64_STANDARD
            .encode(sign::sign_detached(&signed_bytes(PROOF_PREFIX, &bytes), &key.1).to_bytes()),
        challenge: serde_json::from_value(challenge["challenge"].clone()).unwrap(),
    }
}

async fn enable_auto_approval(store: &PolicyStore<'_>, admin: &crate::AuthenticatedUserInfo) {
    store
        .set_enrollment_settings(
            admin,
            serde_json::from_value(json!({"base_revision":"0","auto_approve_verified":true}))
                .unwrap(),
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn policy_bootstrap_auto_approval_requires_fresh_proof_and_stops_after_revocation() {
    for (fleet, legacy_count) in [(false, 1), (true, 4)] {
        let temp = Sandbox::new();
        let state = temp.state().await;
        let store = state.policy();
        let signer = fixture_signer();
        let admin = bootstrap_admin(&state).await;
        let key = sign::gen_keypair();
        let host = sign::gen_keypair();
        sqlx::query(
            "INSERT INTO peer(guid,id,uuid,pk) VALUES
             (randomblob(16),'RustDesk',?1,randomblob(32)),(randomblob(16),'TcDesk',?1,?2)",
        )
        .bind(BASE64_STANDARD.decode(GUID).unwrap())
        .bind(host.0.as_ref())
        .execute(&state.db.pool)
        .await
        .unwrap();
        let poll =
            |fleet| store.bootstrap(&signer, host_request(&signer, &key, "TcDesk", &host, fleet));
        let device = || async { store.devices().await.unwrap()["devices"][0].clone() };
        let pending = json!({"state":"pending"});
        for _ in 0..legacy_count {
            let legacy = bootstrap_proof(&signer, &sign::gen_keypair());
            assert_eq!(store.bootstrap(&signer, legacy).await.unwrap(), pending);
        }
        assert_eq!(device().await["pending_peer_ids"], json!([]));
        if !fleet {
            assert_eq!(poll(false).await.unwrap(), pending);
            let mixed = device().await;
            assert_eq!(mixed["pending_shared"], true);
            assert_eq!(mixed["pending_peer_ids"], json!(["TcDesk"]));
        }
        enable_auto_approval(&store, &admin).await;
        if !fleet {
            assert_eq!(device().await["pending_approval"], true);
        }
        let receipt = poll(fleet).await.unwrap();
        let snapshot = check_snapshot(&receipt["snapshot"], &signer.public).unwrap();
        assert_eq!(snapshot["enrollment_id"], receipt["enrollment_id"]);
        assert_eq!(snapshot["disposition"], "active");
        let id = receipt["enrollment_id"].as_str().unwrap();
        let mut conn = state.db.pool.acquire().await.unwrap();
        let bound = password_v2::live_host(&mut conn, &signer, id)
            .await
            .unwrap();
        assert_eq!(bound.peer_id, "TcDesk");
        assert_eq!(bound.peer_pk, host.0.as_ref());
        drop(conn);
        assert!(store.status(GUID).await.unwrap()["host_verification"].is_null());
        assert_eq!(poll(fleet).await.unwrap(), receipt);
        assert!(poll(!fleet).await.is_err());
        let enrolled = device().await;
        assert_eq!(enrolled["enrolled"], true);
        assert_eq!(enrolled["pending_approval"], false);
        assert_eq!(enrolled["pending_shared"], false);
        assert_eq!(enrolled["pending_peer_ids"], json!([]));
        let outcome = if fleet {
            "auto_approved_with_managed_password"
        } else {
            "auto_approved"
        };
        assert!(store.audit_log().await.unwrap()["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["target_id"] == GUID && event["outcome"] == outcome));
        store
            .revoke(
                &admin,
                GUID,
                serde_json::from_value(json!({"base_revision":snapshot["revision"]})).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(poll(fleet).await.unwrap(), pending);
        assert_eq!(device().await["pending_approval"], true);
    }
}

#[tokio::test]
async fn policy_bootstrap_auto_approval_requires_uncontested_proof_and_matching_team() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let signer = fixture_signer();
    let admin = bootstrap_admin(&state).await;
    let key = sign::gen_keypair();
    let host = sign::gen_keypair();
    sqlx::query("INSERT INTO peer(guid,id,uuid,pk) VALUES(randomblob(16),'Host',?,?)")
        .bind(BASE64_STANDARD.decode(GUID).unwrap())
        .bind(host.0.as_ref())
        .execute(&state.db.pool)
        .await
        .unwrap();
    let poll = || store.bootstrap(&signer, host_proof(&signer, &key, "Host", &host));
    let legacy = || store.bootstrap(&signer, bootstrap_proof(&signer, &sign::gen_keypair()));
    let device = || async { store.devices().await.unwrap()["devices"][0].clone() };
    let pending = json!({"state":"pending"});
    let other = host_proof(&signer, &sign::gen_keypair(), "Host", &host);
    assert_eq!(store.bootstrap(&signer, other).await.unwrap(), pending);
    enable_auto_approval(&store, &admin).await;
    assert_eq!(poll().await.unwrap(), pending);
    sqlx::query("UPDATE policy_bootstrap SET expires_at = unixepoch()")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert_eq!(device().await["pending_approval"], false);
    sqlx::query("UPDATE peer SET status = 0")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert!(matches!(poll().await, Err(PolicyError::Forbidden)));
    sqlx::query("INSERT INTO policy_group(id,name,team_guid) VALUES('team','Team',?)")
        .bind(crate::DEFAULT_TEAM_GUID_BYTES.as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO policy_device(guid,group_id) VALUES(?,'team')")
        .bind(GUID)
        .execute(&state.db.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE peer SET status = 1")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert_eq!(poll().await.unwrap(), pending);
    sqlx::query("UPDATE policy_device SET group_id = NULL")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert_eq!(legacy().await.unwrap(), pending);
    assert!(poll().await.unwrap()["enrollment_id"].is_string());
    assert_eq!(
        store.status(GUID).await.unwrap()["bootstrap_requests"],
        json!([])
    );
}

#[tokio::test]
async fn policy_bootstrap_host_requires_exact_id_and_fresh_proofs_through_recovery() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let signer = fixture_signer();
    let admin = bootstrap_admin(&state).await;
    let key = sign::gen_keypair();
    let host = sign::gen_keypair();
    let other = sign::gen_keypair();
    let poll = || store.bootstrap(&signer, host_proof(&signer, &key, "Host", &host));
    let legacy = || store.bootstrap(&signer, bootstrap_proof(&signer, &key));
    let wrong = || store.bootstrap(&signer, host_proof(&signer, &key, "alias", &other));
    sqlx::query("INSERT INTO peer(guid,id,uuid,pk) VALUES(randomblob(16),'Host',?1,?2),(randomblob(16),'alias',?1,?3)")
        .bind(BASE64_STANDARD.decode(GUID).unwrap()).bind(host.0.as_ref()).bind(other.0.as_ref())
        .execute(&state.db.pool).await.unwrap();
    let pending = json!({"state":"pending"});
    assert_eq!(legacy().await.unwrap(), pending);
    let old = store.status(GUID).await.unwrap()["bootstrap_requests"][0].clone();
    assert!(old.get("verified_peer_id").is_none());
    for invalid in [
        host_proof(&signer, &key, "host", &host),
        host_proof(&signer, &key, "Host", &other),
    ] {
        assert!(matches!(
            store.bootstrap(&signer, invalid).await,
            Err(PolicyError::Forbidden)
        ));
    }
    let first = host_proof(&signer, &key, "Host", &host);
    let replay = serde_json::to_value(&first).unwrap();
    assert_eq!(store.bootstrap(&signer, first).await.unwrap(), pending);
    assert!(store
        .bootstrap(&signer, serde_json::from_value(replay).unwrap())
        .await
        .is_err());
    assert!(legacy().await.is_err());
    assert!(wrong().await.is_err());
    assert_eq!(poll().await.unwrap(), pending);
    drop(temp.state().await);
    let requests = &store.status(GUID).await.unwrap()["bootstrap_requests"];
    assert_eq!(requests.as_array().unwrap().len(), 1);
    assert_ne!(requests[0]["request_id"], old["request_id"]);
    assert_eq!(requests[0]["verified_peer_id"], "Host");
    assert_eq!(requests[0]["fingerprint"], sha256_hex(key.0.as_ref()));
    let approval = json!({
        "base_revision":"0", "request_id":requests[0]["request_id"], "platform":"linux", "peer_id":"Host"
    });
    let approve = |value| {
        store.approve_bootstrap(
            &admin,
            &signer,
            GUID,
            serde_json::from_value(value).unwrap(),
        )
    };
    for (field, value) in [
        ("peer_id", json!("alias")),
        ("peer_id", json!("host")),
        ("platform", json!("macos")),
        ("fingerprint", requests[0]["fingerprint"].clone()),
    ] {
        let mut invalid = approval.clone();
        invalid[field] = value;
        assert!(approve(invalid).await.is_err());
    }
    let api_key = state
        .create_api_key(
            &admin,
            &serde_json::from_value(json!({"name":"test","scopes":["policy:write"]})).unwrap(),
            false,
        )
        .await
        .unwrap();
    let principal = state.authenticate_api_key(&api_key.secret).await.unwrap();
    assert!(matches!(
        store
            .approve_bootstrap(
                &principal,
                &signer,
                GUID,
                serde_json::from_value(approval.clone()).unwrap()
            )
            .await,
        Err(PolicyError::Forbidden)
    ));
    assert_eq!(approve(approval).await.unwrap()["revision"], "1");
    drop(temp.state().await);
    assert!(legacy().await.is_err());
    assert!(wrong().await.is_err());
    let receipt = poll().await.unwrap();
    assert!(legacy().await.is_err());
    assert!(wrong().await.is_err());
    assert_eq!(poll().await.unwrap(), receipt);
    let id = receipt["enrollment_id"].as_str().unwrap();
    let sync = device_proof(
        &key.0,
        &key.1,
        &challenge(&signer, "sync", Some(id)),
        None,
        Some(id),
        Some(("2", None)),
        "applied",
    );
    store
        .sync(&signer, serde_json::from_value(sync).unwrap())
        .await
        .unwrap();
    assert!(poll().await.is_err());
}

#[tokio::test]
async fn policy_bootstrap_host_singleton_invalidates_on_peer_change_and_honors_manual_grant() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let signer = fixture_signer();
    let admin = bootstrap_admin(&state).await;
    let key = sign::gen_keypair();
    let host = sign::gen_keypair();
    let poll = || store.bootstrap(&signer, host_proof(&signer, &key, "host", &host));
    let legacy = || store.bootstrap(&signer, bootstrap_proof(&signer, &key));
    sqlx::query(
        "INSERT INTO peer(guid,id,uuid,pk,team_guid) VALUES(randomblob(16),'host',?,?,NULL)",
    )
    .bind(BASE64_STANDARD.decode(GUID).unwrap())
    .bind(host.0.as_ref())
    .execute(&state.db.pool)
    .await
    .unwrap();
    let request = || async { store.status(GUID).await.unwrap()["bootstrap_requests"][0].clone() };
    let approve = |id: Value, field: &str, value: Value| {
        let body = json!({"base_revision":"0","request_id":id,"platform":"linux",field:value});
        store.approve_bootstrap(&admin, &signer, GUID, serde_json::from_value(body).unwrap())
    };
    legacy().await.unwrap();
    let manual = request().await;
    poll().await.unwrap();
    let verified = request().await;
    assert_eq!(verified["verified_peer_id"], "host");
    assert!(legacy().await.is_err());
    for row in [&manual, &verified] {
        assert!(approve(
            row["request_id"].clone(),
            "fingerprint",
            row["fingerprint"].clone()
        )
        .await
        .is_err());
    }
    sqlx::query("UPDATE peer SET pk = randomblob(32)")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert!(poll().await.is_err());
    assert!(
        approve(verified["request_id"].clone(), "peer_id", json!("host"))
            .await
            .is_err()
    );
    sqlx::query("UPDATE peer SET pk = ?")
        .bind(host.0.as_ref())
        .execute(&state.db.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO policy_device(guid, team_guid) VALUES(?,?)")
        .bind(GUID)
        .bind(crate::DEFAULT_TEAM_GUID_BYTES.as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert!(poll().await.is_err());
    sqlx::query("UPDATE peer SET team_guid = ?")
        .bind(crate::DEFAULT_TEAM_GUID_BYTES.as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();
    legacy().await.unwrap();
    let fresh = request().await;
    approve(
        fresh["request_id"].clone(),
        "fingerprint",
        fresh["fingerprint"].clone(),
    )
    .await
    .unwrap();
    assert_eq!(poll().await.unwrap(), legacy().await.unwrap());
}

#[tokio::test]
async fn policy_fleet_pending_request_can_withdraw_but_cannot_upgrade_ordinary_approval() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let signer = fixture_signer();
    let admin = bootstrap_admin(&state).await;
    let key = sign::gen_keypair();
    let host = sign::gen_keypair();
    sqlx::query("INSERT INTO peer(guid,id,uuid,pk) VALUES(randomblob(16),'host',?,?)")
        .bind(BASE64_STANDARD.decode(GUID).unwrap())
        .bind(host.0.as_ref())
        .execute(&state.db.pool)
        .await
        .unwrap();
    let poll = |fleet| store.bootstrap(&signer, host_request(&signer, &key, "host", &host, fleet));
    let request = || async { store.status(GUID).await.unwrap()["bootstrap_requests"][0].clone() };
    let approve = |body| {
        store.approve_bootstrap(&admin, &signer, GUID, serde_json::from_value(body).unwrap())
    };
    poll(true).await.unwrap();
    let pending = request().await;
    assert_eq!(pending["managed_password_requested"], true);
    poll(false).await.unwrap();
    let ordinary = request().await;
    assert_ne!(ordinary["request_id"], pending["request_id"]);
    assert!(ordinary.get("managed_password_requested").is_none());
    let mut approval = json!({
        "base_revision":"0", "request_id":ordinary["request_id"], "platform":"linux", "peer_id":"host"
    });
    approval["managed_password"] = json!(true);
    assert!(approve(approval.clone()).await.is_err());
    approval.as_object_mut().unwrap().remove("managed_password");
    approve(approval).await.unwrap();
    assert!(poll(true).await.is_err());
    assert!(poll(false).await.unwrap()["enrollment_id"].is_string());
}

#[tokio::test]
async fn policy_fleet_password_requires_approved_host_and_only_provisions_once() {
    use sodiumoxide::crypto::sealedbox;

    for withdraw in [false, true] {
        let temp = Sandbox::new();
        let state = temp.state().await;
        let store = state.policy();
        let mut signer = fixture_signer();
        signer.password_key = Some(hmacsha256::gen_key());
        let admin = bootstrap_admin(&state).await;
        let key = sign::gen_keypair();
        let host = sign::gen_keypair();
        let alias = sign::gen_keypair();
        let guid = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO peer(guid,id,uuid,pk,team_guid)
             VALUES(?1,'host',?2,?3,?4),(randomblob(16),'alias',?2,?5,NULL)",
        )
        .bind(guid.as_bytes().as_slice())
        .bind(BASE64_STANDARD.decode(GUID).unwrap())
        .bind(host.0.as_ref())
        .bind(crate::DEFAULT_TEAM_GUID_BYTES.as_slice())
        .bind(alias.0.as_ref())
        .execute(&state.db.pool)
        .await
        .unwrap();
        let poll =
            |fleet| store.bootstrap(&signer, host_request(&signer, &key, "host", &host, fleet));
        poll(true).await.unwrap();
        let pending = &store.status(GUID).await.unwrap()["bootstrap_requests"][0];
        let mut body = json!({
            "base_revision":"0", "request_id":pending["request_id"], "platform":"linux", "peer_id":"host"
        });
        let approve = |body| {
            store.approve_bootstrap(&admin, &signer, GUID, serde_json::from_value(body).unwrap())
        };
        assert!(approve(body.clone()).await.is_err());
        body["managed_password"] = json!(true);
        approve(body).await.unwrap();
        assert!(poll(false).await.is_err());
        let receipt = poll(true).await.unwrap();
        let id = receipt["enrollment_id"].as_str().unwrap();
        let snapshot = check_snapshot(&receipt["snapshot"], &signer.public).unwrap();
        let revision = snapshot["revision"].as_str().unwrap();
        let sync = device_proof(
            &key.0,
            &key.1,
            &challenge(&signer, "sync", Some(id)),
            None,
            Some(id),
            Some((revision, None)),
            "applied",
        );
        store
            .sync(&signer, serde_json::from_value(sync).unwrap())
            .await
            .unwrap();
        let reveal = |actor| {
            store.reveal_device_password(
                &signer,
                actor,
                PasswordReveal {
                    peer_guid: guid.to_string(),
                },
            )
        };
        assert!(reveal(&admin).await.is_err());
        let send = |status: &'static str, consent: Value| {
            let (store, signer, key) = (&store, &signer, &key);
            async move {
                let nonce = store.challenge(signer, serde_json::from_value(json!({
                    "operation":"password","authority":ORIGIN,"device_guid":GUID,"enrollment_id":id
                })).unwrap()).await.unwrap();
                let bytes = serde_json::to_vec(&json!({
                    "schema_version":1,"operation":"password","authority":ORIGIN,"platform":"linux",
                    "device_guid":GUID,"enrollment_id":id,"nonce":nonce["nonce"],
                    "public_key":BASE64_STANDARD.encode(key.0.as_ref()),"catalog_sha256":catalog().unwrap().sha256,
                    "applied_revision":revision,"status":status,"device_password":consent
                })).unwrap();
                let signature = sign::sign_detached(&signed_bytes(PROOF_PREFIX, &bytes), &key.1);
                let request = DeviceRequest {
                    payload: BASE64_STANDARD.encode(bytes),
                    signature: BASE64_STANDARD.encode(signature.to_bytes()),
                    challenge: serde_json::from_value(nonce["challenge"].clone()).unwrap(),
                };
                let signed = store.device_password(signer, request).await?;
                let (bytes, _) = signed.decode(4096).unwrap();
                Ok::<_, PolicyError>(serde_json::from_slice::<Value>(&bytes).unwrap())
            }
        };
        let consent = json!({
            "peer_id":"host","peer_public_key":BASE64_STANDARD.encode(host.0.as_ref()),
            "consent_id":Uuid::new_v4().to_string(),"tenant_guid":null,
        });
        if withdraw {
            send("disable", consent.clone()).await.unwrap();
            assert!(send("provision", consent).await.unwrap()["sealed_password"].is_null());
            assert!(reveal(&admin).await.is_err());
            continue;
        }
        let mut wrong = consent.clone();
        wrong["tenant_guid"] = json!(Uuid::from_bytes(crate::DEFAULT_TEAM_GUID_BYTES).to_string());
        assert!(send("provision", wrong).await.is_err());
        let mut wrong = consent.clone();
        wrong["peer_id"] = json!("alias");
        wrong["peer_public_key"] = json!(BASE64_STANDARD.encode(alias.0.as_ref()));
        assert!(send("provision", wrong).await.unwrap()["sealed_password"].is_null());
        send("provision", consent.clone()).await.unwrap();
        let first = reveal(&admin).await.unwrap();
        let api_key = state
            .create_api_key(
                &admin,
                &serde_json::from_value(json!({"name":"test","scopes":["policy:write"]})).unwrap(),
                false,
            )
            .await
            .unwrap();
        let principal = state.authenticate_api_key(&api_key.secret).await.unwrap();
        assert!(matches!(
            reveal(&principal).await,
            Err(PolicyError::Forbidden)
        ));
        let retry = send("provision", consent.clone()).await.unwrap();
        let bytes = BASE64_STANDARD
            .decode(retry["sealed_password"].as_str().unwrap())
            .unwrap();
        let opened = sealedbox::open(
            &bytes,
            &sign::to_curve25519_pk(&host.0).unwrap(),
            &sign::to_curve25519_sk(&host.1).unwrap(),
        )
        .unwrap();
        let password = std::str::from_utf8(&opened).unwrap();
        assert!(password.len() == 24 && first["password"] == password);
        assert!(!store
            .audit_log()
            .await
            .unwrap()
            .to_string()
            .contains(password));
        let mut different = consent.clone();
        different["consent_id"] = json!(Uuid::new_v4().to_string());
        assert!(send("provision", different).await.unwrap()["sealed_password"].is_null());
        assert!(reveal(&admin).await.unwrap()["password"] == password);
        sqlx::query("UPDATE policy_device_password SET expires_at = unixepoch()")
            .execute(&state.db.pool)
            .await
            .unwrap();
        assert!(send("provision", consent).await.unwrap()["sealed_password"].is_null());
        assert!(reveal(&admin).await.is_err());
    }
}

#[tokio::test]
async fn policy_status_and_scoped_peers_report_managed_password_state_by_role() {
    let temp = Sandbox::new();
    let state = temp.state().await;
    let store = state.policy();
    let mut signer = fixture_signer();
    signer.password_key = Some(hmacsha256::gen_key());
    let team = Uuid::from_bytes(crate::DEFAULT_TEAM_GUID_BYTES);
    let make_user = |name: &'static str, role: i64| {
        let state = &state;
        async move {
            let guid = Uuid::new_v4().as_bytes().to_vec();
            sqlx::query(
                "INSERT INTO user(guid, name, password, status, grp, team, role)
                 VALUES (?, ?, '!', 1, randomblob(16), ?, ?)",
            )
            .bind(&guid)
            .bind(name)
            .bind(team.as_bytes().as_slice())
            .bind(role)
            .execute(&state.db.pool)
            .await
            .unwrap();
            let token = Token::new_random();
            state
                .db
                .save_session(&token, &guid, role == 1, None)
                .await
                .unwrap();
            state.find_session(&token).await.unwrap()
        }
    };
    let system = make_user("sys-status", 1).await;
    let tenant = make_user("tenant-status", 2).await;
    let member = make_user("member-status", 0).await;
    let (public, secret) = sign::gen_keypair();
    let (pk, _) = sign::gen_keypair();
    let peer = Uuid::new_v4();
    sqlx::query("INSERT INTO peer(guid, id, uuid, pk, team_guid) VALUES (?, '9001001', ?, ?, ?)")
        .bind(peer.as_bytes().as_slice())
        .bind(BASE64_STANDARD.decode(GUID).unwrap())
        .bind(pk.as_ref())
        .bind(team.as_bytes().as_slice())
        .execute(&state.db.pool)
        .await
        .unwrap();

    // Unenrolled device reports inactive and has no peer badge.
    assert_eq!(
        store.status(GUID).await.unwrap()["managed_password"]["state"],
        "inactive"
    );
    async fn peer_status(
        state: &crate::ApiState,
        actor: &crate::AuthenticatedUserInfo,
    ) -> Option<String> {
        state
            .get_scoped_peers(actor)
            .await
            .into_iter()
            .find(|item| item.id == "9001001")
            .and_then(|item| item.managed_password_status)
    }
    assert_eq!(peer_status(&state, &system).await, None);

    // Only system admins see an enrollment without a host binding.
    let ticket = store
        .ticket(
            &system,
            &signer,
            GUID,
            serde_json::from_value(json!({
                "base_revision":"0", "public_key":BASE64_STANDARD.encode(public.as_ref()),
                "fingerprint":sha256_hex(public.as_ref())
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    let enrollment = device_proof(
        &public,
        &secret,
        &challenge(&signer, "enroll", None),
        ticket["ticket"].as_str(),
        None,
        None,
        "enrolling",
    );
    let enrolled = store
        .enroll(&signer, serde_json::from_value(enrollment).unwrap())
        .await
        .unwrap();
    let id = enrolled["enrollment_id"].as_str().unwrap();
    let snapshot = check_snapshot(&enrolled["snapshot"], &signer.public).unwrap();
    assert_eq!(
        store.status(GUID).await.unwrap()["managed_password"]["state"],
        "unbound"
    );
    assert_eq!(
        peer_status(&state, &system).await.as_deref(),
        Some("unbound")
    );
    assert_eq!(peer_status(&state, &tenant).await, None);
    assert_eq!(peer_status(&state, &member).await, None);
    sqlx::query(
        "INSERT INTO peer(guid,id,uuid,pk,team_guid)
         SELECT randomblob(16),'sibling',uuid,randomblob(32),team_guid FROM peer WHERE id='9001001'",
    )
    .execute(&state.db.pool)
    .await
    .unwrap();
    assert_eq!(peer_status(&state, &system).await, None);
    assert_eq!(
        store.status(GUID).await.unwrap()["managed_password"]["state"],
        "unbound"
    );

    let enable = |tenant_guid: Option<String>| {
        let (store, signer, secret, snapshot) = (&store, &signer, &secret, &snapshot);
        async move {
            let nonce = store
                .challenge(
                    signer,
                    serde_json::from_value(json!({
                        "operation":"password","authority":ORIGIN,"device_guid":GUID,"enrollment_id":id
                    }))
                    .unwrap(),
                )
                .await
                .unwrap();
            let bytes = serde_json::to_vec(&json!({
                "schema_version":1,"operation":"password","authority":ORIGIN,"platform":"linux",
                "device_guid":GUID,"enrollment_id":id,"nonce":nonce["nonce"],
                "public_key":BASE64_STANDARD.encode(public.as_ref()),"catalog_sha256":catalog().unwrap().sha256,
                "applied_revision":snapshot["revision"],"status":"enable",
                "device_password":{
                    "peer_id":"9001001","peer_public_key":BASE64_STANDARD.encode(pk.as_ref()),
                    "consent_id":Uuid::new_v4().to_string(),"tenant_guid":tenant_guid
                }
            }))
            .unwrap();
            let signature = sign::sign_detached(&signed_bytes(PROOF_PREFIX, &bytes), secret);
            store
                .device_password(
                    signer,
                    serde_json::from_value(json!({
                        "payload":BASE64_STANDARD.encode(bytes),
                        "signature":BASE64_STANDARD.encode(signature.to_bytes()),
                        "challenge":nonce["challenge"]
                    }))
                    .unwrap(),
                )
                .await
                .unwrap();
        }
    };

    // System-admin-only grant shows active for system admin, hidden for tenant admin/member.
    enable(None).await;
    let status = store.status(GUID).await.unwrap();
    assert_eq!(status["managed_password"]["state"], "active");
    assert_eq!(status["managed_password"]["peer_id"], "9001001");
    assert_eq!(status["managed_password"]["tenant_access"], false);
    assert_eq!(
        peer_status(&state, &system).await.as_deref(),
        Some("active")
    );
    assert_eq!(peer_status(&state, &tenant).await, None);
    assert_eq!(peer_status(&state, &member).await, None);

    // Tenant-delegated grant also surfaces active for matching tenant admin.
    enable(Some(team.to_string())).await;
    assert_eq!(
        store.status(GUID).await.unwrap()["managed_password"]["tenant_access"],
        true
    );
    assert_eq!(
        peer_status(&state, &tenant).await.as_deref(),
        Some("active")
    );
    assert_eq!(peer_status(&state, &member).await, None);

    // Expired lease reports expired to system admins and hides from tenant admins.
    sqlx::query("UPDATE policy_device_password SET expires_at = unixepoch() - 10")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert_eq!(
        store.status(GUID).await.unwrap()["managed_password"]["state"],
        "expired"
    );
    assert_eq!(
        peer_status(&state, &system).await.as_deref(),
        Some("expired")
    );
    assert_eq!(peer_status(&state, &tenant).await, None);

    // Revoked enrollment returns inactive.
    sqlx::query("UPDATE policy_enrollment SET revoked_revision = 2")
        .execute(&state.db.pool)
        .await
        .unwrap();
    assert_eq!(
        store.status(GUID).await.unwrap()["managed_password"]["state"],
        "inactive"
    );
    assert_eq!(peer_status(&state, &system).await, None);
}
