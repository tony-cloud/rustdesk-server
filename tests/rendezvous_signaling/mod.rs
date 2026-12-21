use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use hbb_common::{rendezvous_proto::rendezvous_message::Union, sodiumoxide::crypto::hash::sha256};

const TARGET: &str = "peer12345";

async fn send(conn: &mut Stream, union: Union) {
    conn.send(&RendezvousMessage {
        union: Some(union),
        ..Default::default()
    })
    .await
    .unwrap();
}

async fn recv(conn: &mut Stream) -> Union {
    loop {
        let data = conn
            .next_timeout(2500)
            .await
            .expect("signaling reply timed out")
            .unwrap();
        if data.is_empty() {
            conn.send_bytes(Bytes::new()).await.unwrap();
            continue;
        }
        return RendezvousMessage::parse_from_bytes(&data)
            .unwrap()
            .union
            .unwrap();
    }
}

async fn assert_no_peer_signaling(peer: &mut Stream) {
    // A registered peer can receive an empty heartbeat during the signaling check.
    let received = timeout(100, async {
        loop {
            let data = peer
                .next()
                .await
                .expect("registered peer disconnected")
                .expect("registered peer read failed");
            if !data.is_empty() {
                return RendezvousMessage::parse_from_bytes(&data);
            }
            peer.send_bytes(Bytes::new()).await.unwrap();
        }
    })
    .await;
    if let Ok(message) = received {
        panic!("unexpected peer signaling: {message:?}");
    }
}

async fn register(server: &Server, capable: bool, pk: &sign::PublicKey) -> Stream {
    register_id(server, TARGET, capable, pk).await
}

async fn register_id(server: &Server, id: &str, capable: bool, pk: &sign::PublicKey) -> Stream {
    let mut peer = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    send(
        &mut peer,
        Union::RegisterPk(RegisterPk {
            id: id.into(),
            uuid: Bytes::from_static(b"test-machine"),
            pk: pk.0.to_vec().into(),
            supports_webrtc_signaling_ticket: capable,
            ..Default::default()
        }),
    )
    .await;
    assert!(
        matches!(recv(&mut peer).await, Union::RegisterPkResponse(r) if r.result.enum_value()==Ok(register_pk_response::Result::OK))
    );
    peer
}

fn endpoint(kind: &str, octet: &str) -> (String, String) {
    let fingerprint = format!("sha-256 {}", vec![octet; 32].join(":"));
    let sdp = format!("v=0\r\na=fingerprint:{fingerprint}\r\n");
    (
        format!(
            "webrtc://{}",
            STANDARD.encode(serde_json::json!({"sdp":sdp,"type":kind}).to_string())
        ),
        fingerprint,
    )
}

fn punch(server: &Server, offer: &str) -> PunchHoleRequest {
    PunchHoleRequest {
        id: TARGET.into(),
        licence_key: server.public_key(),
        webrtc_sdp_offer: offer.into(),
        udp_port: 12777,
        ..Default::default()
    }
}

fn ice(key: &str, number: u8) -> IceCandidate {
    IceCandidate {
        session_key: key.into(),
        candidate: format!("candidate-{number}"),
        ..Default::default()
    }
}

#[hbb_common::tokio::test(crate = "hbb_common::tokio")]
async fn managed_registration_keeps_the_live_route_until_approved_replacement() {
    let _lock = ONE_SERVER_AT_A_TIME
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let server = Server::start(&[], &[]);
    let original = sign::gen_keypair().0;
    let mut peer = register(&server, true, &original).await;
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect(&format!("sqlite://{}/db_v2.sqlite3", server.dir.display()))
        .await
        .unwrap();
    sqlx::query("INSERT INTO policy_device(guid) VALUES (?)")
        .bind(STANDARD.encode(b"test-machine"))
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO policy_enrollment
            (id, device_guid, public_key, authority, signer_sha256, platform, catalog_sha256)
         SELECT 'enrollment', guid, randomblob(32), 'test', 'test', 'linux', 'test' FROM policy_device",
    )
    .execute(&pool)
    .await
    .unwrap();
    let replacement = sign::gen_keypair().0;
    // Upgraded enrollments may not yet have an immutable host snapshot.
    use register_pk_response::Result::{SERVER_ERROR, UUID_MISMATCH};
    for (pk, uuid, expected) in [
        (replacement, "test-machine", SERVER_ERROR),
        (original, "test-machine", SERVER_ERROR),
        (replacement, "fresh-instance", UUID_MISMATCH),
    ] {
        let mut other = connect_and_exchange_keys(&server.public_key())
            .await
            .unwrap();
        send(
            &mut other,
            Union::RegisterPk(RegisterPk {
                id: TARGET.into(),
                uuid: Bytes::from_static(uuid.as_bytes()),
                pk: pk.0.to_vec().into(),
                ..Default::default()
            }),
        )
        .await;
        assert!(
            matches!(recv(&mut other).await, Union::RegisterPkResponse(r)
            if r.result.enum_value() == Ok(expected))
        );
    }
    let stored: Vec<u8> = sqlx::query_scalar("SELECT pk FROM peer WHERE id = ?")
        .bind(TARGET)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, original.0);
    let udp = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    udp.connect(("127.0.0.1", RENDEZVOUS_PORT)).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut msg = RendezvousMessage::new();
    msg.set_register_peer(RegisterPeer {
        id: TARGET.into(),
        ..Default::default()
    });
    udp.send(&msg.write_to_bytes().unwrap()).unwrap();
    let mut buf = [0; 1024];
    let n = udp.recv(&mut buf).unwrap();
    assert!(
        matches!(RendezvousMessage::parse_from_bytes(&buf[..n]).unwrap().union,
        Some(Union::RegisterPeerResponse(r)) if r.request_pk)
    );
    let mut controller = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    send(&mut controller, Union::PunchHoleRequest(punch(&server, ""))).await;
    assert!(matches!(recv(&mut peer).await, Union::FetchLocalAddr(_)));

    sqlx::query("UPDATE peer SET pk = ? WHERE id = ?")
        .bind(replacement.0.to_vec())
        .bind(TARGET)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO policy_enrollment_host
            (enrollment_id, peer_guid, peer_id, device_uuid, peer_pk, peer_team)
         SELECT 'enrollment', guid, id, uuid, pk, team_guid FROM peer WHERE id = ?",
    )
    .bind(TARGET)
    .execute(&pool)
    .await
    .unwrap();
    let mut approved = register(&server, true, &replacement).await;
    let mut controller = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    send(&mut controller, Union::PunchHoleRequest(punch(&server, ""))).await;
    assert!(matches!(
        recv(&mut approved).await,
        Union::FetchLocalAddr(_)
    ));

    sqlx::query(
        "INSERT INTO policy_recovery
            (request_id, enrollment_id, instance_id, public_key, peer_guid, peer_id, peer_pk,
             registered_pk, reason, state, expires_at)
         SELECT 'request', 'enrollment', 'other', randomblob(32), guid, id, pk, pk,
             'duplicate', 'conflict', unixepoch() + 60 FROM peer WHERE id = ?",
    )
    .bind(TARGET)
    .execute(&pool)
    .await
    .unwrap();
    udp.send(&msg.write_to_bytes().unwrap()).unwrap();
    let n = udp.recv(&mut buf).unwrap();
    assert!(
        matches!(RendezvousMessage::parse_from_bytes(&buf[..n]).unwrap().union,
        Some(Union::RegisterPeerResponse(r)) if r.request_pk)
    );
    let mut controller = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    send(&mut controller, Union::PunchHoleRequest(punch(&server, ""))).await;
    assert!(
        matches!(recv(&mut controller).await, Union::PunchHoleResponse(r)
        if !r.other_failure.is_empty())
    );
    // A sibling registration may share the UUID without sharing the binding.
    let _alias = register_id(&server, "alias123", true, &original).await;
    let _updated_alias = register_id(&server, "alias123", true, &replacement).await;

    // A replacement can retain the registered host key while changing the
    // policy enrollment. It must be able to claim a fresh socket immediately.
    sqlx::raw_sql(
        "UPDATE policy_enrollment SET revoked_revision = 1 WHERE id = 'enrollment';
         INSERT INTO policy_enrollment
            (id, device_guid, public_key, authority, signer_sha256, platform, catalog_sha256)
         SELECT 'replacement', device_guid, randomblob(32), authority, signer_sha256, platform, catalog_sha256
            FROM policy_enrollment WHERE id = 'enrollment';
         INSERT INTO policy_enrollment_host
            (enrollment_id, peer_guid, peer_id, device_uuid, peer_pk, peer_team)
         SELECT 'replacement', peer_guid, peer_id, device_uuid, peer_pk, peer_team
            FROM policy_enrollment_host WHERE enrollment_id = 'enrollment';
         UPDATE policy_recovery SET state = 'completed', replacement_id = 'replacement'
            WHERE request_id = 'request';",
    )
    .execute(&pool)
    .await
    .unwrap();
    let _new_route = register(&server, true, &replacement).await;
}

#[hbb_common::tokio::test(crate = "hbb_common::tokio")]
async fn stock_controller_exchanges_multiple_candidates_only_with_the_ticketed_receiver() {
    let _lock = ONE_SERVER_AT_A_TIME
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let server = Server::start(&[], &[]);
    let mut peer = register(&server, true, &sign::gen_keypair().0).await;
    let mut controller = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    let (offer, key) = endpoint("offer", "AB");
    let (answer, _) = endpoint("answer", "CD");
    let request = punch(&server, &offer);
    send(&mut controller, Union::PunchHoleRequest(request.clone())).await;
    let Union::PunchHole(ph) = recv(&mut peer).await else {
        panic!("expected protected offer")
    };
    assert_eq!(ph.webrtc_sdp_offer, offer);
    assert_eq!(ph.webrtc_signaling_ticket.len(), 16);
    assert_eq!(ph.udp_port, 0);
    assert_eq!(
        hbb_common::AddrMangle::decode(&ph.socket_addr),
        controller.local_addr()
    );
    send(&mut controller, Union::PunchHoleRequest(request)).await;
    let Union::PunchHole(retry) = recv(&mut peer).await else {
        panic!("expected retry")
    };
    assert_eq!(retry.webrtc_signaling_ticket, ph.webrtc_signaling_ticket);
    assert_eq!(retry.socket_addr, ph.socket_addr);
    let sent = PunchHoleSent {
        id: TARGET.into(),
        socket_addr: ph.socket_addr.clone(),
        webrtc_signaling_ticket: ph.webrtc_signaling_ticket.clone(),
        webrtc_sdp_answer: answer.clone(),
        ..Default::default()
    };
    let mut same_ip = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    send(
        &mut same_ip,
        Union::PunchHoleSent(PunchHoleSent {
            webrtc_signaling_ticket: Default::default(),
            ..sent.clone()
        }),
    )
    .await;
    let mut legacy_answer = connect_legacy(&server).await;
    send(
        &mut legacy_answer,
        Union::PunchHoleSent(PunchHoleSent {
            webrtc_sdp_answer: String::new(),
            ..sent.clone()
        }),
    )
    .await;
    let mut answer_conn = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    send(&mut answer_conn, Union::PunchHoleSent(sent)).await;
    assert!(
        matches!(recv(&mut controller).await,Union::PunchHoleResponse(r) if r.webrtc_sdp_answer==answer)
    );
    let mut trickle = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    for i in 0..2 {
        let forward = IceCandidate {
            id: TARGET.into(),
            ..ice(&key, i)
        };
        send(&mut controller, Union::IceCandidate(forward)).await;
        assert!(
            matches!(recv(&mut peer).await,Union::IceCandidate(c) if c.candidate==ice(&key,i).candidate && c.webrtc_signaling_ticket.is_empty())
        );
        let back = IceCandidate {
            socket_addr: ph.socket_addr.clone(),
            webrtc_signaling_ticket: ph.webrtc_signaling_ticket.clone(),
            ..ice(&key, i)
        };
        send(
            &mut trickle,
            Union::IceCandidate(IceCandidate {
                session_key: "wrong".into(),
                candidate: "invalid".into(),
                ..back.clone()
            }),
        )
        .await;
        send(
            &mut trickle,
            Union::IceCandidate(IceCandidate {
                socket_addr: Bytes::from_static(b"wrong"),
                candidate: "invalid".into(),
                ..back.clone()
            }),
        )
        .await;
        send(
            &mut trickle,
            Union::IceCandidate(IceCandidate {
                webrtc_signaling_ticket: vec![0; 16].into(),
                candidate: "invalid".into(),
                ..back.clone()
            }),
        )
        .await;
        send(&mut trickle, Union::IceCandidate(back)).await;
        assert!(
            matches!(recv(&mut controller).await,Union::IceCandidate(c) if c.candidate==ice(&key,i).candidate && c.webrtc_signaling_ticket.is_empty())
        );
    }
    // A symmetric-NAT answer arrives on a fresh KX connection inside a RelayResponse.
    let mut relay = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    let mut rr = RelayResponse {
        socket_addr: ph.socket_addr.clone(),
        webrtc_signaling_ticket: ph.webrtc_signaling_ticket.clone(),
        webrtc_sdp_answer: answer.clone(),
        uuid: "relay-uuid".into(),
        ..Default::default()
    };
    rr.set_id(TARGET.into());
    send(&mut relay, Union::RelayResponse(rr)).await;
    assert!(
        matches!(recv(&mut controller).await, Union::RelayResponse(r) if r.webrtc_sdp_answer == answer && r.webrtc_signaling_ticket.is_empty())
    );

    drop(peer);
    let mut replacement = register(&server, false, &sign::gen_keypair().0).await;
    let delayed = IceCandidate {
        socket_addr: ph.socket_addr,
        webrtc_signaling_ticket: ph.webrtc_signaling_ticket,
        ..ice(&key, 11)
    };
    send(&mut trickle, Union::IceCandidate(delayed)).await;
    assert!(controller.next_timeout(200).await.is_none());
    let mut legacy_controller = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    send(
        &mut legacy_controller,
        Union::PunchHoleRequest(punch(&server, &offer)),
    )
    .await;
    assert!(matches!(
        recv(&mut replacement).await,
        Union::FetchLocalAddr(_)
    ));
}

#[hbb_common::tokio::test(crate = "hbb_common::tokio")]
async fn signed_switch_uses_the_same_target_and_desktop_scope_on_punch_and_relay() {
    let _lock = ONE_SERVER_AT_A_TIME
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let server = Server::start(&["--logged-in-only"], &[]);
    let (pk, sk) = sign::gen_keypair();
    let mut target = register(&server, false, &pk).await;
    let code = STANDARD.encode(sha256::hash(b"switch UUID").0);
    let verifier =
        STANDARD.encode(sha256::hash(format!("switch-grant-verifier\0{code}").as_bytes()).0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let post = |timestamp: u64| {
        let signature = sign::sign_detached(
            format!("switch-grant\0{TARGET}\0{verifier}\0{timestamp}").as_bytes(),
            &sk,
        );
        let body = serde_json::json!({"id":TARGET,"timestamp":timestamp.to_string(),"switch_code_verifier":verifier,"signature":STANDARD.encode(signature.to_bytes())});
        let (status, response) = server.http("POST", "/api/switch-grant", None, &body.to_string());
        assert_eq!(status, 200);
        audit_json(&response)
    };
    assert_eq!(post(now - 120)["accepted"], false);
    assert_eq!(post(now)["accepted"], true);
    let mut controller = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    let request = PunchHoleRequest {
        switch_code: code.clone(),
        ..punch(&server, "")
    };
    let mut legacy = connect_legacy(&server).await;
    send(&mut legacy, Union::PunchHoleRequest(request.clone())).await;
    assert!(
        matches!(recv(&mut legacy).await,Union::PunchHoleResponse(r) if !r.other_failure.is_empty())
    );
    send(
        &mut controller,
        Union::PunchHoleRequest(PunchHoleRequest {
            conn_type: ConnType::TERMINAL.into(),
            ..request.clone()
        }),
    )
    .await;
    assert!(
        matches!(recv(&mut controller).await,Union::PunchHoleResponse(r) if !r.other_failure.is_empty())
    );
    send(&mut controller, Union::PunchHoleRequest(request)).await;
    assert!(matches!(recv(&mut target).await, Union::FetchLocalAddr(_)));
    let relay = RequestRelay {
        id: TARGET.into(),
        switch_code: code,
        uuid: uuid::Uuid::new_v4().to_string(),
        ..Default::default()
    };
    for denied in [
        RequestRelay {
            id: "different-peer".into(),
            ..relay.clone()
        },
        RequestRelay {
            conn_type: ConnType::FILE_TRANSFER.into(),
            ..relay.clone()
        },
        RequestRelay {
            switch_code: String::new(),
            ..relay.clone()
        },
    ] {
        let mut other = connect_and_exchange_keys(&server.public_key())
            .await
            .unwrap();
        send(&mut other, Union::RequestRelay(denied)).await;
        assert!(
            matches!(recv(&mut other).await,Union::RelayResponse(r) if !r.refuse_reason.is_empty())
        );
    }
    let mut followup = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    send(&mut followup, Union::RequestRelay(relay)).await;
    assert!(
        matches!(recv(&mut target).await,Union::RequestRelay(r) if r.id==TARGET && r.switch_code.is_empty() && r.token.is_empty())
    );
}

type WebSocket = tokio_tungstenite::WebSocketStream<
    tokio_tungstenite::MaybeTlsStream<hbb_common::tokio::net::TcpStream>,
>;
async fn proxy_connection() -> WebSocket {
    proxy_connection_with_port(None).await
}

async fn proxy_connection_with_port(port: Option<u16>) -> WebSocket {
    use tungstenite::client::IntoClientRequest;
    let mut request = format!("ws://127.0.0.1:{}", RENDEZVOUS_PORT + 2)
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert("X-Real-IP", "2001:db8::1234".parse().unwrap());
    request
        .headers_mut()
        .insert("X-Forwarded-Proto", "https".parse().unwrap());
    if let Some(port) = port {
        request
            .headers_mut()
            .insert("X-Real-Port", port.to_string().parse().unwrap());
    }
    tokio_tungstenite::connect_async(request).await.unwrap().0
}

async fn ws_send(ws: &mut WebSocket, union: Union) {
    use hbb_common::futures_util::SinkExt;
    let bytes = RendezvousMessage {
        union: Some(union),
        ..Default::default()
    }
    .write_to_bytes()
    .unwrap();
    ws.send(tungstenite::Message::Binary(bytes)).await.unwrap();
}

async fn ws_recv(ws: &mut WebSocket) -> Union {
    use hbb_common::futures_util::StreamExt;
    let msg = timeout(2000, ws.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
        .into_data();
    RendezvousMessage::parse_from_bytes(&msg)
        .unwrap()
        .union
        .unwrap()
}

#[hbb_common::tokio::test(crate = "hbb_common::tokio")]
async fn proxy_sessions_sharing_a_return_address_keep_their_own_controller_stream() {
    let _lock = ONE_SERVER_AT_A_TIME
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    for (proxy_ip, trusted) in [("192.0.2.20", false), ("127.0.0.1", true)] {
        let server = Server::start(&[], &[("HBBS_TRUSTED_WSS_PROXY", proxy_ip)]);
        let mut peer = register(&server, true, &sign::gen_keypair().0).await;
        let mut first = proxy_connection().await;
        let mut second = proxy_connection().await;
        let (offer1, _) = endpoint("offer", "AA");
        let (offer2, key2) = endpoint("offer", "BB");
        ws_send(&mut first, Union::PunchHoleRequest(punch(&server, &offer1))).await;
        if !trusted {
            assert!(
                matches!(ws_recv(&mut first).await, Union::PunchHoleResponse(r) if r.other_failure.contains("source port"))
            );
            assert_no_peer_signaling(&mut peer).await;
            continue;
        }
        let Union::PunchHole(one) = recv(&mut peer).await else {
            panic!("expected punch")
        };
        ws_send(
            &mut second,
            Union::PunchHoleRequest(punch(&server, &offer2)),
        )
        .await;
        let Union::PunchHole(two) = recv(&mut peer).await else {
            panic!("expected second offer")
        };
        assert_eq!(one.socket_addr, two.socket_addr);
        assert_eq!(
            hbb_common::AddrMangle::decode(&one.socket_addr),
            "[2001:db8::1234]:0".parse().unwrap()
        );
        assert_ne!(one.webrtc_signaling_ticket, two.webrtc_signaling_ticket);
        let mut trickle = connect_and_exchange_keys(&server.public_key())
            .await
            .unwrap();
        let back = IceCandidate {
            socket_addr: two.socket_addr,
            webrtc_signaling_ticket: two.webrtc_signaling_ticket,
            ..ice(&key2, 4)
        };
        send(&mut trickle, Union::IceCandidate(back)).await;
        assert!(matches!(ws_recv(&mut second).await,Union::IceCandidate(c) if c.session_key==key2));
        use hbb_common::futures_util::StreamExt;
        assert!(timeout(100, first.next()).await.is_err());
    }
}

async fn connect_legacy(server: &Server) -> Stream {
    let mut legacy =
        socket_client::connect_tcp(format!("127.0.0.1:{RENDEZVOUS_PORT}"), CONNECT_TIMEOUT)
            .await
            .unwrap();
    let Union::KeyExchange(kx) = recv(&mut legacy).await else {
        panic!("expected server key exchange")
    };
    let trust =
        sign::PublicKey::from_slice(&STANDARD.decode(server.public_key()).unwrap()).unwrap();
    let public: [u8; 32] = sign::verify(&kx.keys[0], &trust)
        .unwrap()
        .try_into()
        .unwrap();
    let (pk, sealed, symmetric) = create_symmetric_key_msg(public);
    send(
        &mut legacy,
        Union::KeyExchange(KeyExchange {
            keys: vec![pk, sealed],
            version: 0,
            ..Default::default()
        }),
    )
    .await;
    legacy.set_key(symmetric);
    legacy
}

#[hbb_common::tokio::test(crate = "hbb_common::tokio")]
async fn legacy_key_exchange_and_online_bitmaps_remain_compatible() {
    let _lock = ONE_SERVER_AT_A_TIME
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let server = Server::start(&[], &[]);
    let mut peer = register(&server, true, &sign::gen_keypair().0).await;
    let mut legacy_controller = connect_legacy(&server).await;
    let offer = punch(&server, &endpoint("offer", "01").0);
    send(
        &mut legacy_controller,
        Union::PunchHoleRequest(offer.clone()),
    )
    .await;
    assert!(matches!(recv(&mut peer).await, Union::FetchLocalAddr(_)));

    let mut legacy = connect_legacy(&server).await;
    send(
        &mut legacy,
        Union::RegisterPk(RegisterPk {
            id: "legacy123".into(),
            uuid: Bytes::from_static(b"legacy-machine"),
            pk: sign::gen_keypair().0 .0.to_vec().into(),
            supports_webrtc_signaling_ticket: true,
            ..Default::default()
        }),
    )
    .await;
    assert!(
        matches!(recv(&mut legacy).await,Union::RegisterPkResponse(r) if r.result.enum_value()==Ok(register_pk_response::Result::OK))
    );
    let mut modern = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    send(
        &mut modern,
        Union::PunchHoleRequest(PunchHoleRequest {
            id: "legacy123".into(),
            ..offer
        }),
    )
    .await;
    assert!(matches!(recv(&mut legacy).await, Union::FetchLocalAddr(_)));
    let query = OnlineRequest {
        peers: vec![TARGET.into(), "missing".into(), TARGET.into()],
        ..Default::default()
    };
    send(&mut legacy, Union::OnlineRequest(query.clone())).await;
    assert!(
        matches!(recv(&mut legacy).await,Union::OnlineResponse(r) if r.states.as_ref()==[0xa0])
    );
    let mut ws = proxy_connection().await;
    ws_send(&mut ws, Union::OnlineRequest(query)).await;
    assert!(
        matches!(ws_recv(&mut ws).await,Union::OnlineResponse(r) if r.states.as_ref()==[0xa0,0,0,0])
    );
}

#[hbb_common::tokio::test(crate = "hbb_common::tokio")]
async fn server_relay_policy_discards_direct_offers() {
    let _lock = ONE_SERVER_AT_A_TIME
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let server = Server::start(&[], &[("ALWAYS_USE_RELAY", "Y")]);
    let mut peer = register(&server, true, &sign::gen_keypair().0).await;
    let mut controller = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    send(
        &mut controller,
        Union::PunchHoleRequest(punch(&server, &endpoint("offer", "EE").0)),
    )
    .await;
    assert!(
        matches!(recv(&mut peer).await,Union::PunchHole(p) if p.force_relay && p.webrtc_signaling_ticket.is_empty() && p.webrtc_sdp_offer.is_empty())
    );
}

#[hbb_common::tokio::test(crate = "hbb_common::tokio")]
async fn classic_proxy_requires_the_origin_port_even_after_a_disconnect() {
    use hbb_common::futures_util::StreamExt;
    let _lock = ONE_SERVER_AT_A_TIME
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let server = Server::start(&[], &[("HBBS_TRUSTED_WSS_PROXY", "127.0.0.1")]);
    let mut peer = register(&server, false, &sign::gen_keypair().0).await;
    let mut first = proxy_connection().await;
    ws_send(
        &mut first,
        Union::PunchHoleRequest(punch(&server, &endpoint("offer", "01").0)),
    )
    .await;
    assert!(
        matches!(ws_recv(&mut first).await,Union::PunchHoleResponse(r) if r.other_failure.contains("X-Real-Port"))
    );
    drop(first);

    let mut next = proxy_connection().await;
    ws_send(&mut next, Union::PunchHoleRequest(punch(&server, ""))).await;
    assert!(
        matches!(ws_recv(&mut next).await,Union::PunchHoleResponse(r) if r.other_failure.contains("X-Real-Port"))
    );
    let old_addr: Bytes =
        hbb_common::AddrMangle::encode("[2001:db8::1234]:0".parse().unwrap()).into();
    for late in [
        Union::PunchHoleSent(PunchHoleSent {
            id: TARGET.into(),
            socket_addr: old_addr.clone(),
            ..Default::default()
        }),
        Union::LocalAddr(LocalAddr {
            id: TARGET.into(),
            socket_addr: old_addr.clone(),
            ..Default::default()
        }),
        Union::RelayResponse(RelayResponse {
            socket_addr: old_addr,
            ..Default::default()
        }),
    ] {
        let mut reply = connect_and_exchange_keys(&server.public_key())
            .await
            .unwrap();
        send(&mut reply, late).await;
    }
    assert!(timeout(200, next.next()).await.is_err());
    ws_send(
        &mut next,
        Union::RequestRelay(RequestRelay {
            id: TARGET.into(),
            ..Default::default()
        }),
    )
    .await;
    assert!(
        matches!(ws_recv(&mut next).await,Union::RelayResponse(r) if r.refuse_reason.contains("X-Real-Port"))
    );
    assert_no_peer_signaling(&mut peer).await;

    let mut sourced = proxy_connection_with_port(Some(21766)).await;
    ws_send(&mut sourced, Union::PunchHoleRequest(punch(&server, ""))).await;
    let Union::PunchHole(ph) = recv(&mut peer).await else {
        panic!("expected classic punch with source port")
    };
    assert_eq!(
        hbb_common::AddrMangle::decode(&ph.socket_addr),
        "[2001:db8::1234]:21766".parse().unwrap()
    );
    let mut reply = connect_and_exchange_keys(&server.public_key())
        .await
        .unwrap();
    send(
        &mut reply,
        Union::PunchHoleSent(PunchHoleSent {
            id: TARGET.into(),
            socket_addr: ph.socket_addr,
            ..Default::default()
        }),
    )
    .await;
    assert!(
        matches!(ws_recv(&mut sourced).await,Union::PunchHoleResponse(r) if !r.socket_addr.is_empty())
    );
}
