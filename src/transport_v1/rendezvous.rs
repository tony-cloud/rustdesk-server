use super::RendezvousServer;
use crate::transport_v1::{
    admission, tls, HbbsConfig, ADMISSION_LIFETIME_SECS, MAX_FRAME_BYTES, PEER_QUIC,
    PEER_QUIC_RECOVERY, QUIC_LEG_MASK, VERSION, WSS_ALPN,
};
use hbb_common::{
    anyhow::{anyhow, ensure, Context},
    futures_util::{SinkExt, StreamExt},
    log,
    protobuf::{rt::WireType, CodedInputStream, Message, MessageField},
    rendezvous_proto::{
        rendezvous_message::Union, transport_negotiation::Payload, ConnType, IdPk, RegisterPk,
        RegisterPkResponse, RendezvousMessage, RequestRelay, TransportAdmission,
        TransportAdmissionClaims, TransportCapabilities, TransportCommit, TransportGrant,
        TransportHostInvitation, TransportLegKind, TransportNegotiation, TransportOffer,
        TransportPrepare, TransportRegistrationChallenge, TransportRegistrationClaims,
        TransportRelayEndpoint, TransportResult, TransportRole, TransportStatus,
    },
    sodiumoxide::{
        crypto::{hash::sha256, sign},
        randombytes::randombytes_into,
    },
    tokio::{
        self,
        net::{TcpListener, TcpStream},
        sync::mpsc,
        task::JoinSet,
        time::{interval_at, timeout, timeout_at, Instant, MissedTickBehavior},
    },
    try_into_v4, AddrMangle, ResultType,
};
use std::{
    collections::HashMap,
    fs::File,
    io::Read,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio_rustls::{server::TlsStream, TlsAcceptor};
use tokio_tungstenite::{accept_hdr_async_with_config, WebSocketStream};
use tungstenite::{
    handshake::server::{Request, Response},
    http::StatusCode,
    protocol::WebSocketConfig,
    Message as Frame,
};

const CONTROL_PATH: &str = "/ws/transport-v1";
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
const PING_INTERVAL: Duration = Duration::from_secs(20);
const MAX_UNPROVEN: usize = 128;
const MAX_PER_IP: usize = 8;
const MAX_PENDING: usize = 1_024;
const HOST_QUEUE: usize = 8;
const RELAY_QUIC: u64 = 1;
const KNOWN_WIRES: u32 = 0b11;
const WIRE_UDP: u32 = 2;
const SERVICE_PURPOSE_SCOPED_RECOVERY: u64 = 0x08;
const SERVICE_FEATURES: u64 = 0x07 | SERVICE_PURPOSE_SCOPED_RECOVERY;
const HOST_QUIC_FILES_RECOVERY: u64 = PEER_QUIC | 0x20;
type Id = [u8; 16];
type Socket = WebSocketStream<TlsStream<TcpStream>>;
type Failure = (TransportStatus, &'static str);
const REFUSED: Failure = (
    TransportStatus::TRANSPORT_STATUS_REFUSED,
    "Authorization refused",
);
const UNREACHABLE: Failure = (
    TransportStatus::TRANSPORT_STATUS_UNREACHABLE,
    "Host registration unavailable",
);
const UNSUPPORTED: Failure = (
    TransportStatus::TRANSPORT_STATUS_UNSUPPORTED,
    "Transport policy does not permit QUIC",
);
const CONFLICT: Failure = (
    TransportStatus::TRANSPORT_STATUS_CONFLICT,
    "Invalid attempt or pairing",
);
const EXPIRED: Failure = (
    TransportStatus::TRANSPORT_STATUS_EXPIRED,
    "Authorization expired",
);
const ACCEPTED: Failure = (TransportStatus::TRANSPORT_STATUS_ACCEPTED, "");

pub(super) struct Listener {
    listener: TcpListener,
    acceptor: TlsAcceptor,
    state: Arc<Control>,
}

struct Control {
    config: HbbsConfig,
    enrollment_generation: Id,
    endpoint: TransportRelayEndpoint,
    secret_key: sign::SecretKey,
    licence: String,
    registry: Mutex<Registry>,
}

#[derive(Default)]
struct Registry {
    unproven: usize,
    viewers: usize,
    by_ip: HashMap<IpAddr, usize>,
    hosts: HashMap<String, Registration>,
    pending: HashMap<Id, Pending>,
}

struct Registration {
    enrolled_key: sign::PublicKey,
    enrollment_generation: Id,
    generation: Id,
    capability_bytes: hbb_common::bytes::Bytes,
    writer: mpsc::Sender<RendezvousMessage>,
}

struct Pending {
    host_generation: Id,
    host: String,
    purpose: ConnType,
    token: String,
    expires: u64,
    deadline: Instant,
    invitation: RendezvousMessage,
}

#[derive(Clone, Copy)]
struct Attempt {
    id: Id,
    pairing: Id,
}

struct Slot {
    state: Arc<Control>,
    ip: IpAddr,
    owner: Id,
    viewer: bool,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut registry = self.state.registry.lock().unwrap();
        if let Some(count) = registry.by_ip.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                registry.by_ip.remove(&self.ip);
            }
        }
        if self.viewer {
            registry.viewers -= 1;
            registry.pending.remove(&self.owner);
        } else {
            registry.unproven -= 1;
        }
    }
}

struct ProvenHost {
    state: Arc<Control>,
    host: String,
    owner: Id,
}

impl Drop for ProvenHost {
    fn drop(&mut self) {
        let mut registry = self.state.registry.lock().unwrap();
        if registry
            .hosts
            .get(&self.host)
            .is_some_and(|host| host.generation == self.owner)
        {
            registry.hosts.remove(&self.host);
            registry.invalidate(self.owner);
        }
    }
}

impl Registry {
    fn invalidate(&mut self, host_generation: Id) {
        self.pending
            .retain(|_, pending| pending.host_generation != host_generation);
    }
}

pub(super) fn existing_issuer(
    key: &str,
    key_file: &Path,
) -> ResultType<(String, Option<sign::SecretKey>)> {
    let mut saved = String::new();
    let encoded = if matches!(key, "" | "-" | "_") {
        File::open(key_file)
            .context("Transport V1 requires a pre-existing hbbs signing key")?
            .take(4097)
            .read_to_string(&mut saved)
            .context("Could not read the hbbs signing key")?;
        ensure!(saved.len() <= 4096, "Invalid hbbs signing key");
        saved.trim()
    } else {
        key
    };
    let signing_key = base64::decode(encoded)
        .ok()
        .and_then(|bytes| sign::SecretKey::from_slice(&bytes))
        .context("Invalid hbbs signing key")?;
    let seed = sign::Seed::from_slice(&signing_key.0[..sign::SEEDBYTES])
        .context("Invalid hbbs signing key")?;
    let (public, validated) = sign::keypair_from_seed(&seed);
    ensure!(validated == signing_key, "Inconsistent hbbs signing key");
    let licence = if key.is_empty() {
        String::new()
    } else {
        base64::encode(&public.0)
    };
    Ok((licence, Some(signing_key)))
}

impl Listener {
    pub(super) async fn from_profile(
        config: Option<HbbsConfig>,
        server: &RendezvousServer,
        licence: &str,
    ) -> ResultType<Option<Self>> {
        let Some(config) = config else {
            return Ok(None);
        };
        let key = server
            .inner
            .sk
            .as_ref()
            .context("Transport V1 requires an hbbs signing key")?;
        Ok(Some(
            Self::bind(config, key.clone(), licence.to_owned()).await?,
        ))
    }

    async fn bind(
        config: HbbsConfig,
        secret_key: sign::SecretKey,
        licence: String,
    ) -> ResultType<Self> {
        let acceptor = tls::server_config(
            &config.tls_cert_chain_pem,
            &config.tls_private_key_pem,
            WSS_ALPN,
        )
        .context("Invalid HBBS Transport V1 TLS configuration")?;
        let endpoint = TransportRelayEndpoint {
            authority_id: config.relay.authority_id.clone(),
            tls_name: config.relay.tls_name.clone(),
            address: config.relay.address.to_string(),
            leg_features: RELAY_QUIC,
            ..Default::default()
        };
        let listener = TcpListener::bind(config.listen)
            .await
            .context("Could not bind HBBS Transport V1 listener")?;
        log::info!(
            "Listening for Transport V1 control on {}",
            listener.local_addr()?
        );
        Ok(Self {
            listener,
            acceptor: TlsAcceptor::from(Arc::new(acceptor)),
            state: Arc::new(Control {
                config,
                enrollment_generation: random_id(),
                endpoint,
                secret_key,
                licence,
                registry: Default::default(),
            }),
        })
    }

    pub(super) async fn run_optional(listener: Option<Self>) -> ResultType<()> {
        match listener {
            Some(listener) => listener.run().await,
            None => std::future::pending().await,
        }
    }

    async fn run(self) -> ResultType<()> {
        let mut connections = JoinSet::new();
        let max_connections = self.state.config.host_keys.len() + MAX_PENDING + MAX_UNPROVEN;
        loop {
            tokio::select! {
                accepted = self.listener.accept(), if connections.len() < max_connections => {
                    let (socket, address) = accepted.context("HBBS Transport V1 accept failed")?;
                    let origin = try_into_v4(address);
                    let Some(slot) = self.state.reserve(origin.ip()) else {
                        continue;
                    };
                    let acceptor = self.acceptor.clone();
                    connections.spawn(async move {
                        if serve(socket, origin, acceptor, slot).await.is_err() {
                            log::trace!("Transport V1 control connection closed after an error");
                        }
                    });
                }
                completed = connections.join_next(), if !connections.is_empty() => {
                    if let Some(result) = completed {
                        result.context("HBBS Transport V1 connection task failed")?;
                    }
                }
            }
        }
    }
}

impl Control {
    fn reserve(self: &Arc<Self>, ip: IpAddr) -> Option<Slot> {
        let mut registry = self.registry.lock().unwrap();
        if registry.unproven >= MAX_UNPROVEN
            || registry.by_ip.get(&ip).copied().unwrap_or(0) >= MAX_PER_IP
        {
            return None;
        }
        registry.unproven += 1;
        *registry.by_ip.entry(ip).or_default() += 1;
        Some(Slot {
            state: self.clone(),
            ip,
            owner: random_id(),
            viewer: false,
        })
    }

    async fn authorize(target: &str, token: &str) -> Result<bool, Failure> {
        let required = logged_in_only();
        if required
            && (token.is_empty()
                || !RendezvousServer::request_login_token(target, token)
                    .await
                    .is_ok_and(|response| response.status().is_success()))
        {
            return Err(REFUSED);
        }
        Ok(required)
    }

    async fn prepare(
        &self,
        slot: &mut Slot,
        attempt_id: Id,
        prepare: TransportPrepare,
        origin: SocketAddr,
    ) -> Result<(Attempt, Instant, TransportGrant), Failure> {
        let purpose = supported_purpose(prepare.purpose.enum_value().ok()).ok_or(UNSUPPORTED)?;
        let viewer = prepare
            .viewer
            .as_ref()
            .filter(|caps| allows(caps, purpose))
            .ok_or(UNSUPPORTED)?;
        let viewer_features = viewer.peer_features;
        let required_peer_features = prepare.required_peer_features;
        if prepare.required_leg_features != RELAY_QUIC
            || required_peer_features & !viewer_features != 0
        {
            return Err(UNSUPPORTED);
        }
        if !self.licence.is_empty() && prepare.licence_key != self.licence {
            return Err(REFUSED);
        }
        let TransportPrepare { target, token, .. } = prepare;
        if target.is_empty()
            || target.len() > 256
            || target != target.trim()
            || target.chars().any(char::is_control)
        {
            return Err(REFUSED);
        }
        let policy = Self::authorize(&target, &token).await?;

        let mut registry = self.registry.lock().unwrap();
        if policy != logged_in_only() {
            return Err(REFUSED);
        }
        if registry.viewers >= MAX_PENDING {
            return Err((
                TransportStatus::TRANSPORT_STATUS_UNREACHABLE,
                "Control admission at capacity",
            ));
        }
        let host = registry
            .hosts
            .get(&target)
            .filter(|host| {
                host.enrollment_generation == self.enrollment_generation && !host.writer.is_closed()
            })
            .ok_or(UNREACHABLE)?;
        let mut caps = effective_host_capabilities(&host.capability_bytes, purpose)?;
        let negotiated = viewer_features & caps.peer_features;
        if required_peer_features & !negotiated != 0 {
            return Err(UNSUPPORTED);
        }
        let negotiated_peer_features = (negotiated == PEER_QUIC_RECOVERY).then_some(negotiated);
        if viewer_features == PEER_QUIC {
            caps.peer_features = PEER_QUIC;
        }

        let now = unix_time().map_err(|_| REFUSED)?;
        let expires = now.checked_add(ADMISSION_LIFETIME_SECS).ok_or(REFUSED)?;
        let deadline = Instant::now() + Duration::from_secs(ADMISSION_LIFETIME_SECS);
        let attempt = Attempt {
            id: attempt_id,
            pairing: random_id(),
        };
        let viewer_ticket = self
            .ticket(
                &target,
                purpose,
                attempt,
                TransportRole::TRANSPORT_ROLE_VIEWER,
                now,
                expires,
                negotiated_peer_features,
            )
            .map_err(|_| REFUSED)?;
        let host_ticket = self
            .ticket(
                &target,
                purpose,
                attempt,
                TransportRole::TRANSPORT_ROLE_HOST,
                now,
                expires,
                negotiated_peer_features,
            )
            .map_err(|_| REFUSED)?;
        let id_pk = IdPk {
            id: target.clone(),
            pk: host.enrolled_key.0.to_vec().into(),
            ..Default::default()
        }
        .write_to_bytes()
        .map_err(|_| REFUSED)?;
        let grant = TransportGrant {
            pairing_id: attempt.pairing.to_vec().into(),
            relay: MessageField::some(self.endpoint.clone()),
            host: MessageField::some(caps),
            signed_host_id_pk: sign::sign(&id_pk, &self.secret_key).into(),
            viewer_ticket: MessageField::some(viewer_ticket),
            expires,
            ..Default::default()
        };
        let invitation = RequestRelay {
            id: target.clone(),
            socket_addr: AddrMangle::encode(origin).into(),
            secure: true,
            conn_type: purpose.into(),
            transport_invitation: MessageField::some(TransportHostInvitation {
                attempt_id: attempt.id.to_vec().into(),
                pairing_id: attempt.pairing.to_vec().into(),
                relay: MessageField::some(self.endpoint.clone()),
                host_ticket: MessageField::some(host_ticket),
                purpose: purpose.into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut message = RendezvousMessage::new();
        message.set_request_relay(invitation);
        let pending = Pending {
            host_generation: host.generation,
            host: target,
            purpose,
            token,
            expires,
            deadline,
            invitation: message,
        };
        registry.pending.insert(slot.owner, pending);
        registry.unproven -= 1;
        registry.viewers += 1;
        slot.viewer = true;
        Ok((attempt, deadline, grant))
    }

    fn ticket(
        &self,
        host: &str,
        purpose: ConnType,
        attempt: Attempt,
        role: TransportRole,
        issued_at: u64,
        expires: u64,
        negotiated_peer_features: Option<u64>,
    ) -> ResultType<TransportAdmission> {
        admission::sign_admission(
            &TransportAdmissionClaims {
                version: VERSION,
                issuer: self.config.authority_id.clone(),
                relay_audience: self.endpoint.authority_id.clone(),
                pairing_id: attempt.pairing.to_vec().into(),
                attempt_id: attempt.id.to_vec().into(),
                role: role.into(),
                target: host.to_owned(),
                purpose: purpose.into(),
                allowed_leg_mask: QUIC_LEG_MASK,
                issued_at,
                expires,
                nonce: random_id().to_vec().into(),
                negotiated_peer_features,
                ..Default::default()
            },
            &self.secret_key,
        )
    }

    async fn commit(&self, owner: Id) -> Result<(), Failure> {
        let pending = self
            .registry
            .lock()
            .unwrap()
            .pending
            .remove(&owner)
            .ok_or(UNREACHABLE)?;
        let Pending {
            host_generation,
            host,
            purpose,
            token,
            expires,
            deadline,
            invitation,
        } = pending;
        let policy = timeout_at(deadline, Self::authorize(&host, &token))
            .await
            .map_err(|_| EXPIRED)??;
        drop(token);

        let registry = self.registry.lock().unwrap();
        if Instant::now() >= deadline || unix_time().map_err(|_| REFUSED)? >= expires {
            return Err(EXPIRED);
        }
        if policy != logged_in_only() {
            return Err(REFUSED);
        }
        let registration = registry
            .hosts
            .get(&host)
            .filter(|entry| {
                entry.enrollment_generation == self.enrollment_generation
                    && entry.generation == host_generation
                    && !entry.writer.is_closed()
            })
            .ok_or(UNREACHABLE)?;
        if effective_host_capabilities(&registration.capability_bytes, purpose).is_err() {
            return Err(UNSUPPORTED);
        }
        // Queue insertion commits the invitation. Host replacement invalidates pending grants.
        registration
            .writer
            .try_send(invitation)
            .map_err(|_| UNREACHABLE)
    }
}

async fn upgrade(stream: TcpStream, acceptor: TlsAcceptor) -> ResultType<Socket> {
    let stream = acceptor.accept(stream).await?;
    let callback = |request: &Request, response: Response| {
        if request
            .uri()
            .path_and_query()
            .is_some_and(|path| path.as_str() == CONTROL_PATH)
        {
            Ok(response)
        } else {
            let mut error = tungstenite::http::Response::new(None);
            *error.status_mut() = StatusCode::NOT_FOUND;
            Err(error)
        }
    };
    let config = WebSocketConfig {
        write_buffer_size: 0,
        max_write_buffer_size: MAX_FRAME_BYTES * 2,
        max_message_size: Some(MAX_FRAME_BYTES),
        max_frame_size: Some(MAX_FRAME_BYTES),
        ..Default::default()
    };
    Ok(accept_hdr_async_with_config(stream, callback, Some(config)).await?)
}

async fn serve(
    stream: TcpStream,
    origin: SocketAddr,
    acceptor: TlsAcceptor,
    slot: Slot,
) -> ResultType<()> {
    let mut socket = timeout(HANDSHAKE_TIMEOUT, upgrade(stream, acceptor)).await??;
    let deadline = Instant::now() + AUTH_TIMEOUT;
    let first = timeout_at(deadline, read_control(&mut socket)).await??;
    let Some(Union::TransportNegotiation(discover)) = first.union else {
        return Err(anyhow!("Discover must be the first control message"));
    };
    let discover_id = attempt_id(&discover)?;
    ensure!(
        matches!(discover.payload, Some(Payload::Discover(_))),
        "Expected Discover"
    );
    send_control(
        &mut socket,
        negotiation(
            discover_id,
            Payload::Offer(TransportOffer {
                endpoints: vec![slot.state.endpoint.clone()],
                service_features: SERVICE_FEATURES,
                ..Default::default()
            }),
        ),
    )
    .await?;

    let request = timeout_at(deadline, read_control(&mut socket)).await??;
    match request.union {
        Some(Union::RegisterPk(register)) => serve_host(socket, slot, register, deadline).await,
        Some(Union::TransportNegotiation(prepare)) => {
            let attempt = attempt_id(&prepare)?;
            let Some(Payload::Prepare(prepare)) = prepare.payload else {
                return Err(anyhow!("Expected Prepare"));
            };
            serve_viewer(socket, slot, origin, attempt, prepare, deadline).await
        }
        _ => Err(anyhow!("Expected host registration or viewer admission")),
    }
}

async fn serve_host(
    mut socket: Socket,
    slot: Slot,
    register: RegisterPk,
    deadline: Instant,
) -> ResultType<()> {
    let control = slot.state.clone();
    let host = register.id;
    let pin = control
        .config
        .host_keys
        .get(&host)
        .context("Host not enrolled")?;
    ensure!(
        pin.0.as_slice() == &register.pk[..],
        "Enrolled host key mismatch"
    );
    let caps = TransportCapabilities::parse_from_bytes(&register.transport_capabilities)?;
    ensure!(
        valid_host_capabilities(&caps),
        "Unsupported host capabilities"
    );
    let challenge_id = random_id();
    let expires = unix_time()?
        .checked_add(AUTH_TIMEOUT.as_secs())
        .context("Invalid registration clock")?;
    let claims = TransportRegistrationClaims {
        challenge_id: challenge_id.to_vec().into(),
        nonce: random_id().to_vec().into(),
        claimed_capabilities_digest: sha256::hash(&register.transport_capabilities)
            .0
            .to_vec()
            .into(),
        expires,
        authority: control.config.authority_id.clone(),
        host_id: host.clone(),
        ..Default::default()
    }
    .write_to_bytes()?;
    let mut challenge = RendezvousMessage::new();
    challenge.set_register_pk_response(RegisterPkResponse {
        transport_challenge: MessageField::some(TransportRegistrationChallenge {
            claims: claims.clone().into(),
            ..Default::default()
        }),
        ..Default::default()
    });
    send_control(&mut socket, challenge).await?;

    let proof = timeout_at(deadline, read_control(&mut socket)).await??;
    let Some(Union::TransportNegotiation(proof)) = proof.union else {
        return Err(anyhow!("Expected HostProof"));
    };
    ensure!(
        attempt_id(&proof)? == challenge_id && unix_time()? < expires,
        "Stale registration proof"
    );
    let Some(Payload::HostProof(proof)) = proof.payload else {
        return Err(anyhow!("Expected HostProof"));
    };
    if admission::verify_host_proof(&claims, &proof.signature, pin).is_err() {
        send_control(&mut socket, outcome(challenge_id, REFUSED)).await?;
        return Err(anyhow!("Invalid host proof"));
    }

    let (writer, mut outgoing) = mpsc::channel(HOST_QUEUE);
    timeout_at(
        deadline,
        send_control(&mut socket, outcome(challenge_id, ACCEPTED)),
    )
    .await??;
    let registration = Registration {
        enrolled_key: *pin,
        enrollment_generation: control.enrollment_generation,
        generation: slot.owner,
        capability_bytes: register.transport_capabilities,
        writer,
    };
    {
        let mut registry = control.registry.lock().unwrap();
        if let Some(old) = registry.hosts.insert(host.clone(), registration) {
            registry.invalidate(old.generation);
        }
    }
    let _proven = ProvenHost {
        state: control,
        host,
        owner: slot.owner,
    };
    drop(slot);
    let mut keepalive = interval_at(Instant::now() + PING_INTERVAL, PING_INTERVAL);
    keepalive.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut received = true;
    loop {
        tokio::select! {
            frame = socket.next() => {
                match frame.transpose()? {
                    Some(Frame::Pong(_)) => received = true,
                    Some(Frame::Ping(_)) => {
                        received = true;
                        timeout(HANDSHAKE_TIMEOUT, socket.flush()).await??;
                    }
                    Some(Frame::Close(_)) | None => {
                        timeout(HANDSHAKE_TIMEOUT, socket.flush()).await??;
                        break;
                    }
                    _ => return Err(anyhow!("Unexpected message on a proven host registration")),
                }
            }
            message = outgoing.recv() => {
                let Some(message) = message else { break };
                send_control(&mut socket, message).await?;
            }
            _ = keepalive.tick() => {
                if !received { break; }
                received = false;
                timeout(HANDSHAKE_TIMEOUT, socket.send(Frame::Ping(Vec::new()))).await??;
            }
        }
    }
    Ok(())
}

async fn serve_viewer(
    mut socket: Socket,
    mut slot: Slot,
    origin: SocketAddr,
    attempt_id: Id,
    request: TransportPrepare,
    deadline: Instant,
) -> ResultType<()> {
    let control = slot.state.clone();
    let (attempt, deadline, grant) = match timeout_at(
        deadline,
        control.prepare(&mut slot, attempt_id, request, origin),
    )
    .await?
    {
        Ok(prepared) => prepared,
        Err(failure) => return send_control(&mut socket, outcome(attempt_id, failure)).await,
    };
    send_control(&mut socket, negotiation(attempt.id, Payload::Grant(grant))).await?;
    let mut result = None;
    while let Ok(frame) = timeout_at(deadline, read_control(&mut socket)).await {
        let Some(Union::TransportNegotiation(commit)) = frame?.union else {
            return Err(anyhow!("Expected Commit"));
        };
        let matches_attempt = attempt.id == self::attempt_id(&commit)?;
        let Some(Payload::Commit(TransportCommit {
            pairing_id,
            selected_leg,
            ..
        })) = commit.payload
        else {
            return Err(anyhow!("Expected Commit"));
        };
        if !matches_attempt
            || pairing_id.as_ref() != attempt.pairing
            || selected_leg.enum_value() != Ok(TransportLegKind::TRANSPORT_LEG_KIND_QUIC)
        {
            send_control(&mut socket, outcome(attempt.id, CONFLICT)).await?;
            return Ok(());
        }
        let reply = match result {
            Some(reply) => reply,
            None => {
                let reply = control.commit(slot.owner).await.err().unwrap_or(ACCEPTED);
                result = Some(reply);
                reply
            }
        };
        send_control(&mut socket, outcome(attempt.id, reply)).await?;
    }
    Ok(())
}

async fn read_control(socket: &mut Socket) -> ResultType<RendezvousMessage> {
    loop {
        match socket.next().await.transpose()? {
            Some(Frame::Binary(bytes)) => return decode_control(&bytes),
            Some(Frame::Ping(_)) => socket.flush().await?,
            Some(Frame::Pong(_)) => (),
            Some(Frame::Close(_)) => {
                socket.flush().await?;
                return Err(anyhow!("Control connection closed"));
            }
            _ => return Err(anyhow!("Expected a binary control frame")),
        }
    }
}

async fn send_control(socket: &mut Socket, message: RendezvousMessage) -> ResultType<()> {
    let bytes = message.write_to_bytes()?;
    ensure!(bytes.len() <= MAX_FRAME_BYTES, "Oversized control message");
    timeout(HANDSHAKE_TIMEOUT, socket.send(Frame::Binary(bytes))).await??;
    Ok(())
}

fn decode_control(bytes: &[u8]) -> ResultType<RendezvousMessage> {
    ensure!(bytes.len() <= MAX_FRAME_BYTES, "Oversized control message");
    let mut wire = CodedInputStream::from_bytes(bytes);
    let tag = wire.read_raw_tag_or_eof()?;
    ensure!(matches!(tag, Some(122 | 242)), "Unexpected control message");
    let body = wire.read_bytes()?;
    wire.check_eof()?;
    if tag == Some(122) {
        unique_fields(&body, &[10, 18, 26, 8018])?;
    } else {
        let mut fields = CodedInputStream::from_bytes(&body);
        let mut envelope = 0;
        let mut payload = false;
        while let Some(tag) = fields.read_raw_tag_or_eof()? {
            match tag {
                8 | 18 => {
                    let bit = 1 << (tag >> 3);
                    ensure!(envelope & bit == 0, "Repeated negotiation field");
                    envelope |= bit;
                    skip(&mut fields, tag)?;
                }
                26 | 42 | 58 | 74 => {
                    ensure!(!payload, "Multiple negotiation payloads");
                    payload = true;
                    let bytes = fields.read_bytes()?;
                    let allowed: &[u32] = match tag {
                        26 => &[],                           // Discover
                        42 => &[10, 16, 26, 34, 42, 48, 56], // Prepare
                        58 => &[10, 16],                     // Commit
                        _ => &[10],                          // HostProof
                    };
                    unique_fields(&bytes, allowed)?;
                    if tag == 42 {
                        check_prepare_viewer_peer_features(&bytes)?;
                    }
                }
                _ => return Err(anyhow!("Unexpected negotiation field")),
            }
        }
        ensure!(payload, "Missing negotiation payload");
    }
    let message = RendezvousMessage::parse_from_bytes(bytes)?;
    if let Some(Union::RegisterPk(register)) = &message.union {
        check_peer_features_wire(&mut CodedInputStream::from_bytes(
            &register.transport_capabilities,
        ))?;
    }
    Ok(message)
}

fn check_prepare_viewer_peer_features(prepare: &[u8]) -> ResultType<()> {
    let mut wire = CodedInputStream::from_bytes(prepare);
    wire.push_limit(prepare.len() as u64)?;
    while let Some(tag) = wire.read_raw_tag_or_eof()? {
        if tag == 42 {
            let length = wire.read_raw_varint32()?;
            wire.push_limit(u64::from(length))?;
            return check_peer_features_wire(&mut wire);
        }
        skip(&mut wire, tag)?;
    }
    Ok(())
}

fn check_peer_features_wire(wire: &mut CodedInputStream<'_>) -> ResultType<()> {
    let mut seen = false;
    while let Some(tag) = wire.read_raw_tag_or_eof()? {
        if tag >> 3 == 1 {
            ensure!(
                tag == 8 && !seen,
                "Invalid Transport V1 peer features field"
            );
            seen = true;
        }
        skip(wire, tag)?;
    }
    Ok(())
}

fn unique_fields(bytes: &[u8], allowed: &[u32]) -> ResultType<()> {
    let mut wire = CodedInputStream::from_bytes(bytes);
    let mut seen = 0;
    while let Some(tag) = wire.read_raw_tag_or_eof()? {
        let field = allowed
            .iter()
            .position(|allowed| *allowed == tag)
            .context("Unexpected control field")?;
        let bit = 1 << field;
        ensure!(seen & bit == 0, "Repeated control field");
        seen |= bit;
        skip(&mut wire, tag)?;
    }
    Ok(())
}

fn skip(wire: &mut CodedInputStream<'_>, tag: u32) -> ResultType<()> {
    let kind = WireType::new(tag & 7).context("Invalid protocol wire type")?;
    Ok(wire.skip_field(kind)?)
}

fn valid_capabilities(caps: &TransportCapabilities) -> bool {
    matches!(caps.peer_features, PEER_QUIC | PEER_QUIC_RECOVERY) && valid_capability_fields(caps)
}

fn valid_host_capabilities(caps: &TransportCapabilities) -> bool {
    if caps.peer_features != HOST_QUIC_FILES_RECOVERY {
        return valid_capabilities(caps);
    }
    valid_capability_fields(caps)
        && matches!(caps.purposes.as_slice(), [first, second] if first != second)
}

fn effective_host_capabilities(
    bytes: &[u8],
    purpose: ConnType,
) -> Result<TransportCapabilities, Failure> {
    let mut caps = TransportCapabilities::parse_from_bytes(bytes).map_err(|_| REFUSED)?;
    if caps.peer_features == HOST_QUIC_FILES_RECOVERY {
        if !valid_host_capabilities(&caps) {
            return Err(UNSUPPORTED);
        }
        caps.peer_features = if purpose == ConnType::FILE_TRANSFER {
            PEER_QUIC_RECOVERY
        } else {
            PEER_QUIC
        };
    }
    allows(&caps, purpose).then_some(caps).ok_or(UNSUPPORTED)
}

fn valid_capability_fields(caps: &TransportCapabilities) -> bool {
    caps.special_fields.unknown_fields().iter().next().is_none()
        && caps.preference <= 3
        && caps.allowed_wires & !KNOWN_WIRES == 0
        && caps.allowed_wires & WIRE_UDP != 0
        && caps.profile_id.is_empty()
        && (1..=2).contains(&caps.purposes.len())
        && caps
            .purposes
            .iter()
            .all(|purpose| supported_purpose(purpose.enum_value().ok()).is_some())
}

fn allows(caps: &TransportCapabilities, purpose: ConnType) -> bool {
    valid_capabilities(caps)
        && caps
            .purposes
            .iter()
            .any(|item| item.enum_value() == Ok(purpose))
}

fn supported_purpose(purpose: Option<ConnType>) -> Option<ConnType> {
    purpose.filter(|purpose| matches!(purpose, ConnType::DEFAULT_CONN | ConnType::FILE_TRANSFER))
}

fn logged_in_only() -> bool {
    std::env::var("LOGGED_IN_ONLY").is_ok_and(|value| value.eq_ignore_ascii_case("Y"))
}

fn attempt_id(message: &TransportNegotiation) -> ResultType<Id> {
    ensure!(
        message.version == VERSION,
        "Unsupported negotiation version"
    );
    Ok(message.attempt_id.as_ref().try_into()?)
}

fn outcome(id: Id, (status, reason): Failure) -> RendezvousMessage {
    negotiation(
        id,
        Payload::Result(TransportResult {
            status: status.into(),
            reason: reason.to_owned(),
            ..Default::default()
        }),
    )
}

fn negotiation(id: Id, payload: Payload) -> RendezvousMessage {
    let mut message = RendezvousMessage::new();
    message.set_transport_negotiation(TransportNegotiation {
        version: VERSION,
        attempt_id: id.to_vec().into(),
        payload: Some(payload),
        ..Default::default()
    });
    message
}

fn random_id() -> Id {
    let mut id = [0; 16];
    randombytes_into(&mut id);
    id
}

fn unix_time() -> ResultType<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport_v1::config::RelayEndpoint;
    use hbb_common::rendezvous_proto::{TransportDiscover, TransportHostProof};
    use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
    use std::fs;
    use tokio_rustls::{client::TlsStream, TlsConnector};
    use tungstenite::client::IntoClientRequest;

    const HOST: &str = "host123";
    const LICENCE: &str = "test-licence";
    const PROOF_DOMAIN: &[u8] = b"RustDesk transport host proof v1\0";
    const TEST_TIMEOUT: Duration = Duration::from_secs(2);
    type ClientSocket = WebSocketStream<TlsStream<TcpStream>>;

    struct TestServer {
        address: SocketAddr,
        connector: TlsConnector,
        task: tokio::task::JoinHandle<ResultType<()>>,
        issuer: sign::PublicKey,
        host: sign::PublicKey,
        host_key: sign::SecretKey,
    }

    impl Drop for TestServer {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl TestServer {
        async fn start() -> Self {
            hbb_common::sodiumoxide::init().unwrap();
            let (issuer, issuer_key) = sign::gen_keypair();
            let (host, host_key) = sign::gen_keypair();
            let folder = tempfile::tempdir().unwrap();
            let cert_path = folder.path().join("cert.pem");
            let key_path = folder.path().join("key.pem");
            let identity = rcgen::generate_simple_self_signed(vec!["control.test".into()]).unwrap();
            fs::write(&cert_path, identity.cert.pem()).unwrap();
            fs::write(&key_path, identity.key_pair.serialize_pem()).unwrap();
            let listener = Listener::bind(
                HbbsConfig {
                    listen: "127.0.0.1:0".parse().unwrap(),
                    authority_id: "test-issuer".into(),
                    tls_cert_chain_pem: cert_path,
                    tls_private_key_pem: key_path,
                    host_keys: HashMap::from([(HOST.into(), host)]),
                    relay: RelayEndpoint {
                        authority_id: "test-relay".into(),
                        tls_name: "relay.test".into(),
                        address: "127.0.0.1:4000".parse().unwrap(),
                    },
                },
                issuer_key,
                LICENCE.into(),
            )
            .await
            .unwrap();
            let address = listener.listener.local_addr().unwrap();
            let task = tokio::spawn(listener.run());
            let mut roots = RootCertStore::empty();
            roots.add(identity.cert.der().clone()).unwrap();
            let mut config = ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            config.alpn_protocols = vec![WSS_ALPN.to_vec()];
            let connector = TlsConnector::from(Arc::new(config));
            Self {
                address,
                connector,
                task,
                issuer,
                host,
                host_key,
            }
        }

        async fn connect(&self, path: &str) -> ResultType<(ClientSocket, SocketAddr)> {
            let socket = TcpStream::connect(self.address).await?;
            let source = socket.local_addr()?;
            let tls = self
                .connector
                .connect(ServerName::try_from("control.test")?, socket)
                .await?;
            let mut request = format!("wss://control.test{path}").into_client_request()?;
            request
                .headers_mut()
                .insert("X-Real-IP", "203.0.113.17".parse()?);
            request.headers_mut().insert("X-Real-Port", "4242".parse()?);
            let (ws, _) = tokio_tungstenite::client_async(request, tls).await?;
            Ok((ws, source))
        }

        async fn discover(&self) -> (ClientSocket, SocketAddr, TransportRelayEndpoint) {
            let (mut client, source) = self.connect(CONTROL_PATH).await.unwrap();
            let id = random_id();
            send(
                &mut client,
                negotiation(id, Payload::Discover(TransportDiscover::new())),
            )
            .await;
            let offer = recv(&mut client).await.transport_negotiation().clone();
            assert_eq!(&offer.attempt_id[..], id.as_slice());
            let Some(Payload::Offer(mut offer)) = offer.payload else {
                panic!("expected offer");
            };
            assert_eq!(offer.service_features, 0x0f);
            assert_eq!(offer.endpoints.len(), 1);
            (client, source, offer.endpoints.remove(0))
        }

        async fn register(&self, client: &mut ClientSocket, sign_with: &sign::SecretKey) -> Id {
            self.register_with(client, sign_with, capabilities()).await
        }

        async fn register_with(
            &self,
            client: &mut ClientSocket,
            sign_with: &sign::SecretKey,
            capabilities: TransportCapabilities,
        ) -> Id {
            let register_caps = capabilities.write_to_bytes().unwrap();
            let mut message = RendezvousMessage::new();
            message.set_register_pk(RegisterPk {
                id: HOST.into(),
                pk: self.host.0.to_vec().into(),
                transport_capabilities: register_caps.clone().into(),
                ..Default::default()
            });
            send(client, message).await;
            let reply = recv(client).await;
            let claims = &reply
                .register_pk_response()
                .transport_challenge
                .as_ref()
                .unwrap()
                .claims;
            let decoded = TransportRegistrationClaims::parse_from_bytes(claims).unwrap();
            assert_eq!(decoded.host_id, HOST);
            assert_eq!(decoded.authority, "test-issuer");
            assert_eq!(
                &decoded.claimed_capabilities_digest[..],
                &sha256::hash(&register_caps).0
            );
            let id = decoded.challenge_id.as_ref().try_into().unwrap();
            send(
                client,
                negotiation(
                    id,
                    Payload::HostProof(TransportHostProof {
                        signature: sign::sign_detached(
                            &[PROOF_DOMAIN, claims.as_ref()].concat(),
                            sign_with,
                        )
                        .to_bytes()
                        .to_vec()
                        .into(),
                        ..Default::default()
                    }),
                ),
            )
            .await;
            id
        }
    }

    fn capabilities() -> TransportCapabilities {
        TransportCapabilities {
            peer_features: PEER_QUIC,
            allowed_wires: WIRE_UDP,
            purposes: vec![
                ConnType::DEFAULT_CONN.into(),
                ConnType::FILE_TRANSFER.into(),
            ],
            ..Default::default()
        }
    }

    fn prepare(id: Id, purpose: ConnType, licence: &str) -> RendezvousMessage {
        prepare_with(id, purpose, licence, capabilities(), PEER_QUIC, RELAY_QUIC)
    }

    fn prepare_with(
        id: Id,
        purpose: ConnType,
        licence: &str,
        viewer: TransportCapabilities,
        required_peer_features: u64,
        required_leg_features: u64,
    ) -> RendezvousMessage {
        negotiation(
            id,
            Payload::Prepare(TransportPrepare {
                target: HOST.into(),
                purpose: purpose.into(),
                licence_key: licence.into(),
                viewer: MessageField::some(viewer),
                required_peer_features,
                required_leg_features,
                ..Default::default()
            }),
        )
    }

    fn commit(id: Id, grant: &TransportGrant) -> RendezvousMessage {
        negotiation(
            id,
            Payload::Commit(TransportCommit {
                pairing_id: grant.pairing_id.clone(),
                selected_leg: TransportLegKind::TRANSPORT_LEG_KIND_QUIC.into(),
                ..Default::default()
            }),
        )
    }

    async fn send(client: &mut ClientSocket, message: RendezvousMessage) {
        timeout(
            TEST_TIMEOUT,
            client.send(Frame::Binary(message.write_to_bytes().unwrap())),
        )
        .await
        .unwrap()
        .unwrap();
    }

    async fn recv(client: &mut ClientSocket) -> RendezvousMessage {
        let frame = timeout(TEST_TIMEOUT, client.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Frame::Binary(data) = frame else {
            panic!("expected binary control");
        };
        RendezvousMessage::parse_from_bytes(&data).unwrap()
    }

    async fn recv_result(client: &mut ClientSocket, id: Id) -> TransportStatus {
        let reply = recv(client).await;
        let negotiation = reply.transport_negotiation();
        assert_eq!(negotiation.version, VERSION);
        assert_eq!(&negotiation.attempt_id[..], id.as_slice());
        negotiation.result().status.enum_value().unwrap()
    }

    async fn read_grant(client: &mut ClientSocket, id: Id) -> TransportGrant {
        send(client, prepare(id, ConnType::FILE_TRANSFER, LICENCE)).await;
        let reply = recv(client).await;
        assert_eq!(&reply.transport_negotiation().attempt_id[..], id.as_slice());
        reply.transport_negotiation().grant().clone()
    }

    #[tokio::test]
    async fn protected_registration_uses_enrolled_key_and_commits_only_once_on_current_writer() {
        let server = TestServer::start().await;
        let (mut original_host, _, endpoint) = server.discover().await;
        let proof = server
            .register_with(
                &mut original_host,
                &server.host_key,
                TransportCapabilities {
                    peer_features: HOST_QUIC_FILES_RECOVERY,
                    ..capabilities()
                },
            )
            .await;
        assert_eq!(recv_result(&mut original_host, proof).await, ACCEPTED.0);
        let (mut old_viewer, _, _) = server.discover().await;
        let old_attempt = random_id();
        let old_grant = read_grant(&mut old_viewer, old_attempt).await;
        assert_eq!(old_grant.relay.as_ref(), Some(&endpoint));

        let (mut host, _, _) = server.discover().await;
        let proof = server.register(&mut host, &server.host_key).await;
        assert_eq!(recv_result(&mut host, proof).await, ACCEPTED.0);
        let _ = timeout(TEST_TIMEOUT, original_host.next()).await.unwrap();

        send(&mut old_viewer, commit(old_attempt, &old_grant)).await;
        assert_eq!(
            recv_result(&mut old_viewer, old_attempt).await,
            UNREACHABLE.0
        );

        let (mut viewer, source, offered) = server.discover().await;
        let attempt = random_id();
        let grant = read_grant(&mut viewer, attempt).await;
        assert_eq!(grant.relay.as_ref(), Some(&offered));
        let host_key = IdPk::parse_from_bytes(
            &sign::verify(&grant.signed_host_id_pk, &server.issuer).unwrap(),
        )
        .unwrap();
        assert_eq!(host_key.id, HOST);
        assert_eq!(&host_key.pk[..], &server.host.0);
        assert!(timeout(Duration::from_millis(50), host.next())
            .await
            .is_err());

        let request = commit(attempt, &grant);
        send(&mut viewer, request.clone()).await;
        assert_eq!(recv_result(&mut viewer, attempt).await, ACCEPTED.0);
        let invitation = recv(&mut host).await.take_request_relay();
        assert_eq!(AddrMangle::decode(&invitation.socket_addr), source);
        assert_eq!(
            invitation.conn_type.enum_value().unwrap(),
            ConnType::FILE_TRANSFER
        );
        assert!(invitation.licence_key.is_empty() && invitation.token.is_empty());
        let invitation = invitation.transport_invitation.into_option().unwrap();
        assert_eq!(invitation.relay.as_ref(), Some(&offered));
        let check = |ticket: &TransportAdmission| {
            admission::verify_admission(
                ticket,
                &server.issuer,
                "test-issuer",
                "test-relay",
                unix_time().unwrap(),
                None,
            )
            .unwrap()
        };
        let viewer_claims = check(grant.viewer_ticket.as_ref().unwrap());
        let host_claims = check(invitation.host_ticket.as_ref().unwrap());
        assert_eq!(
            viewer_claims.role.enum_value().unwrap(),
            TransportRole::TRANSPORT_ROLE_VIEWER
        );
        assert_eq!(
            host_claims.role.enum_value().unwrap(),
            TransportRole::TRANSPORT_ROLE_HOST
        );
        assert_eq!(viewer_claims.pairing_id, invitation.pairing_id);
        assert_eq!(host_claims.pairing_id, viewer_claims.pairing_id);
        assert_eq!(host_claims.attempt_id, viewer_claims.attempt_id);
        assert_ne!(host_claims.nonce, viewer_claims.nonce);

        send(&mut viewer, request).await;
        assert_eq!(recv_result(&mut viewer, attempt).await, ACCEPTED.0);
        assert!(timeout(Duration::from_millis(50), host.next())
            .await
            .is_err());
    }

    #[tokio::test]
    async fn proven_host_selects_one_profile_for_each_purpose_and_keeps_old_viewer_grants() {
        check_host_profiles(
            PEER_QUIC_RECOVERY,
            &[
                (ConnType::DEFAULT_CONN, PEER_QUIC, None),
                (
                    ConnType::DEFAULT_CONN,
                    PEER_QUIC_RECOVERY,
                    Some(PEER_QUIC_RECOVERY),
                ),
                (
                    ConnType::FILE_TRANSFER,
                    PEER_QUIC_RECOVERY,
                    Some(PEER_QUIC_RECOVERY),
                ),
            ],
        )
        .await;
    }

    #[tokio::test]
    async fn mixed_host_selects_recovery_only_for_files_with_a_recovery_viewer() {
        check_host_profiles(
            HOST_QUIC_FILES_RECOVERY,
            &[
                (ConnType::DEFAULT_CONN, PEER_QUIC_RECOVERY, None),
                (
                    ConnType::FILE_TRANSFER,
                    PEER_QUIC_RECOVERY,
                    Some(PEER_QUIC_RECOVERY),
                ),
                (ConnType::FILE_TRANSFER, PEER_QUIC, None),
            ],
        )
        .await;
    }

    async fn check_host_profiles(host_features: u64, profiles: &[(ConnType, u64, Option<u64>)]) {
        let server = TestServer::start().await;
        let (mut host, _, _) = server.discover().await;
        let mut host_caps = TransportCapabilities {
            peer_features: host_features,
            preference: 3,
            ..capabilities()
        };
        host_caps.purposes.reverse();
        let proof = server
            .register_with(&mut host, &server.host_key, host_caps.clone())
            .await;
        assert_eq!(recv_result(&mut host, proof).await, ACCEPTED.0);
        for &(purpose, viewer_features, selected) in profiles {
            let attempt = random_id();
            let (mut viewer, _, _) = server.discover().await;
            let viewer_caps = TransportCapabilities {
                peer_features: viewer_features,
                purposes: vec![purpose.into()],
                ..capabilities()
            };
            send(
                &mut viewer,
                prepare_with(
                    attempt,
                    purpose,
                    LICENCE,
                    viewer_caps,
                    selected.unwrap_or(PEER_QUIC),
                    RELAY_QUIC,
                ),
            )
            .await;
            let grant = recv(&mut viewer)
                .await
                .transport_negotiation()
                .grant()
                .clone();
            let mut projected = host_caps.clone();
            projected.peer_features = selected.unwrap_or(PEER_QUIC);
            assert_eq!(grant.host.as_ref(), Some(&projected));
            send(&mut viewer, commit(attempt, &grant)).await;
            assert_eq!(recv_result(&mut viewer, attempt).await, ACCEPTED.0);
            let details = recv(&mut host)
                .await
                .take_request_relay()
                .transport_invitation
                .into_option()
                .unwrap();
            for (ticket, role) in [
                (
                    grant.viewer_ticket.as_ref().unwrap(),
                    TransportRole::TRANSPORT_ROLE_VIEWER,
                ),
                (
                    details.host_ticket.as_ref().unwrap(),
                    TransportRole::TRANSPORT_ROLE_HOST,
                ),
            ] {
                let claims = admission::verify_admission(
                    ticket,
                    &server.issuer,
                    "test-issuer",
                    "test-relay",
                    unix_time().unwrap(),
                    None,
                )
                .unwrap();
                assert_eq!(claims.negotiated_peer_features, selected);
                assert_eq!(claims.allowed_leg_mask, QUIC_LEG_MASK);
                assert_eq!(claims.purpose.enum_value(), Ok(purpose));
                assert_eq!(claims.role.enum_value(), Ok(role));
                assert_eq!(claims.attempt_id.as_ref(), &attempt);
                assert_eq!(claims.pairing_id, grant.pairing_id);
            }
        }
        for (viewer_features, required_peer, required_leg) in [
            (PEER_QUIC, PEER_QUIC_RECOVERY, RELAY_QUIC),
            (PEER_QUIC, PEER_QUIC, PEER_QUIC_RECOVERY),
            (0, PEER_QUIC, RELAY_QUIC),
            (0x19, PEER_QUIC, RELAY_QUIC),
            (HOST_QUIC_FILES_RECOVERY, PEER_QUIC, RELAY_QUIC),
        ]
        .into_iter()
        .chain((host_features == HOST_QUIC_FILES_RECOVERY).then_some((
            PEER_QUIC_RECOVERY,
            PEER_QUIC_RECOVERY,
            RELAY_QUIC,
        ))) {
            let (mut viewer, _, _) = server.discover().await;
            let attempt = random_id();
            send(
                &mut viewer,
                prepare_with(
                    attempt,
                    ConnType::DEFAULT_CONN,
                    LICENCE,
                    TransportCapabilities {
                        peer_features: viewer_features,
                        ..capabilities()
                    },
                    required_peer,
                    required_leg,
                ),
            )
            .await;
            assert_eq!(recv_result(&mut viewer, attempt).await, UNSUPPORTED.0);
        }
    }

    #[tokio::test]
    async fn files_recovery_registration_requires_one_desktop_and_one_files_purpose() {
        let server = TestServer::start().await;
        let desktop = ConnType::DEFAULT_CONN.into();
        let files = ConnType::FILE_TRANSFER.into();
        for purposes in [
            vec![desktop],
            vec![files],
            vec![desktop, desktop],
            vec![desktop, ConnType::TERMINAL.into()],
            vec![desktop, hbb_common::protobuf::EnumOrUnknown::from_i32(99)],
        ] {
            let (mut host, _, _) = server.discover().await;
            let caps = TransportCapabilities {
                peer_features: HOST_QUIC_FILES_RECOVERY,
                purposes,
                ..capabilities()
            };
            let mut register = RendezvousMessage::new();
            register.set_register_pk(RegisterPk {
                id: HOST.into(),
                pk: server.host.0.to_vec().into(),
                transport_capabilities: caps.write_to_bytes().unwrap().into(),
                ..Default::default()
            });
            send(&mut host, register).await;
            assert!(matches!(
                timeout(TEST_TIMEOUT, host.next()).await.unwrap(),
                None | Some(Err(_))
            ));
        }
    }

    #[tokio::test]
    async fn wrong_phase_proof_and_purpose_cannot_authorize_an_invitation() {
        let server = TestServer::start().await;
        assert!(server.connect("/ws/other").await.is_err());

        let (mut early, _) = server.connect(CONTROL_PATH).await.unwrap();
        send(
            &mut early,
            prepare(random_id(), ConnType::DEFAULT_CONN, LICENCE),
        )
        .await;
        assert!(matches!(
            timeout(TEST_TIMEOUT, early.next()).await.unwrap(),
            None | Some(Err(_))
        ));

        let (mut host, _, _) = server.discover().await;
        let (_, wrong_key) = sign::gen_keypair();
        let proof = server.register(&mut host, &wrong_key).await;
        assert_eq!(recv_result(&mut host, proof).await, REFUSED.0);
        let (mut viewer, _, _) = server.discover().await;
        let request = random_id();
        send(&mut viewer, prepare(request, ConnType::TERMINAL, LICENCE)).await;
        assert_eq!(recv_result(&mut viewer, request).await, UNSUPPORTED.0);
        let (mut viewer, _, _) = server.discover().await;
        let request = random_id();
        send(
            &mut viewer,
            prepare(request, ConnType::DEFAULT_CONN, "wrong"),
        )
        .await;
        assert_eq!(recv_result(&mut viewer, request).await, REFUSED.0);
        let (mut viewer, _, _) = server.discover().await;
        let request = random_id();
        send(
            &mut viewer,
            prepare(request, ConnType::DEFAULT_CONN, LICENCE),
        )
        .await;
        assert_eq!(recv_result(&mut viewer, request).await, UNREACHABLE.0);
    }

    #[test]
    fn configured_v1_requires_a_provisioned_issuer() {
        hbb_common::sodiumoxide::init().unwrap();
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("id_ed25519");
        assert!(existing_issuer("", &path).is_err());
        assert!(existing_issuer("-", &path).is_err());
        assert!(!path.exists());

        let (public, issuer) = sign::gen_keypair();
        let encoded = base64::encode(&issuer.0);
        let (license, key) = existing_issuer(&encoded, &path).unwrap();
        assert_eq!(license, base64::encode(&public.0));
        assert_eq!(key, Some(issuer.clone()));
        assert!(!path.exists());

        fs::write(&path, encoded).unwrap();
        let (license, key) = existing_issuer("", &path).unwrap();
        assert!(license.is_empty());
        assert_eq!(key, Some(issuer));
    }

    #[test]
    fn protected_ingress_rejects_ambiguous_host_and_viewer_peer_features() {
        use hbb_common::protobuf::CodedOutputStream;

        let field = |number, bytes: &[u8]| {
            let mut result = Vec::new();
            {
                let mut wire = CodedOutputStream::vec(&mut result);
                wire.write_bytes(number, bytes).unwrap();
                wire.flush().unwrap();
            }
            result
        };
        let registration = |caps: &[u8]| {
            let mut message = RendezvousMessage::new();
            message.set_register_pk(RegisterPk {
                id: HOST.into(),
                transport_capabilities: caps.to_vec().into(),
                ..Default::default()
            });
            message.write_to_bytes().unwrap()
        };
        let prepare = |caps: &[u8]| {
            let empty = TransportPrepare {
                target: HOST.into(),
                required_peer_features: PEER_QUIC,
                required_leg_features: RELAY_QUIC,
                ..Default::default()
            }
            .write_to_bytes()
            .unwrap();
            let body = [empty, field(5, caps)].concat();
            let negotiation = [vec![8, 1], field(2, &[1; 16]), field(5, &body)].concat();
            field(30, &negotiation)
        };
        for mask in [PEER_QUIC, PEER_QUIC_RECOVERY] {
            let caps = TransportCapabilities {
                peer_features: mask,
                ..capabilities()
            };
            let bytes = caps.write_to_bytes().unwrap();
            assert!(decode_control(&registration(&bytes)).is_ok());
            assert!(decode_control(&prepare(&bytes)).is_ok());
        }
        for invalid in [
            &[8, 1, 8, 0x11][..],
            &[8, 0x11, 8, 1],
            &[8, 0x19, 8, 1],
            &[10, 1, 1],
            &[8, 1, 10, 1, 1],
        ] {
            assert!(
                decode_control(&registration(invalid)).is_err(),
                "accepted host {invalid:?}"
            );
            assert!(
                decode_control(&prepare(invalid)).is_err(),
                "accepted viewer {invalid:?}"
            );
        }
    }

    #[test]
    fn classic_ingress_rejects_even_a_shadowed_v1_invitation() {
        let bare = |invitation| {
            let mut message = RendezvousMessage::new();
            message.set_request_relay(RequestRelay {
                id: HOST.into(),
                transport_invitation: invitation,
                ..Default::default()
            });
            message.write_to_bytes().unwrap()
        };
        let classic = bare(MessageField::none());
        let forged = bare(MessageField::some(TransportHostInvitation::new()));
        assert!(!super::super::classic_transport_v1_field(&classic).unwrap());
        assert!(super::super::classic_transport_v1_field(&forged).unwrap());
        assert!(super::super::classic_transport_v1_field(&[forged, classic].concat()).unwrap());
    }
}
