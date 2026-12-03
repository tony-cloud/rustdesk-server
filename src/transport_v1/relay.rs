use super::{
    check_params, BLACKLIST, BLOCKLIST, DOWNGRADE_START_CHECK, DOWNGRADE_THRESHOLD_100,
    LIMIT_SPEED, SINGLE_BANDWIDTH, TOTAL_BANDWIDTH, USAGE,
};
use async_speed_limit::Limiter;
use base64::{engine::general_purpose::STANDARD, Engine};
use hbb_common::{
    anyhow::{anyhow, ensure, Context},
    bytes::{BufMut, Bytes, BytesMut},
    bytes_codec::BytesCodec,
    futures_util::{SinkExt, StreamExt},
    log,
    protobuf::{CodedInputStream, EnumOrUnknown, Message as _},
    rendezvous_proto::{
        relay_attachment, ConnType, RelayAttachment, RelayReady, RelayRefused, RendezvousMessage,
        TransportAdmission, TransportLegKind, TransportRole, TransportStatus,
    },
    tokio::{
        self,
        io::{self, AsyncReadExt, AsyncWrite, AsyncWriteExt},
        sync::{oneshot, watch, Mutex as AsyncMutex},
        task::JoinSet,
        time::{interval, sleep_until, timeout_at, Instant, MissedTickBehavior},
    },
    tokio_util::codec::Framed,
    transport_v1::quic::{
        LegControl, QuicDuplex, QuicIncoming, QuicListener, RecvStream, SendStream,
    },
    ResultType,
};
use hbbs::transport_v1::{admission, tls, HbbrConfig, CLOCK_SKEW_SECS, MAX_FRAME_BYTES, VERSION};
use once_cell::sync::OnceCell;
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet},
    future::{poll_fn, Future},
    net::{IpAddr, SocketAddr, UdpSocket},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_UNPROVEN: usize = 128;
const MAX_PER_IP: usize = 8;
const MAX_PENDING: usize = 1_024;
// Active pairs can outlive both tickets. Their separate cap bounds the two
// Quinn leg windows and the application buffers held by each pair.
const MAX_ACTIVE_PAIRS: usize = 1_024;
const MAX_SPENT_NONCES: usize = 65_536;
const CHUNK_BYTES: usize = 16 * 1024;
type Id = [u8; 16];
type AdmissionStream = Framed<QuicDuplex, BytesCodec>;

pub(super) struct Listener {
    listener: QuicListener,
    state: Arc<State>,
}

struct State {
    config: HbbrConfig,
    registry: Mutex<Registry>,
    total_limiter: Limiter,
}

struct Registry {
    clock: AdmissionClock,
    unproven: usize,
    by_ip: HashMap<IpAddr, usize>,
    pending: HashMap<Id, PendingViewer>,
    active: HashSet<Id>,
    spent: HashSet<Id>,
    spent_expiry: BinaryHeap<Reverse<(u64, Id)>>,
}

struct AdmissionClock {
    high_water: Duration,
    cutoff: u64,
    ready_at: Instant,
}

struct PendingViewer {
    attempt: Id,
    target: String,
    purpose: EnumOrUnknown<ConnType>,
    negotiated_peer_features: Option<u64>,
    nonce: Id,
    expires: u64,
    deadline: Instant,
    leg: LegControl,
    route_epoch: u64,
    host: oneshot::Sender<HostLeg>,
}

struct Reservation {
    state: Arc<State>,
    pairing: Id,
    nonce: Id,
}

struct ActivePair {
    state: Arc<State>,
    pairing: Id,
}

struct AdmissionQuota {
    state: Arc<State>,
    ip: IpAddr,
    unproven: bool,
}

struct CloseOnDrop(LegControl);

struct AdmittedLeg {
    control: CloseOnDrop,
    receive: RecvStream,
    send: SendStream,
    read_ahead: BytesMut,
    initial_addr: SocketAddr,
}

struct HostLeg {
    leg: AdmittedLeg,
    _active_pair: ActivePair,
}

enum Redemption {
    Viewer {
        reservation: Reservation,
        deadline: Instant,
        host: oneshot::Receiver<HostLeg>,
    },
    Host {
        viewer: PendingViewer,
        active_pair: ActivePair,
        deadline: Instant,
    },
}

#[derive(Clone, Copy)]
struct AddressPolicy {
    restricted: bool,
    epoch: u64,
}

#[derive(Clone)]
struct RouteLease {
    changes: watch::Receiver<AddressPolicy>,
    epoch: u64,
}

static ADDRESS_POLICY: OnceCell<watch::Sender<AddressPolicy>> = OnceCell::new();
static POLICY_COMMANDS: AsyncMutex<()> = AsyncMutex::const_new(());

// An add fences data before updating the legacy list. Keeping its epoch through a later
// removal prevents a blocked sender from using the restored policy on an old route.
pub(super) async fn before_address_policy_command(
    command: Option<&str>,
    argument: Option<&str>,
) -> Option<tokio::sync::MutexGuard<'static, ()>> {
    let policy = ADDRESS_POLICY.get()?;
    let argument = argument?;
    let adding = matches!(
        command,
        Some("blacklist-add" | "ba" | "blocklist-add" | "Ba")
    );
    let removing = matches!(
        command,
        Some("blacklist-remove" | "br" | "blocklist-remove" | "Br")
    );
    if !adding && !removing {
        return None;
    }
    let guard = POLICY_COMMANDS.lock().await;
    if adding && argument.split('|').any(|ip| !ip.is_empty()) {
        change_address_policy(policy, true);
    }
    Some(guard)
}

pub(super) async fn refresh_address_policy() {
    if let Some(policy) = ADDRESS_POLICY.get() {
        change_address_policy(policy, has_ip_rules().await);
    }
}

async fn has_ip_rules() -> bool {
    BLOCKLIST.read().await.iter().any(|ip| !ip.is_empty())
        || BLACKLIST.read().await.iter().any(|ip| !ip.is_empty())
}

fn change_address_policy(policy: &watch::Sender<AddressPolicy>, restricted: bool) {
    policy.send_if_modified(|current| {
        if current.restricted == restricted {
            return false;
        }
        current.restricted = restricted;
        if restricted {
            current.epoch += 1;
        }
        true
    });
}

impl RouteLease {
    fn acquire(changes: watch::Receiver<AddressPolicy>) -> Option<Self> {
        let policy = *changes.borrow();
        (!policy.restricted).then_some(Self {
            changes,
            epoch: policy.epoch,
        })
    }

    fn allows(&self, current: &AddressPolicy) -> bool {
        !current.restricted && current.epoch == self.epoch
    }

    async fn cancelled(&mut self) {
        let epoch = self.epoch;
        let _ = self
            .changes
            .wait_for(|current| current.restricted || current.epoch != epoch)
            .await;
    }
}

impl Listener {
    pub(super) async fn from_env(legacy_key: &str) -> ResultType<Option<Self>> {
        let Some(config) = HbbrConfig::load_from_env()? else {
            return Ok(None);
        };
        ensure!(
            compatible_relay_key(legacy_key, &config),
            "HBBr transport V1 requires an empty legacy relay key or the configured issuer public key"
        );
        hbb_common::sodiumoxide::init()
            .map_err(|_| anyhow!("Could not initialize relay crypto"))?;
        let (chain, key) =
            tls::load_identity(&config.tls_cert_chain_pem, &config.tls_private_key_pem)?;
        let socket = UdpSocket::bind(config.listen)
            .context("Could not bind HBBr transport V1 UDP socket")?;
        let listener = QuicListener::bind(socket, chain, key)
            .context("Could not initialize HBBr QUIC listener")?;
        let (policy, _) = watch::channel(AddressPolicy {
            restricted: has_ip_rules().await,
            epoch: 0,
        });
        ADDRESS_POLICY
            .set(policy)
            .map_err(|_| anyhow!("HBBr transport V1 listener already configured"))?;
        check_params();
        log::info!(
            "Listening for transport V1 QUIC on {}",
            listener.local_addr()?
        );
        Ok(Some(Self {
            listener,
            state: Arc::new(State {
                config,
                registry: Mutex::new(Registry::new(wall_time()?, Instant::now())?),
                total_limiter: Limiter::new(TOTAL_BANDWIDTH.load(Ordering::SeqCst) as _),
            }),
        }))
    }

    pub(super) fn total_limiter(&self) -> Limiter {
        self.state.total_limiter.clone()
    }

    pub(super) async fn run(
        self,
        ordinary: impl Future<Output = ResultType<()>>,
        signal: impl Future<Output = ResultType<()>>,
    ) -> ResultType<()> {
        let policy = ADDRESS_POLICY
            .get()
            .context("Missing HBBr address policy")?;
        let mut tasks = JoinSet::new();
        let result = tokio::select! {
            result = ordinary => result,
            result = signal => result,
            result = self.accept(policy, &mut tasks) => result,
        };
        self.listener.close();
        while let Some(result) = tasks.join_next().await {
            report_task_result(result);
        }
        result
    }

    async fn accept(
        &self,
        policy: &watch::Sender<AddressPolicy>,
        tasks: &mut JoinSet<()>,
    ) -> ResultType<()> {
        let mut sweep = interval(Duration::from_secs(1));
        sweep.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                result = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(result) = result {
                        report_task_result(result);
                    }
                }
                _ = sweep.tick() => {
                    self.state.registry.lock().unwrap().observe(wall_time()?, Instant::now())?;
                }
                incoming = self.listener.next_incoming() => {
                    let incoming = incoming.context("HBBr QUIC listener closed")?;
                    let Some(route) = RouteLease::acquire(policy.subscribe()) else {
                        incoming.refuse();
                        continue;
                    };
                    let address = hbb_common::try_into_v4(incoming.remote_addr());
                    if !incoming.remote_address_validated() {
                        // Retry is stateless here. Quinn limits Initial buffering and
                        // amplification, while this listener budgets accepted handshakes.
                        if self.state.can_accept(address.ip()) {
                            if let Err(error) = incoming.retry() {
                                log::trace!("HBBr QUIC Retry unavailable: {error}");
                            }
                        } else {
                            incoming.refuse();
                        }
                        continue;
                    }
                    let Some(quota) = self.state.reserve_unproven(address.ip()) else {
                        incoming.refuse();
                        continue;
                    };
                    tasks.spawn(async move {
                        if let Err(error) = admit(incoming, address, quota, route).await {
                            log::trace!("HBBr QUIC admission or relay ended: {error}");
                        }
                    });
                }
            }
        }
    }
}

fn compatible_relay_key(legacy_key: &str, config: &HbbrConfig) -> bool {
    legacy_key.is_empty() || legacy_key == STANDARD.encode(config.issuer_public_key.as_ref())
}

fn report_task_result(result: Result<(), tokio::task::JoinError>) {
    if let Err(error) = result {
        log::warn!("HBBr QUIC task failed: {error}");
    }
}

fn wall_time() -> ResultType<Duration> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?)
}

impl AdmissionClock {
    fn new(wall: Duration, monotonic: Instant, high_water: Duration) -> ResultType<Self> {
        let cutoff = high_water
            .as_secs()
            .checked_add(u64::from(high_water.subsec_nanos() != 0) + CLOCK_SKEW_SECS)
            .context("HBBr admission clock overflow")?;
        let first_ready = cutoff
            .checked_add(CLOCK_SKEW_SECS + 1)
            .context("HBBr admission clock overflow")?;
        let ready_at = monotonic
            .checked_add(Duration::from_secs(first_ready).saturating_sub(wall))
            .context("HBBr admission clock overflow")?;
        Ok(Self {
            high_water,
            cutoff,
            ready_at,
        })
    }

    fn ready(&self, wall: Duration, monotonic: Instant) -> bool {
        monotonic >= self.ready_at && wall.as_secs() > self.cutoff + CLOCK_SKEW_SECS
    }
}

impl Registry {
    fn new(wall: Duration, monotonic: Instant) -> ResultType<Self> {
        Ok(Self {
            clock: AdmissionClock::new(wall, monotonic, wall)?,
            unproven: 0,
            by_ip: HashMap::new(),
            pending: HashMap::new(),
            active: HashSet::new(),
            spent: HashSet::new(),
            spent_expiry: BinaryHeap::new(),
        })
    }

    fn observe(&mut self, wall: Duration, now: Instant) -> ResultType<()> {
        if self.clock.high_water.saturating_sub(wall) > Duration::from_secs(CLOCK_SKEW_SECS) {
            self.clock = AdmissionClock::new(wall, now, self.clock.high_water)?;
            self.pending.clear();
        }
        self.clock.high_water = self.clock.high_water.max(wall);
        let wall_secs = self.clock.high_water.as_secs();
        self.pending
            .retain(|_, viewer| viewer.expires > wall_secs && viewer.deadline > now);
        while let Some(Reverse((expires, nonce))) = self.spent_expiry.peek().copied() {
            if expires > wall_secs {
                break;
            }
            self.spent_expiry.pop();
            self.spent.remove(&nonce);
        }
        Ok(())
    }

    fn can_accept(&self, ip: IpAddr, wall: Duration, now: Instant) -> bool {
        self.clock.ready(wall, now)
            && self.unproven < MAX_UNPROVEN
            && self.by_ip.get(&ip).copied().unwrap_or_default() < MAX_PER_IP
    }

    fn spend(&mut self, nonce: Id, expires: u64) {
        self.spent.insert(nonce);
        self.spent_expiry.push(Reverse((expires, nonce)));
    }

    fn check_unspent(&self, nonce: &Id) -> ResultType<()> {
        ensure!(!self.spent.contains(nonce), "HBBr admission already spent");
        ensure!(
            self.spent.len() < MAX_SPENT_NONCES,
            "HBBr admission replay table full"
        );
        Ok(())
    }
}

impl State {
    fn can_accept(&self, ip: IpAddr) -> bool {
        let Ok(wall) = wall_time() else { return false };
        self.registry
            .lock()
            .unwrap()
            .can_accept(ip, wall, Instant::now())
    }

    fn reserve_unproven(self: &Arc<Self>, ip: IpAddr) -> Option<AdmissionQuota> {
        let wall = wall_time().ok()?;
        let mut registry = self.registry.lock().unwrap();
        if !registry.can_accept(ip, wall, Instant::now()) {
            return None;
        }
        registry.unproven += 1;
        *registry.by_ip.entry(ip).or_default() += 1;
        Some(AdmissionQuota {
            state: self.clone(),
            ip,
            unproven: true,
        })
    }

    fn redeem(
        self: &Arc<Self>,
        attempt: Id,
        ticket: &TransportAdmission,
        leg: &LegControl,
        route: &RouteLease,
        admission_deadline: Instant,
    ) -> ResultType<(Id, Redemption)> {
        let policy = route.changes.borrow();
        ensure!(route.allows(&policy), "HBBr route policy changed");
        let wall = wall_time()?;
        let now = Instant::now();
        let mut registry = self.registry.lock().unwrap();
        registry.observe(wall, now)?;
        ensure!(
            registry.clock.ready(wall, now),
            "HBBr admission clock is warming up"
        );
        let claims = admission::verify_admission(
            ticket,
            &self.config.issuer_public_key,
            &self.config.issuer_id,
            &self.config.authority_id,
            wall.as_secs(),
            Some(registry.clock.cutoff),
        )?;
        ensure!(
            claims.attempt_id[..] == attempt,
            "HBBr relay attempt mismatch"
        );
        let pairing = id(&claims.pairing_id)?;
        let nonce = id(&claims.nonce)?;
        let expires = claims
            .expires
            .checked_add(CLOCK_SKEW_SECS)
            .context("HBBr admission expiry overflow")?;
        let expires_at = Duration::from_secs(expires);
        ensure!(
            expires_at > registry.clock.high_water,
            "HBBr admission expired"
        );
        ensure!(
            Instant::now() < admission_deadline,
            "HBBr admission timed out"
        );
        ensure!(!leg.is_closed(), "HBBr leg already closed");
        registry.check_unspent(&nonce)?;
        let deadline = now + expires_at.saturating_sub(registry.clock.high_water);
        let redeemed = match claims.role.enum_value() {
            Ok(TransportRole::TRANSPORT_ROLE_VIEWER) => {
                ensure!(
                    registry.pending.len() < MAX_PENDING,
                    "HBBr viewer reservation table full"
                );
                ensure!(
                    !registry.pending.contains_key(&pairing) && !registry.active.contains(&pairing),
                    "HBBr viewer already reserved"
                );
                let (host_tx, host_rx) = oneshot::channel();
                registry.pending.insert(
                    pairing,
                    PendingViewer {
                        attempt,
                        target: claims.target,
                        purpose: claims.purpose,
                        negotiated_peer_features: claims.negotiated_peer_features,
                        nonce,
                        expires,
                        deadline,
                        leg: leg.clone(),
                        route_epoch: route.epoch,
                        host: host_tx,
                    },
                );
                let reservation = Reservation {
                    state: self.clone(),
                    pairing,
                    nonce,
                };
                Redemption::Viewer {
                    reservation,
                    deadline,
                    host: host_rx,
                }
            }
            Ok(TransportRole::TRANSPORT_ROLE_HOST) => {
                let viewer = registry
                    .pending
                    .get(&pairing)
                    .context("HBBr viewer not reserved")?;
                ensure!(
                    viewer.attempt == attempt
                        && viewer.target == claims.target
                        && viewer.purpose == claims.purpose
                        && viewer.negotiated_peer_features == claims.negotiated_peer_features
                        && viewer.route_epoch == route.epoch
                        && !viewer.leg.is_closed()
                        && !viewer.host.is_closed(),
                    "HBBr viewer reservation unavailable or mismatched"
                );
                ensure!(
                    registry.active.len() < MAX_ACTIVE_PAIRS,
                    "HBBr active pair capacity reached"
                );
                let viewer = registry
                    .pending
                    .remove(&pairing)
                    .context("HBBr viewer not reserved")?;
                registry.active.insert(pairing);
                let active_pair = ActivePair {
                    state: self.clone(),
                    pairing,
                };
                let deadline = deadline.min(viewer.deadline);
                Redemption::Host {
                    viewer,
                    active_pair,
                    deadline,
                }
            }
            _ => return Err(anyhow!("Unsupported HBBr admission role")),
        };
        registry.spend(nonce, expires);
        Ok((pairing, redeemed))
    }
}

impl AdmissionQuota {
    fn admitted(&mut self) {
        self.state.registry.lock().unwrap().unproven -= 1;
        self.unproven = false;
    }
}

impl Drop for AdmissionQuota {
    fn drop(&mut self) {
        let mut registry = self.state.registry.lock().unwrap();
        if self.unproven {
            registry.unproven -= 1;
        }
        if let Some(count) = registry.by_ip.get_mut(&self.ip) {
            *count -= 1;
            if *count == 0 {
                registry.by_ip.remove(&self.ip);
            }
        }
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut registry = self.state.registry.lock().unwrap();
        if registry
            .pending
            .get(&self.pairing)
            .is_some_and(|viewer| viewer.nonce == self.nonce)
        {
            registry.pending.remove(&self.pairing);
        }
    }
}

impl Drop for ActivePair {
    fn drop(&mut self) {
        self.state
            .registry
            .lock()
            .unwrap()
            .active
            .remove(&self.pairing);
    }
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

fn id(bytes: &[u8]) -> ResultType<Id> {
    bytes
        .try_into()
        .context("Invalid HBBr admission identifier")
}

async fn admit(
    incoming: QuicIncoming,
    address: SocketAddr,
    mut quota: AdmissionQuota,
    mut route: RouteLease,
) -> ResultType<()> {
    let (leg, stream) = tokio::select! {
        biased;
        _ = route.cancelled() => return Ok(()),
        result = incoming.accept(HANDSHAKE_TIMEOUT, ADMISSION_TIMEOUT) => result?,
    };
    let leg = CloseOnDrop(leg);
    let admission_deadline = leg.0.established_at() + ADMISSION_TIMEOUT;
    let mut codec = BytesCodec::new();
    codec.set_max_packet_length(MAX_FRAME_BYTES);
    let mut framed = Framed::new(stream, codec);
    let (attempt, ticket) = tokio::select! {
        biased;
        _ = route.cancelled() => return Ok(()),
        result = timeout_at(admission_deadline, framed.next()) => {
            decode_redeem(&result?.context("HBBr stream closed before Redeem")??)?
        }
    };
    let result = quota
        .state
        .redeem(attempt, &ticket, &leg.0, &route, admission_deadline);
    let (pairing, redemption) = match result {
        Ok(redemption) => redemption,
        Err(error) => {
            if let Err(refusal_error) =
                refuse(&mut framed, attempt, &leg.0, &mut route, admission_deadline).await
            {
                log::trace!("HBBr could not send relay refusal: {refusal_error}");
            }
            return Err(error);
        }
    };
    quota.admitted();
    let ready = attachment(
        attempt,
        relay_attachment::Payload::Ready(RelayReady {
            pairing_id: pairing.to_vec().into(),
            local_leg: TransportLegKind::TRANSPORT_LEG_KIND_QUIC.into(),
            ..Default::default()
        }),
    )?;
    match redemption {
        Redemption::Viewer {
            reservation,
            deadline,
            host,
        } => {
            tokio::select! {
                biased;
                _ = route.cancelled() => return Ok(()),
                _ = leg.0.closed() => return Ok(()),
                result = timeout_at(admission_deadline.min(deadline), framed.send(ready)) => result??,
            }
            let mut viewer = admitted_leg(framed, leg, address);
            let host = tokio::select! {
                biased;
                _ = route.cancelled() => return Ok(()),
                _ = viewer.control.0.closed() => return Ok(()),
                _ = sleep_until(deadline) => return Ok(()),
                stopped = viewer.send.stopped() => { stopped?; return Ok(()); }
                result = watch_pending_stream(&mut viewer.receive, &mut viewer.read_ahead) => return result.map_err(Into::into),
                result = host => result.context("HBBr host did not attach")?,
            };
            drop(reservation);
            let total = quota.state.total_limiter.clone();
            drop(quota);
            relay(viewer, host, total, route).await
        }
        Redemption::Host {
            viewer,
            active_pair,
            deadline,
        } => {
            tokio::select! {
                biased;
                _ = route.cancelled() => return Ok(()),
                _ = viewer.leg.closed() => return Ok(()),
                _ = leg.0.closed() => return Ok(()),
                result = timeout_at(admission_deadline.min(deadline), framed.send(ready)) => result??,
            }
            let admitted = admitted_leg(framed, leg, address);
            drop(quota);
            viewer
                .host
                .send(HostLeg {
                    leg: admitted,
                    _active_pair: active_pair,
                })
                .map_err(|_| anyhow!("HBBr viewer ended before attachment"))?;
            Ok(())
        }
    }
}

fn admitted_leg(
    framed: AdmissionStream,
    control: CloseOnDrop,
    initial_addr: SocketAddr,
) -> AdmittedLeg {
    let parts = framed.into_parts();
    let (receive, send) = parts.io.into_parts();
    AdmittedLeg {
        control,
        receive,
        send,
        initial_addr,
        read_ahead: parts.read_buf,
    }
}

async fn watch_pending_stream(stream: &mut RecvStream, prefix: &mut BytesMut) -> io::Result<()> {
    while prefix.len() < CHUNK_BYTES {
        let remaining = CHUNK_BYTES - prefix.len();
        let mut buffer = (&mut *prefix).limit(remaining);
        if AsyncReadExt::read_buf(stream, &mut buffer).await? == 0 {
            return Ok(());
        }
    }
    stream.received_reset().await?;
    Ok(())
}

fn decode_redeem(bytes: &[u8]) -> ResultType<(Id, TransportAdmission)> {
    let mut outer = CodedInputStream::from_bytes(bytes);
    ensure!(
        outer.read_raw_tag_or_eof()? == Some(250),
        "Expected HBBr relay attachment"
    );
    let attachment = outer.read_bytes()?;
    outer.check_eof()?;

    let mut fields = CodedInputStream::from_bytes(&attachment);
    let mut version = None;
    let mut attempt = None;
    let mut ticket = None;
    while let Some(tag) = fields.read_raw_tag_or_eof()? {
        match tag {
            8 if version.is_none() => version = Some(fields.read_uint32()?),
            18 if attempt.is_none() => attempt = Some(id(&fields.read_bytes()?)?),
            26 if ticket.is_none() => {
                let redeem = fields.read_bytes()?;
                let mut redeem = CodedInputStream::from_bytes(&redeem);
                ensure!(
                    redeem.read_raw_tag_or_eof()? == Some(10),
                    "Expected HBBr admission ticket"
                );
                ticket = Some(TransportAdmission::parse_from_bytes(&redeem.read_bytes()?)?);
                redeem.check_eof()?;
            }
            _ => {
                return Err(anyhow!(
                    "Unexpected or repeated HBBr relay attachment field"
                ))
            }
        }
    }
    ensure!(
        version == Some(VERSION),
        "Unsupported HBBr relay attachment version"
    );
    Ok((
        attempt.context("Missing HBBr relay attempt")?,
        ticket.context("Missing HBBr Redeem")?,
    ))
}

fn attachment(attempt: Id, payload: relay_attachment::Payload) -> ResultType<Bytes> {
    let mut message = RendezvousMessage::new();
    message.set_relay_attachment(RelayAttachment {
        version: VERSION,
        attempt_id: attempt.to_vec().into(),
        payload: Some(payload),
        ..Default::default()
    });
    Ok(message.write_to_bytes()?.into())
}

async fn refuse(
    framed: &mut AdmissionStream,
    attempt: Id,
    leg: &LegControl,
    route: &mut RouteLease,
    deadline: Instant,
) -> ResultType<()> {
    let refused = attachment(
        attempt,
        relay_attachment::Payload::Refused(RelayRefused {
            status: TransportStatus::TRANSPORT_STATUS_REFUSED.into(),
            ..Default::default()
        }),
    )?;
    tokio::select! {
        biased;
        _ = route.cancelled() => (),
        result = timeout_at(deadline, async {
            framed.send(refused).await?;
            framed.get_mut().shutdown().await?;
            // Closing the connection immediately can discard a queued refusal.
            leg.closed().await;
            Ok::<_, io::Error>(())
        }) => result??,
    }
    Ok(())
}

struct PairLimits {
    total: Limiter,
    single: Limiter,
    slow: Limiter,
    forwarded_bits: AtomicU64,
    downgraded: AtomicBool,
    downgrade_threshold: u64,
}

impl PairLimits {
    fn new(total: Limiter) -> Self {
        let single = SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64;
        Self {
            total,
            single: Limiter::new(single),
            slow: Limiter::new(LIMIT_SPEED.load(Ordering::SeqCst) as _),
            forwarded_bits: AtomicU64::new(0),
            downgraded: AtomicBool::new(false),
            downgrade_threshold: (single * DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64
                / 100.
                / 1000.) as u64,
        }
    }

    async fn account(&self, id: &str) {
        let start = Instant::now();
        let mut last = start;
        let mut previous_bits = 0;
        let mut highest_speed = 0;
        let mut timer = interval(Duration::from_secs(1));
        timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
        timer.tick().await;
        loop {
            timer.tick().await;
            let now = Instant::now();
            let total = self.forwarded_bits.load(Ordering::Relaxed);
            let elapsed = (now - start).as_millis() as u64;
            let speed =
                total.saturating_sub(previous_bits) / ((now - last).as_millis() as u64).max(1);
            highest_speed = highest_speed.max(speed);
            let [elapsed_ms, bits, highest, current] = [elapsed, total, highest_speed, speed]
                .map(|value| usize::try_from(value).unwrap_or(usize::MAX));
            USAGE
                .write()
                .await
                .insert(id.to_owned(), (elapsed_ms, bits, highest, current));
            if elapsed > DOWNGRADE_START_CHECK.load(Ordering::SeqCst) as u64
                && total > elapsed.saturating_mul(self.downgrade_threshold)
                && !self.downgraded.swap(true, Ordering::Relaxed)
            {
                log::trace!("HBBr downgraded QUIC relay {id}");
            }
            last = now;
            previous_bits = total;
        }
    }

    async fn consume(&self, bits: usize) {
        // Both directions share the caps. Close and policy changes can interrupt either wait.
        if self.downgraded.load(Ordering::Relaxed) {
            self.slow.consume(bits).await;
        } else {
            self.single.consume(bits).await;
        }
        self.total.consume(bits).await;
    }
}

async fn relay(
    viewer: AdmittedLeg,
    host: HostLeg,
    total: Limiter,
    mut route: RouteLease,
) -> ResultType<()> {
    let HostLeg {
        leg: host,
        _active_pair,
    } = host;
    let id = format!("quic/{}#{}", host.initial_addr, host.control.0.stable_id());
    log::trace!(
        "HBBr paired {id} with {} (initial QUIC addresses)",
        viewer.initial_addr
    );
    USAGE.write().await.insert(id.clone(), Default::default());

    let limits = PairLimits::new(total);
    let forwarding = route.clone();
    let result = tokio::select! {
        biased;
        _ = route.cancelled() => Ok(()),
        _ = viewer.control.0.closed() => Ok(()),
        _ = host.control.0.closed() => Ok(()),
        result = pump(viewer.receive, host.send, viewer.read_ahead, &limits, &forwarding) => result,
        result = pump(host.receive, viewer.send, host.read_ahead, &limits, &forwarding) => result,
        _ = limits.account(&id) => Ok(()),
    };
    drop(viewer.control);
    drop(host.control);
    USAGE.write().await.remove(&id);
    result.map_err(Into::into)
}

async fn pump(
    mut source: RecvStream,
    mut sink: SendStream,
    prefix: BytesMut,
    limits: &PairLimits,
    route: &RouteLease,
) -> io::Result<()> {
    let stopped = sink.stopped();
    tokio::select! {
        biased;
        result = stopped => { result?; Ok(()) }
        result = async {
            for chunk in prefix.chunks(CHUNK_BYTES) {
                forward(&mut source, &mut sink, chunk, limits, route).await?;
            }
            drop(prefix);
            let mut buffer = [0; CHUNK_BYTES];
            while let Some(count) = source.read(&mut buffer).await? {
                forward(&mut source, &mut sink, &buffer[..count], limits, route).await?;
            }
            Ok(())
        } => result,
    }
}

async fn forward(
    source: &mut RecvStream,
    sink: &mut SendStream,
    bytes: &[u8],
    limits: &PairLimits,
    route: &RouteLease,
) -> io::Result<()> {
    tokio::select! {
        biased;
        error = async {
            match source.received_reset().await {
                Ok(Some(_)) => io::ErrorKind::ConnectionReset.into(),
                // Quinn can observe FIN on the same read that yields this chunk.
                Ok(None) => std::future::pending().await,
                Err(error) => error.into(),
            }
        } => Err(error),
        result = write_chunk(sink, bytes, limits, route) => result,
    }
}

async fn write_chunk(
    sink: &mut SendStream,
    mut bytes: &[u8],
    limits: &PairLimits,
    route: &RouteLease,
) -> io::Result<()> {
    limits.consume(bytes.len() * 8).await;
    while !bytes.is_empty() {
        let written = poll_fn(|cx| {
            let policy = route.changes.borrow();
            if !route.allows(&policy) {
                return std::task::Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "HBBr route policy changed",
                )));
            }
            AsyncWrite::poll_write(Pin::new(&mut *sink), cx, bytes)
        })
        .await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "HBBr relay write stopped",
            ));
        }
        limits
            .forwarded_bits
            .fetch_add(written as u64 * 8, Ordering::Relaxed);
        bytes = &bytes[written..];
    }
    tokio::task::yield_now().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::{
        futures_util::FutureExt,
        protobuf::MessageField,
        rendezvous_proto::{RelayRedeem, TransportAdmissionClaims},
        sodiumoxide::{self, crypto::sign},
        tokio::time::timeout,
        tokio_util::codec::Encoder,
        transport_v1::{control::Trust, quic::dial},
    };
    use hbbs::transport_v1::{ADMISSION_LIFETIME_SECS, QUIC_LEG_MASK};
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    const TEST_TIMEOUT: Duration = Duration::from_secs(4);
    const VIEWER: TransportRole = TransportRole::TRANSPORT_ROLE_VIEWER;
    const HOST: TransportRole = TransportRole::TRANSPORT_ROLE_HOST;

    struct Harness {
        address: SocketAddr,
        trust: Trust,
        key: sign::SecretKey,
        policy: watch::Sender<AddressPolicy>,
        task: tokio::task::JoinHandle<()>,
    }

    fn bind() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").unwrap()
    }

    fn local_endpoint() -> (QuicListener, Trust) {
        let identity = rcgen::generate_simple_self_signed(vec!["relay.test".into()]).unwrap();
        let trust = Trust::ProvisionedPem(identity.cert.pem().into_bytes());
        let listener = QuicListener::bind(
            bind(),
            vec![identity.cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identity.key_pair.serialize_der())),
        )
        .unwrap();
        (listener, trust)
    }

    fn config(address: SocketAddr, public_key: sign::PublicKey) -> HbbrConfig {
        HbbrConfig {
            listen: address,
            authority_id: "relay".into(),
            tls_cert_chain_pem: Default::default(),
            tls_private_key_pem: Default::default(),
            issuer_id: "issuer".into(),
            issuer_public_key: public_key,
        }
    }

    impl Harness {
        fn start() -> Self {
            sodiumoxide::init().unwrap();
            let (public_key, key) = sign::gen_keypair();
            let (listener, trust) = local_endpoint();
            let address = listener.local_addr().unwrap();
            let warmup = Duration::from_secs(20);
            let listener = Listener {
                listener,
                state: Arc::new(State {
                    config: config(address, public_key),
                    registry: Mutex::new(
                        Registry::new(wall_time().unwrap() - warmup, Instant::now() - warmup)
                            .unwrap(),
                    ),
                    total_limiter: Limiter::new(1e9),
                }),
            };
            let (policy, _) = watch::channel(AddressPolicy {
                restricted: false,
                epoch: 0,
            });
            let watch = policy.clone();
            let task = tokio::spawn(async move {
                let mut tasks = JoinSet::new();
                listener.accept(&watch, &mut tasks).await.unwrap();
            });
            Self {
                address,
                trust,
                key,
                policy,
                task,
            }
        }

        fn claims(role: TransportRole, pairing: u8, nonce: u8) -> TransportAdmissionClaims {
            let issued_at = wall_time().unwrap().as_secs();
            TransportAdmissionClaims {
                version: VERSION,
                issuer: "issuer".into(),
                relay_audience: "relay".into(),
                pairing_id: vec![pairing; 16].into(),
                attempt_id: vec![0x71; 16].into(),
                role: role.into(),
                target: "target".into(),
                purpose: ConnType::FILE_TRANSFER.into(),
                allowed_leg_mask: QUIC_LEG_MASK,
                issued_at,
                expires: issued_at + ADMISSION_LIFETIME_SECS,
                nonce: vec![nonce; 16].into(),
                ..Default::default()
            }
        }

        async fn connect(
            &self,
            claims: &TransportAdmissionClaims,
            prefix: &[u8],
        ) -> (CloseOnDrop, AdmissionStream, relay_attachment::Payload) {
            let ticket = admission::sign_admission(claims, &self.key).unwrap();
            self.connect_ticket(id(&claims.attempt_id).unwrap(), ticket, prefix)
                .await
        }

        async fn connect_ticket(
            &self,
            attempt: Id,
            ticket: TransportAdmission,
            prefix: &[u8],
        ) -> (CloseOnDrop, AdmissionStream, relay_attachment::Payload) {
            let (leg, mut stream) = dial(
                bind(),
                self.address,
                "relay.test",
                &self.trust,
                TEST_TIMEOUT,
            )
            .await
            .unwrap();
            let leg = CloseOnDrop(leg);
            let redeem = attachment(
                attempt,
                relay_attachment::Payload::Redeem(RelayRedeem {
                    ticket: MessageField::some(ticket),
                    ..Default::default()
                }),
            )
            .unwrap();
            let mut bytes = BytesMut::new();
            let mut codec = BytesCodec::new();
            codec.set_max_packet_length(MAX_FRAME_BYTES);
            codec.encode(redeem, &mut bytes).unwrap();
            bytes.extend_from_slice(prefix);
            stream.write_all(&bytes).await.unwrap();
            let mut framed = Framed::new(stream, codec);
            let reply = timeout(TEST_TIMEOUT, framed.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let mut envelope = RendezvousMessage::parse_from_bytes(&reply)
                .unwrap()
                .take_relay_attachment();
            assert_eq!(envelope.version, VERSION);
            assert_eq!(envelope.attempt_id[..], attempt);
            (leg, framed, envelope.payload.take().unwrap())
        }

        async fn ready(
            &self,
            claims: &TransportAdmissionClaims,
            prefix: &[u8],
        ) -> (CloseOnDrop, AdmissionStream) {
            let (leg, mut stream, payload) = self.connect(claims, prefix).await;
            let relay_attachment::Payload::Ready(ready) = payload else {
                panic!("Expected Ready, got {payload:?}");
            };
            assert_eq!(ready.pairing_id, claims.pairing_id);
            assert_eq!(
                ready.local_leg.enum_value(),
                Ok(TransportLegKind::TRANSPORT_LEG_KIND_QUIC)
            );
            stream.codec_mut().set_raw();
            (leg, stream)
        }

        async fn refused(&self, claims: &TransportAdmissionClaims) {
            let (_, _, payload) = self.connect(claims, b"").await;
            assert!(
                matches!(payload, relay_attachment::Payload::Refused(refused)
                if refused.status.enum_value() == Ok(TransportStatus::TRANSPORT_STATUS_REFUSED))
            );
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    #[tokio::test]
    async fn pairs_only_complementary_live_legs_and_forwards_read_ahead() {
        let relay = Harness::start();
        let mut viewer = Harness::claims(VIEWER, 1, 1);
        viewer.negotiated_peer_features = Some(0x11);
        let mut host = Harness::claims(HOST, 1, 2);
        host.negotiated_peer_features = viewer.negotiated_peer_features;
        relay.refused(&host).await;
        let mut wrong_audience = viewer.clone();
        wrong_audience.relay_audience = "other-relay".into();
        relay.refused(&wrong_audience).await;
        let mut wrong_leg = viewer.clone();
        wrong_leg.allowed_leg_mask = 2;
        let encoded = wrong_leg.write_to_bytes().unwrap();
        let input = [b"RustDesk relay admission v1\0".as_slice(), &encoded].concat();
        let ticket = TransportAdmission {
            claims: encoded.into(),
            signature: sign::sign_detached(&input, &relay.key)
                .to_bytes()
                .to_vec()
                .into(),
            ..Default::default()
        };
        let (_, _, reply) = relay
            .connect_ticket(id(&viewer.attempt_id).unwrap(), ticket, b"")
            .await;
        assert!(matches!(reply, relay_attachment::Payload::Refused(_)));

        let mut duplicate = Harness::claims(VIEWER, 1, 3);
        duplicate.negotiated_peer_features = viewer.negotiated_peer_features;
        let (first, second) = tokio::join!(
            relay.connect(&viewer, b"viewer-preface"),
            relay.connect(&duplicate, b"viewer-preface")
        );
        let ((viewer_leg, mut viewer_wire, winner), loser, spent) =
            if matches!(first.2, relay_attachment::Payload::Ready(_)) {
                (first, second, &viewer)
            } else {
                (second, first, &duplicate)
            };
        assert!(matches!(winner, relay_attachment::Payload::Ready(_)));
        assert!(matches!(loser.2, relay_attachment::Payload::Refused(_)));
        drop(loser);
        viewer_wire.codec_mut().set_raw();
        let mut wrong_purpose = host.clone();
        wrong_purpose.purpose = ConnType::DEFAULT_CONN.into();
        relay.refused(&wrong_purpose).await;
        let mut wrong_peer_profile = host.clone();
        wrong_peer_profile.negotiated_peer_features = None;
        relay.refused(&wrong_peer_profile).await;
        let (_host_leg, mut host_wire) = relay.ready(&host, b"host-preface").await;
        relay.refused(&Harness::claims(VIEWER, 1, 4)).await;
        let (to_viewer, to_host) = timeout(TEST_TIMEOUT, async {
            tokio::join!(viewer_wire.next(), host_wire.next())
        })
        .await
        .unwrap();
        assert_eq!(&to_viewer.unwrap().unwrap()[..], b"host-preface");
        assert_eq!(&to_host.unwrap().unwrap()[..], b"viewer-preface");
        drop(viewer_leg);
        relay.refused(spent).await;
        relay.refused(&host).await;

        let (viewer_leg, _) = relay.ready(&Harness::claims(VIEWER, 2, 10), b"").await;
        drop(viewer_leg);
        relay.refused(&Harness::claims(HOST, 2, 11)).await;
    }

    #[tokio::test]
    async fn forwards_the_last_chunk_after_graceful_fin() {
        let (listener, trust) = local_endpoint();
        let address = listener.local_addr().unwrap();
        let relay = async {
            listener.next_incoming().await.unwrap().retry().unwrap();
            let (leg, stream) = listener
                .next_incoming()
                .await
                .unwrap()
                .accept(TEST_TIMEOUT, TEST_TIMEOUT)
                .await
                .unwrap();
            let (mut source, mut sink) = stream.into_parts();
            let mut buf = [0; 16];
            let count = source.read(&mut buf).await.unwrap().unwrap();
            assert!(matches!(
                source.received_reset().now_or_never(),
                Some(Ok(None))
            ));
            let (_policy, changes) = watch::channel(AddressPolicy {
                restricted: false,
                epoch: 0,
            });
            let route = RouteLease::acquire(changes).unwrap();
            let limits = PairLimits::new(Limiter::new(1e9));
            forward(&mut source, &mut sink, &buf[..count], &limits, &route)
                .await
                .unwrap();
            leg.closed().await;
        };
        let peer = async {
            let (leg, stream) = dial(bind(), address, "relay.test", &trust, TEST_TIMEOUT)
                .await
                .unwrap();
            let (mut receive, mut send) = stream.into_parts();
            send.write_all(b"tail").await.unwrap();
            send.finish().unwrap();
            let mut reply = [0; 4];
            receive.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"tail");
            leg.close();
        };
        timeout(TEST_TIMEOUT, async {
            tokio::join!(relay, peer);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn cancellation_releases_pending_quota_and_ends_blocked_pairs() {
        let relay = Harness::start();
        let mut pending = Vec::new();
        for index in 1..=MAX_PER_IP as u8 {
            pending.push(
                relay
                    .ready(&Harness::claims(VIEWER, index, index), b"")
                    .await,
            );
        }
        assert!(dial(
            bind(),
            relay.address,
            "relay.test",
            &relay.trust,
            TEST_TIMEOUT
        )
        .await
        .is_err());

        // A short-lived rule change must fence the old legs after removal too.
        change_address_policy(&relay.policy, true);
        change_address_policy(&relay.policy, false);
        timeout(TEST_TIMEOUT, async {
            for (leg, _) in pending {
                leg.0.closed().await;
            }
        })
        .await
        .unwrap();

        let bulk = vec![1; 512 * 1024];
        for (pairing, change_policy) in [(10, true), (12, false)] {
            let (viewer, viewer_wire) = relay
                .ready(&Harness::claims(VIEWER, pairing, pairing), b"")
                .await;
            let (host, mut host_wire) = relay
                .ready(&Harness::claims(HOST, pairing, pairing + 1), b"")
                .await;
            let (mut viewer_rx, mut viewer_tx) = viewer_wire.into_parts().io.into_parts();
            assert!(
                timeout(Duration::from_millis(100), viewer_tx.write_all(&bulk))
                    .await
                    .is_err()
            );
            host_wire.get_mut().write_all(b"ctrl").await.unwrap();
            let mut data = [0; 4];
            timeout(TEST_TIMEOUT, viewer_rx.read_exact(&mut data))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&data, b"ctrl");

            if change_policy {
                change_address_policy(&relay.policy, true);
            } else {
                viewer_tx.reset(0u8.into()).unwrap();
            }
            timeout(Duration::from_millis(250), async {
                tokio::join!(viewer.0.closed(), host.0.closed());
            })
            .await
            .unwrap();
            change_address_policy(&relay.policy, false);
        }
    }

    #[test]
    fn replay_and_restart_cutoff_survive_skew_and_legacy_key_must_match() {
        let now = Instant::now();
        let wall = Duration::from_millis(1_000_001);
        let mut registry = Registry::new(wall, now).unwrap();
        assert!(!registry.clock.ready(Duration::from_secs(1012), now));
        assert!(registry
            .clock
            .ready(Duration::from_secs(1012), now + Duration::from_secs(12)));
        let nonce = [3; 16];
        registry.spend(nonce, 1035);
        registry
            .observe(
                Duration::from_millis(1_034_999),
                now + Duration::from_secs(35),
            )
            .unwrap();
        assert!(registry.check_unspent(&nonce).is_err());
        registry
            .observe(Duration::from_secs(1035), now + Duration::from_secs(35))
            .unwrap();
        assert!(registry.check_unspent(&nonce).is_ok());
        registry
            .observe(Duration::from_secs(1020), now + Duration::from_secs(36))
            .unwrap();
        assert!(registry.clock.cutoff >= 1040);
        assert!(!registry
            .clock
            .ready(Duration::from_secs(1044), now + Duration::from_secs(60)));

        sodiumoxide::init().unwrap();
        let (pk, _) = sign::gen_keypair();
        let config = config("127.0.0.1:0".parse().unwrap(), pk);
        assert!(compatible_relay_key("", &config));
        assert!(compatible_relay_key(&STANDARD.encode(pk.as_ref()), &config));
        assert!(!compatible_relay_key("arbitrary-license-key", &config));
    }
}
