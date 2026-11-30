use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;

pub(super) type Writer = mpsc::Sender<RendezvousMessage>;
pub(super) type Ticket = [u8; 16];
const MAX_REGISTRATIONS: usize = 16_384;
const MAX_OFFERS: usize = 1024;
const OFFER_LIFETIME: Duration = Duration::from_secs(30);
const MAX_ENDPOINT: usize = 128 * 1024;

#[derive(Default)]
pub(super) struct Signaling {
    registrations: HashMap<String, Registration>,
    offers: HashMap<Ticket, Offer>,
}

struct Registration {
    addr: SocketAddr,
    writer: Writer,
    supports_ticket: bool,
}

struct Offer {
    key: String,
    target: String,
    controller: Writer,
    receiver: Writer,
    return_addr: Bytes,
    expires: Instant,
    remaining: [u16; 2],
}

#[derive(Deserialize)]
struct Endpoint {
    #[serde(rename = "type")]
    kind: String,
    sdp: String,
}

pub(super) fn fingerprint(endpoint: &str, kind: &str) -> Option<String> {
    if endpoint.len() > MAX_ENDPOINT {
        return None;
    }
    let bytes = STANDARD.decode(endpoint.strip_prefix("webrtc://")?).ok()?;
    let desc: Endpoint = serde_json::from_slice(&bytes).ok()?;
    if desc.kind != kind {
        return None;
    }
    // rustdesk uses the offer's DTLS fingerprint as its wire ICE session key.
    let key = desc
        .sdp
        .lines()
        .find_map(|line| line.strip_prefix("a=fingerprint:"))?;
    let digest = key.strip_prefix("sha-256 ")?;
    if digest.len() != 95
        || !digest
            .split(':')
            .all(|octet| octet.len() == 2 && octet.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    Some(key.to_owned())
}

pub(super) fn trusted_wss_origin(
    peer: SocketAddr,
    proxy: Option<IpAddr>,
    scheme: Option<&str>,
    ip: Option<&str>,
    port: Option<&str>,
) -> Option<SocketAddr> {
    if Some(try_into_v4(peer).ip()) != proxy || !matches!(scheme, Some("https" | "wss")) {
        return None;
    }
    Some(SocketAddr::new(
        ip?.parse().ok()?,
        port.map(str::parse).transpose().ok()?.unwrap_or(0),
    ))
}

impl Signaling {
    pub(super) fn register(
        &mut self,
        id: &str,
        addr: SocketAddr,
        writer: &Writer,
        supports_ticket: bool,
    ) -> bool {
        if self.registrations.len() >= MAX_REGISTRATIONS && !self.registrations.contains_key(id) {
            return false;
        }
        if let Some(previous) = self.registrations.insert(
            id.to_owned(),
            Registration {
                addr,
                writer: writer.clone(),
                supports_ticket,
            },
        ) {
            if !previous.writer.same_channel(writer) || !supports_ticket {
                self.offers
                    .retain(|_, offer| !offer.receiver.same_channel(&previous.writer));
            }
        }
        true
    }

    pub(super) fn registered(&self, id: &str, addr: SocketAddr) -> Option<&Writer> {
        self.registrations
            .get(id)
            .filter(|r| r.addr == addr)
            .map(|r| &r.writer)
    }

    pub(super) fn unregister(&mut self, id: &str, writer: &Writer) -> bool {
        if self
            .registrations
            .get(id)
            .is_some_and(|r| r.writer.same_channel(writer))
        {
            self.registrations.remove(id);
            self.offers
                .retain(|_, offer| !offer.receiver.same_channel(writer));
            true
        } else {
            false
        }
    }

    pub(super) fn expire(&mut self) {
        self.offers
            .retain(|_, offer| offer.expires > Instant::now());
    }

    pub(super) fn offer(
        &mut self,
        previous: Option<Ticket>,
        controller: &Writer,
        id: &str,
        peer_addr: SocketAddr,
        addr: SocketAddr,
        key: String,
    ) -> Option<(Ticket, Bytes)> {
        let registration = self.registrations.get(id)?;
        if !registration.supports_ticket || registration.addr != peer_addr {
            return None;
        }
        if let Some((ticket, offer)) =
            previous.and_then(|ticket| self.offers.get(&ticket).map(|o| (ticket, o)))
        {
            if offer.controller.same_channel(controller)
                && offer.receiver.same_channel(&registration.writer)
                && offer.target == id
                && offer.key == key
                && offer.expires > Instant::now()
            {
                return Some((ticket, offer.return_addr.clone()));
            }
        }
        if let Some(previous) = previous {
            self.offers.remove(&previous);
        }
        // The receiving client indexes its inbound ICE by fingerprint. A second
        // controller cannot share that receiver-side slot.
        if self.offers.len() >= MAX_OFFERS
            || self
                .offers
                .values()
                .any(|o| o.target == id && o.key == key && o.expires > Instant::now())
        {
            return None;
        }
        let ticket = hbb_common::rand::random::<Ticket>();
        let return_addr: Bytes = AddrMangle::encode(addr).into();
        self.offers.insert(
            ticket,
            Offer {
                key,
                target: id.to_owned(),
                controller: controller.clone(),
                receiver: registration.writer.clone(),
                return_addr: return_addr.clone(),
                expires: Instant::now() + OFFER_LIFETIME,
                remaining: [128; 2],
            },
        );
        Some((ticket, return_addr))
    }

    fn live(&self, ticket: &[u8]) -> Option<&Offer> {
        let ticket: &Ticket = ticket.try_into().ok()?;
        self.offers
            .get(ticket)
            .filter(|offer| offer.expires > Instant::now())
    }

    pub(super) fn offer_receiver(&self, ticket: &[u8]) -> Option<&Writer> {
        self.live(ticket).map(|offer| &offer.receiver)
    }

    pub(super) fn is_protected_return(&self, route: &[u8]) -> bool {
        self.offers
            .values()
            .any(|offer| offer.return_addr.as_ref() == route && offer.expires > Instant::now())
    }

    pub(super) fn finish(&mut self, ticket: Ticket) {
        self.offers.remove(&ticket);
    }

    pub(super) fn answer(&self, ticket: &[u8], addr: &[u8], id: &str) -> Option<Writer> {
        let offer = self.live(ticket)?;
        (offer.return_addr.as_ref() == addr && offer.target == id).then(|| offer.controller.clone())
    }

    pub(super) fn ice(
        &mut self,
        active: Option<Ticket>,
        from: &Writer,
        ice: &IceCandidate,
    ) -> Option<Writer> {
        if ice.candidate.len() > 4096 || ice.candidate.is_empty() {
            return None;
        }
        let from_controller = ice.webrtc_signaling_ticket.is_empty() && ice.socket_addr.is_empty();
        let ticket = if from_controller {
            active?
        } else {
            ice.webrtc_signaling_ticket.as_ref().try_into().ok()?
        };
        let offer = self.offers.get_mut(&ticket)?;
        if offer.key != ice.session_key || offer.expires <= Instant::now() {
            return None;
        }
        let destination =
            if from_controller && offer.target == ice.id && offer.controller.same_channel(from) {
                &offer.receiver
            } else if !from_controller && ice.id.is_empty() && ice.socket_addr == offer.return_addr
            {
                &offer.controller
            } else {
                return None;
            };
        let remaining = &mut offer.remaining[usize::from(from_controller)];
        *remaining = remaining.checked_sub(1)?;
        Some(destination.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replacement_at_the_same_proxy_address_cannot_receive_a_pending_offer() {
        let mut routes = Signaling::default();
        let (old, _old_rx) = mpsc::channel(4);
        let (new, _new_rx) = mpsc::channel(4);
        let (controller, _controller_rx) = mpsc::channel(4);
        let target = "[2001:db8::1]:0".parse().unwrap();
        routes.register("target", target, &old, true);
        let (ticket, _) = routes
            .offer(
                None,
                &controller,
                "target",
                target,
                "[::1]:8002".parse().unwrap(),
                "fingerprint".into(),
            )
            .unwrap();
        assert!(routes.offer_receiver(&ticket).unwrap().same_channel(&old));
        routes.register("target", target, &new, true);
        assert!(routes.offer_receiver(&ticket).is_none());
    }

    #[test]
    fn expired_offer_cannot_deliver_an_answer_or_candidates() {
        let mut routes = Signaling::default();
        let (controller, _controller_rx) = mpsc::channel(4);
        let (peer, _peer_rx) = mpsc::channel(4);
        let peer_addr = "[::1]:8001".parse().unwrap();
        let controller_addr = "[::1]:8002".parse().unwrap();
        routes.register("receiver", peer_addr, &peer, true);
        let (ticket, addr) = routes
            .offer(
                None,
                &controller,
                "receiver",
                peer_addr,
                controller_addr,
                "fingerprint".into(),
            )
            .unwrap();
        routes.offers.get_mut(&ticket).unwrap().expires = Instant::now();
        assert!(routes.answer(&ticket, &addr, "receiver").is_none());
        let candidate = IceCandidate {
            session_key: "fingerprint".into(),
            id: "receiver".into(),
            candidate: "candidate".into(),
            ..Default::default()
        };
        assert!(routes.ice(Some(ticket), &controller, &candidate).is_none());
        routes.expire();
        assert!(routes.answer(&ticket, &addr, "receiver").is_none());
    }
}
