# Rendezvous signaling

An initiating RustDesk client sends its WebRTC offer over hbbs TCP with KXv1 or a verified WSS connection. The receiving client must maintain a KXv1 TCP or verified WSS registration and advertise `supports_webrtc_signaling_ticket`. An older controller that already sends the offer and ICE fingerprint can use this path with an upgraded receiver.

For a receiver using UDP registration or an older receiver, hbbs sends the ordinary LAN, punch or relay request. A server-enforced relay policy also uses this path. A WebRTC offer uses a zero UDP punch port because a nonzero port tells the receiver to send its answer in a UDP packet. Native IPv6 and relay information still travel in the protected request.

hbbs creates a random 16-byte ticket for each approved offer. The receiver copies it into its answer and return ICE messages, including answers sent with a relay response. hbbs checks the original return address and the ticket before choosing the controller's stream. Controller ICE must come from that stream and match the offered fingerprint and target ID. Tickets expire after 30 seconds and are invalidated when the controller or registered receiver disconnects. The server admits up to 1,024 offers and forwards up to 128 candidates of 4 KiB in each direction per offer.

## Transport V1 Files recovery

An HBBS Transport V1 offer advertises Files-only recovery support with `service_features` bit `0x08`. A host can then sign a registration with peer features `0x21` and exactly one entry each for Desktop and Files. HBBS verifies the original registration bytes and uses `0x11` for Files and `0x01` for Desktop before selecting a profile with the viewer. Viewers continue to advertise `0x01` for base QUIC or `0x11` for QUIC with recovery. The signed admission tickets carry `0x11` only when both peers select recovery. Base QUIC tickets omit the selection field.

## WSS behind a TLS proxy

Set `HBBS_TRUSTED_WSS_PROXY` to the exact IP address of the TLS proxy that connects to hbbs. Bind or firewall the WebSocket backend so only that proxy can reach it. Have the proxy overwrite the following headers on every upgrade using values from the connection it accepted.

| Header | Value |
|---|---|
| `X-Forwarded-Proto` | `https` or `wss` on the TLS listener |
| `X-Real-IP` | The client's IP address |
| `X-Real-Port` | The client's TCP source port (required for classic rendezvous) |

Forward the original client source port for classic punch, relay and fallback to stock receivers. If the proxy omits the port, hbbs can still route ticketed WebRTC signaling to the original controller stream. It refuses classic requests and discards late classic replies addressed to port zero. Plain WebSocket connections only support classic rendezvous and need a nonzero return port.

## Switch sides with login required

The controlling device registers a verifier for its switch UUID at `POST /api/switch-grant`, signed with the device key registered for its RustDesk ID. Both the API and hbbs must use the same peer database. When the signature is valid but the timestamp differs by more than 30 seconds, the API returns its Unix time so the device can sign once more.

The grant authorizes remote desktop rendezvous to that one device for ten seconds. The reverse controller can retry the punch or relay on a new protected connection from the same source IP during that window. KXv0 remains available for classic rendezvous. Switch-grant redemption requires KXv1 or verified WSS. A stock relay request without the configured license key needs a preceding authorized punch. A repeat of the signed registration preserves its original deadline. The receiving client checks and consumes the original switch UUID during peer login. The wire request identifies the target and connection type. It carries no independent proof of the reverse controller's device identity.
