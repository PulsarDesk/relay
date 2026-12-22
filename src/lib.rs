//! Pulsar relay / rendezvous server.
//!
//! Responsibilities:
//! 1. **Identity** — assign each device a unique 9-digit [`DeviceId`] + auth [`Token`]
//!    on registration (this is where a device's ID "comes from").
//! 2. **Rendezvous** — when a requester wants to reach a target, hand each side the
//!    other's observed public address so they can **hole-punch a direct P2P path**.
//! 3. **Relay fallback** — if P2P fails, forward already-encrypted payloads between
//!    the two peers ([`ClientMsg::RelayData`]). The relay never holds session keys.
//!
//! The server is a single-task UDP event loop, so its state needs no locking.

use std::net::{IpAddr, SocketAddr};

// B12: ahash for the hot registry/meter maps. AHashMap is randomly seeded
// per process, so they stay DoS-resistant against an attacker who picks colliding
// SessionIds (the reason we do NOT use a deterministic FxHash here) while being
// faster than the std SipHash default on this single-task hot path.
use ahash::AHashMap;

use pulsar_proto::{
	decode_client, encode, encode_session, ClientMsg, DeviceId, ErrCode, PublicKey, RegisterExt,
	RelayMsg, SessionExt, SessionId, Token, MAX_DATAGRAM, PROTOCOL_VERSION,
};
use tokio::net::UdpSocket;
use tokio::time::{Duration, Instant};

mod auth;
mod limits;
mod registry;
mod stats;

pub use stats::{serve_stats, RelayStats};

use auth::AuthCheck;
pub use auth::{
	base32_decode, base32_encode, enrollment_from_secret, generate_totp, otpauth_uri, RelayAuth,
	TotpEnrollment,
};
pub use limits::{parse_rate, parse_size, Limits};
use limits::{source_net, AuthThrottle, Meter, METER_TTL};
use registry::{Devices, Sessions};
pub use registry::{
	DEFAULT_MAX_DEVICES_PER_SOURCE, MAX_SESSIONS, MAX_SESSIONS_PER_DEVICE,
	MAX_SESSIONS_PER_DEVICE_BUSY, MAX_SESSIONS_PER_SOURCE_BUSY,
};

/// How long a device may go without a heartbeat before it's reaped.
pub const DEVICE_TTL: Duration = Duration::from_secs(30);
/// How long a rendezvous session lingers without traffic.
pub const SESSION_TTL: Duration = Duration::from_secs(120);
/// How many derived candidates [`Relay::register`] checks for a device's own live entry
/// before it settles on the first free one (see [`Relay::derive_id`]). Collisions between
/// two ONLINE devices are rare (~n²/1.8e9 pairs), so the first candidate is almost always it.
const ID_CANDIDATES: u32 = 8;
/// Hard cap on a stored device name (the attacker-controlled `ClientMsg::Register.name`).
/// Registration is unauthenticated, so without a cap a flood of huge names multiplies the
/// per-entry memory of `devices`. Names are only ever a short human label,
/// so anything longer is truncated (on a char boundary) before it's stored.
pub const MAX_NAME_LEN: usize = 64;
/// Hard upper bound on a single `RelayData` payload the relay will forward,
/// enforced UNCONDITIONALLY — independent of the (default-off) operator bandwidth
/// limiter. Without this the relay is a full-rate UDP reflector: any session member
/// can have us blast arbitrarily large datagrams at the other peer.
///
/// The bound must accommodate the worst-case legitimate `DataMsg`: the identity
/// avatar (≤ `MAX_AVATAR_BYTES` = 14 000 raw bytes, defined in `src-tauri/src/avatar.rs`).
/// `DataMsg` is serialized with `serde_json`, which encodes a `Vec<u8>` as a JSON
/// decimal-number array — roughly 3.57–4 chars per byte for arbitrary binary data —
/// so 14 000 raw bytes expand to ≈ 50–56 KB of JSON.  Add ChaCha20-Poly1305 seal
/// (+16 bytes) and bincode `PeerMsg::Data` / `RelayData` framing (tens of bytes) and
/// the sealed payload the relay sees is ≈ 57 KB at most.  64 KB gives a comfortable
/// margin while still capping the reflection/amplification surface below a single UDP
/// maximum (65 507 bytes).  On the relay-fallback path the encrypted A/V stream IS
/// forwarded through the relay too (as `RelayData` — which is why the per-session rate
/// cap / encoder hint exists), but it is sent in MTU-sized datagrams that stay far below
/// this cap; the bound is therefore driven by the largest single control `DataMsg` (the
/// avatar), not by media.  Oversized datagrams are dropped (UDP — the sender's stream adapts).
pub const MAX_RELAY_PAYLOAD: usize = 64 * 1024; // 64 KB — covers JSON-expanded avatar/cursor DataMsgs
/// Hard upper bound on the `hello` handshake blob a `ClientMsg::Connect` may carry, enforced
/// UNCONDITIONALLY (independent of the default-off operator bandwidth limiter). The relay
/// forwards this attacker-controllable blob verbatim inside a `RelayMsg::Incoming` to the
/// target's address, so without a cap any registered device can have us emit a large,
/// hello-padded datagram at a third party — a reflection/amplification primitive. A legitimate
/// `hello` is only `pubkey(32) || salt(32) || optional LAN candidate(6)` ≈ 70 bytes; one
/// MTU-safe datagram leaves ample headroom for that plus any future handshake extension while
/// keeping the forwarded `Incoming` close to the size of the `Connect` that triggered it (no
/// meaningful amplification). Oversized Connects are dropped (UDP — the sender adapts).
pub const MAX_HELLO_LEN: usize = MAX_DATAGRAM;

/// Below this effective receive buffer the relay drops bursts (see [`Relay::bind`]).
const MIN_RECV_BUF: usize = 1 << 20;

/// The usable size of a socket buffer `SO_RCVBUF` reported: Linux (and Android) report it doubled.
fn effective_buf(reported: usize) -> usize {
	// Android too: the relay also runs embedded in the mobile app (local relay), on the same
	// kernel accounting.
	if cfg!(any(target_os = "linux", target_os = "android")) {
		reported / 2
	} else {
		reported
	}
}

/// HMAC key used when the operator sets no ID secret: IDs stay stable across restarts, but
/// are computable by anyone (fine for a LAN / embedded relay).
const DEFAULT_ID_KEY: [u8; 32] = *b"pulsar-relay-default-id-key-v1!!";

/// Sent with [`ErrCode::BadAuth`] while a source is over the login limit. Clients compare this
/// text to tell it from a wrong credential: keep it.
const TOO_MANY_ATTEMPTS: &str = "too many attempts, try again later";

/// Don't log the same session's address moves more often than this.
const MOVE_LOG_EVERY: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
struct Device {
	addr: SocketAddr,
	token: Token,
	#[allow(dead_code)]
	pubkey: PublicKey,
	#[allow(dead_code)]
	name: Option<String>,
	last_seen: Instant,
	/// Registered with a valid proof of possession of `pubkey`. A proven device can't be
	/// displaced by a registration that carries no proof.
	proven: bool,
	/// The network it registered from (see `limits::source_net`), for the per-source cap.
	source: IpAddr,
	/// The address its sessions were last moved to by a heartbeat, and when.
	synced: SocketAddr,
	synced_at: Option<Instant>,
}

#[derive(Debug, Clone)]
struct Session {
	requester: DeviceId,
	requester_addr: SocketAddr,
	/// The network the requester registered from, for the per-source cap. Not taken from the
	/// Connect: only the registration's reply shows that the address is real.
	source: IpAddr,
	target: DeviceId,
	target_addr: SocketAddr,
	last_seen: Instant,
	/// When a member's address was last moved (see `rebind_member`), for log rate-limiting.
	moved_at: Option<Instant>,
	/// When each member's address last moved: [requester, target] (see `rebind_member`).
	member_moved: [Option<Instant>; 2],
	/// When this session last forwarded data through the relay (None = rendezvous only,
	/// e.g. the peers went direct). Feeds the relayed-session count in [`RelayStats`].
	relayed_at: Option<Instant>,
}

/// A session counts as relaying while it forwarded data within this window.
pub const RELAYED_RECENTLY: Duration = Duration::from_secs(15);

/// A session member's relay address moves at most this often (see [`rebind_member`]).
const MIN_MOVE_GAP: Duration = Duration::from_secs(1);

/// Move session member `id`'s relay address to `from` (it roamed: Wi-Fi ↔ LTE, a CGNAT port
/// remap, a rebinding NAT after sleep). Only callers that checked the device's relay token run
/// this, so an OFF-path sender cannot redirect a session. An ON-path observer (the same café
/// Wi-Fi as one member) can capture a datagram with the token and replay it from its own
/// address; it gets only ciphertext, but the real member's traffic goes astray until that
/// member sends again. A member moves at most once per [`MIN_MOVE_GAP`], so a replayer cannot
/// keep a session pinned to itself: the real member's next datagram after the gap takes it
/// back. Returns the old address on a move; `None` when nothing moved (not a member, the same
/// address, or a move within the gap).
fn rebind_member(
	sess: &mut Session,
	id: DeviceId,
	from: SocketAddr,
	now: Instant,
) -> Option<SocketAddr> {
	let (addr, slot) = if id == sess.requester {
		(&mut sess.requester_addr, 0)
	} else if id == sess.target {
		(&mut sess.target_addr, 1)
	} else {
		return None;
	};
	if *addr == from {
		return None;
	}
	if sess.member_moved[slot].is_some_and(|t| now.duration_since(t) < MIN_MOVE_GAP) {
		return None;
	}
	sess.member_moved[slot] = Some(now);
	Some(std::mem::replace(addr, from))
}

/// The relay server. Build with [`Relay::bind`], then drive with [`Relay::run`].
pub struct Relay {
	sock: UdpSocket,
	// B12: ahash-backed maps below (AHashMap) — randomly seeded so an attacker
	// can't grief us with colliding keys, but faster than std SipHash on the hot path.
	devices: Devices,
	sessions: Sessions,
	/// HMAC key that derives a device's 9-digit ID from its public key (see
	/// [`Self::derive_id`]). Stateless: the same key gives every device the same ID after a
	/// restart or an upgrade, with no pubkey→id table to keep or persist. Default: a fixed
	/// public key (stable IDs, but anyone can compute them); a public relay sets its own
	/// secret with [`Self::with_id_secret`] so an ID can't be targeted by grinding keypairs.
	id_key: [u8; 32],
	/// Mixed into the access-key signature, from the same operator secret as `id_key`
	/// ([`Self::with_id_secret`]). `None` = keys are signed from the credentials alone.
	key_secret: Option<[u8; 32]>,
	/// Refuse registrations without a proof of key possession (`--require-pop`).
	require_pop: bool,
	/// Operator bandwidth limits (default: unlimited — see [`Limits`]).
	limits: Limits,
	/// Operator authentication policy (default: open — no password/TOTP, E2E not forced).
	/// See [`RelayAuth`].
	auth: RelayAuth,
	/// Random per-process secret keying the stateless challenge nonce. Never leaves the
	/// relay; regenerated on restart (a restart just re-challenges in-flight registrations).
	server_secret: [u8; 32],
	/// Brute-force limit on the interactive relay credentials.
	auth_throttle: AuthThrottle,
	/// Per-device + per-IP rate/volume meters (only populated when a limit is set).
	user_meters: AHashMap<DeviceId, Meter>,
	ip_meters: AHashMap<IpAddr, Meter>,
	/// Per-SESSION rate/volume meters (only when `per_session_*` is set). Keyed by the
	/// relay SessionId so each session is metered independently of the device's other
	/// sessions. Reaped by gc() like the other meter maps.
	session_meters: AHashMap<SessionId, Meter>,
	/// B6: reusable serialization buffer for the RelayData forward path, so the hottest
	/// path doesn't heap-allocate a fresh Vec per forwarded datagram. Only ever touched by
	/// the single-task event loop, so it needs no locking.
	scratch: Vec<u8>,
	/// Server-wide totals (no per-device data), read by the optional stats endpoint.
	stats: std::sync::Arc<RelayStats>,
}

impl Relay {
	/// Bind the relay's UDP socket. Pass `127.0.0.1:0` in tests to get an ephemeral port.
	pub async fn bind(addr: SocketAddr) -> std::io::Result<Self> {
		// A9: build the UDP socket via socket2 so we can enlarge the kernel buffers BEFORE
		// bind. The default SO_RCVBUF (~208 KB on Linux) overflows under a burst across many
		// sessions or a brief scheduling hiccup and silently drops relayed datagrams; a roomy
		// recv buffer (plus a smaller send buffer) absorbs those bursts. The kernel clamps the
		// request to net.core.rmem_max/wmem_max, so we log the size we actually got. The
		// buffer-size sets are best-effort (a platform may reject the exact value) — only
		// socket creation / nonblocking / bind failures are fatal.
		let sock2 = socket2::Socket::new(
			socket2::Domain::for_address(addr),
			socket2::Type::DGRAM,
			Some(socket2::Protocol::UDP),
		)?;
		let _ = sock2.set_recv_buffer_size(8 << 20); // request 8 MiB recv buffer
		let _ = sock2.set_send_buffer_size(4 << 20); // request 4 MiB send buffer
		sock2.set_nonblocking(true)?; // tokio's UdpSocket::from_std requires non-blocking
		sock2.bind(&addr.into())?;
		match sock2.recv_buffer_size() {
			// Linux reports twice the usable size; a stock kernel clamps the 8 MiB request to
			// net.core.rmem_max = 208 KiB SILENTLY, and every burst over it is dropped (the
			// sessions see it as network loss). Say so loudly, with the fix.
			Ok(sz) if effective_buf(sz) < MIN_RECV_BUF => tracing::warn!(
				%addr,
				recv_buf = effective_buf(sz),
				"relay UDP receive buffer is under 1 MiB: bursts will be dropped by the kernel — on the \
				 relay HOST run `sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216` \
				 (persist it in /etc/sysctl.d; a container cannot raise it), see docs/agents/operations.md"
			),
			Ok(sz) => tracing::info!(%addr, recv_buf = effective_buf(sz), "relay UDP socket bound"),
			Err(e) => {
				tracing::warn!(%addr, "relay UDP socket bound (recv_buffer_size query failed: {e})")
			}
		}
		let sock = UdpSocket::from_std(std::net::UdpSocket::from(sock2))?;
		let mut server_secret = [0u8; 32];
		rand::Rng::fill_bytes(&mut rand::rng(), &mut server_secret);
		Ok(Self {
			sock,
			devices: Devices::default(),
			sessions: Sessions::default(),
			id_key: DEFAULT_ID_KEY,
			key_secret: None,
			require_pop: false,
			limits: Limits::default(),
			auth: RelayAuth::default(),
			server_secret,
			auth_throttle: AuthThrottle::default(),
			user_meters: AHashMap::new(),
			ip_meters: AHashMap::new(),
			session_meters: AHashMap::new(),
			scratch: Vec::new(),
			stats: std::sync::Arc::new(RelayStats::default()),
		})
	}

	/// Apply operator bandwidth limits (builder; default is unlimited). Used by both the
	/// standalone `pulsar-relay` binary and the desktop app's `--relay` mode.
	pub fn with_limits(mut self, limits: Limits) -> Self {
		self.limits = limits;
		self.stats
			.set_session_caps(self.session_cap_kbps(), self.limits.per_session_total);
		self
	}

	/// Key device-ID derivation and the access-key signature with an operator secret (builder).
	/// Use a long random string; it is hashed to the HMAC keys. Keep it stable: changing it
	/// gives every device a new ID once, and on a relay with credentials every device has to
	/// log in once more.
	pub fn with_id_secret(mut self, secret: &[u8]) -> Self {
		use sha2::Digest;
		let mut h = sha2::Sha256::new();
		h.update(b"pulsar-relay-id-secret-v1");
		h.update(secret);
		self.id_key = h.finalize().into();
		self.key_secret = Some(auth::key_secret_from(secret));
		self
	}

	/// Devices that may be registered from one source address at once (IPv6: one /64); builder,
	/// default [`DEFAULT_MAX_DEVICES_PER_SOURCE`], 0 = unlimited. Raise it when a proxy in front
	/// of the relay makes every client appear under one address.
	pub fn with_max_devices_per_source(mut self, max: usize) -> Self {
		self.devices.max_per_source = max;
		self
	}

	/// Refuse every registration that doesn't prove possession of its key (builder; default
	/// off). Turn it on once clients that send the proof are the norm: older clients then
	/// get an "update required" error.
	pub fn with_require_pop(mut self, on: bool) -> Self {
		self.require_pop = on;
		self
	}

	/// Apply an operator authentication policy (builder; default is open). When a password
	/// and/or TOTP secret is set the relay challenges every registration; when `require_e2e`
	/// is set it advertises the E2E policy and refuses a Connect that isn't carrying a real
	/// handshake. Used by the standalone binary and the apps' relay-hosting modes.
	pub fn with_auth(mut self, auth: RelayAuth) -> Self {
		self.auth = auth;
		self
	}

	/// Current UNIX time in whole seconds (for the auth challenge/TOTP windows).
	fn unix_now() -> u64 {
		std::time::SystemTime::now()
			.duration_since(std::time::UNIX_EPOCH)
			.map(|d| d.as_secs())
			.unwrap_or(0)
	}

	/// The actual bound address (useful after binding to port 0).
	pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
		self.sock.local_addr()
	}

	/// Run the event loop forever (until the socket errors).
	pub async fn run(mut self) -> std::io::Result<()> {
		let mut buf = vec![0u8; 65_536];
		// A20: split the GC into two cadences. Devices/sessions expire on a tight 10s tick
		// (keeps the TTLs honest), but meter reaping — which walks potentially-large maps — runs on a slower 60s tick so that
		// O(n) sweep can't stall datagram forwarding on this single-task event loop.
		let mut gc_fast = tokio::time::interval(Duration::from_secs(10));
		let mut gc_slow = tokio::time::interval(Duration::from_secs(60));
		loop {
			tokio::select! {
				res = self.sock.recv_from(&mut buf) => {
					let (n, from) = match res {
						Ok(v) => v,
						// Per-peer noise, not a socket failure: on Windows an unconnected
						// UDP socket reports a prior send_to's ICMP port-unreachable as
						// ConnectionReset on the NEXT recv_from — any client that exits
						// mid-session would otherwise take the whole relay down.
						Err(e) if matches!(
							e.kind(),
							std::io::ErrorKind::ConnectionReset
								| std::io::ErrorKind::ConnectionRefused
						) => continue,
						Err(e) => return Err(e),
					};
					// One malformed datagram must never take the relay down.
					if let Some((bytes, to)) = self.handle(&buf[..n], from) {
						// The replies returned here are the rare ONE-SHOT control/rendezvous
						// datagrams (Registered / HeartbeatAck / Incoming / PeerFound / Error) —
						// tiny, infrequent, and NOT recoverable by stream adaptation or any
						// retransmission: the relay never resends them and connect()/register()
						// just time out (3s → TargetUnreachable / register failure). So unlike
						// the RelayData hot path — which uses non-blocking try_send_to inline in
						// handle() (see B6) precisely so a slow peer can't head-of-line block
						// recv_from, and where a WouldBlock drop is just UDP loss the stream
						// adapts to — deliver these with an awaited send_to. tokio awaits socket
						// writability, so a transient full SO_SNDBUF under heavy RelayData load
						// can't silently drop an unrelated peer's connection setup; awaiting a
						// handful of small control datagrams can't meaningfully stall the loop.
						if let Err(e) = self.sock.send_to(&bytes, to).await {
							tracing::debug!(%to, error = %e, "relay: control reply send failed");
						}
					}
				}
				_ = gc_fast.tick() => self.gc_devices_sessions(Self::now()),
				_ = gc_slow.tick() => self.gc(),
			}
		}
	}

	/// Server-wide counters; pass them to [`serve_stats`] to expose them.
	pub fn stats(&self) -> std::sync::Arc<RelayStats> {
		self.stats.clone()
	}

	/// Number of currently-registered devices (for metrics/tests).
	pub fn device_count(&self) -> usize {
		self.devices.len()
	}

	fn now() -> Instant {
		Instant::now()
	}

	/// Handle one datagram, returning an optional `(reply_bytes, dest)` to send.
	/// (Single reply keeps the hot path simple; multi-send cases send inline.)
	fn handle(&mut self, datagram: &[u8], from: SocketAddr) -> Option<(Vec<u8>, SocketAddr)> {
		let (msg, ext) = match decode_client(datagram) {
			Ok(m) => m,
			Err(_) => return None,
		};

		match msg {
			ClientMsg::Register {
				version,
				pubkey,
				name,
				auth: proof,
			} => {
				// Reject an incompatible wire version up front. The per-session handshake
				// blob format is version-specific (v2 added a 32-byte salt), so a mismatched
				// peer otherwise registers fine and the incompatibility only surfaces later
				// as a misleading rendezvous/handshake TIMEOUT.
				//
				// WIRE-COMPAT: we reply with `ErrCode::Protocol` (variant index 3, present
				// in ALL released builds) rather than `ErrCode::IncompatibleVersion` (variant
				// index 5, only in builds that already carry the new variant). An old client
				// that predates `IncompatibleVersion` cannot decode variant-index 5 at all —
				// bincode returns a hard error and `handle_datagram` silently drops the entire
				// datagram — so the "update required" path is unreachable and the old client
				// just sees a generic REGISTER_TIMEOUT instead. `Protocol` is decodable by
				// every existing build, so the old client at least fast-fails rather than
				// hanging. New clients (that carry `IncompatibleVersion`) decode `Protocol`
				// fine too and fail quickly via the `register_error` path.
				//
				// `IncompatibleVersion` is reserved for relay→client notifications where BOTH
				// ends are known to be new enough to decode it (a two-phase rollout: ship the
				// decoder first, only start emitting the code once it's universal).
				if version != PROTOCOL_VERSION {
					tracing::warn!(%from, version, expected = PROTOCOL_VERSION, "rejecting register: incompatible protocol version");
					return Some((
						Self::err(ErrCode::Protocol, "incompatible protocol version"),
						from,
					));
				}
				// DoS-throttle mitigation: rate-limit Register by source IP so an attacker
				// who knows a victim's public X25519 key (broadcast in every handshake + LAN
				// beacon) cannot flood Register{pubkey: victim_pubkey} to overwrite the live
				// device's addr/token and cause ID-takeover / heartbeat-flap DoS.
				// We use allow_signal (rate-only, no permanent volume lockout) so a legitimate
				// device that restarts and re-registers from a new IP is only throttled, not
				// permanently blocked. For a pubkey that is online the real DeviceId is used so the
				// per-user meter applies. For any other pubkey we use the
				// out-of-range sentinel DeviceId(0); allow_inner skips the per-user bucket for
				// sentinel values (0 < DeviceId::MIN), so only the per-IP axis is charged — the
				// meaningful bound for DoS. Without this guard every first-time registration
				// would drain the SAME DeviceId(0) user bucket, throttling all new devices
				// relay-wide when --user-rate is set without --ip-rate.
				// TODO: full proof-of-possession challenge/response is the complete fix — this
				// rate-limit only raises the cost of the attack, it does not prevent it.
				let provisional_id = self.live_id(&pubkey).unwrap_or(DeviceId(0));
				if !self.allow_signal(provisional_id, from.ip(), datagram.len().max(MAX_DATAGRAM)) {
					tracing::debug!(%from, "register rate-limited (DoS throttle)");
					return None;
				}
				// Proof of possession. Registration is otherwise unauthenticated and a device's
				// public key is no secret (it rides in every handshake and LAN beacon), so
				// without this anyone could register as any device and take its ID. A client
				// that sent a RegisterExt is challenged until it proves it holds the private
				// key; one that didn't (an older build) is let in unless the relay requires
				// the proof, but never over a device that proved it.
				let proven = match ext {
					Some(RegisterExt { pop: Some(p) })
						if auth::nonce_is_fresh(
							&self.server_secret,
							from.ip(),
							Self::unix_now(),
							&p.nonce,
						) =>
					{
						if !auth::pop_verify(&self.server_secret, &p.nonce, &pubkey, &p.mac) {
							tracing::warn!(%from, "register: proof of possession failed");
							return Some((
								Self::err(ErrCode::BadProof, "proof of key possession failed"),
								from,
							));
						}
						true
					}
					Some(_) => {
						let nonce =
							auth::challenge_nonce(&self.server_secret, from.ip(), Self::unix_now());
						let relay_pk = auth::pop_relay_pk(&self.server_secret, &nonce);
						return Some((encode(&RelayMsg::PopChallenge { nonce, relay_pk }), from));
					}
					None => false,
				};
				if !proven {
					if self.require_pop {
						return Some((
							Self::err(
								ErrCode::Protocol,
								"this relay requires an updated Pulsar (proof of key possession)",
							),
							from,
						));
					}
					if self
						.live_id(&pubkey)
						.and_then(|id| self.devices.get(&id))
						.is_some_and(|d| d.proven)
					{
						tracing::warn!(%from, "register: unproven registration for a proven online device refused");
						return Some((
							Self::err(ErrCode::Protocol, "device already registered"),
							from,
						));
					}
				}
				// v4 auth policy. An open relay (no password/TOTP) short-circuits to Ok and
				// behaves exactly as before. Otherwise the client must answer a challenge:
				// a missing/stale credential gets a fresh nonce (AuthRequired), a wrong one
				// gets BadAuth. The challenge nonce is stateless (see the auth module), so
				// there's nothing to track per client on this single-task loop.
				// `issue_key` is set when the device just satisfied the interactive factors:
				// it then gets a durable access key so it is never prompted again. A device
				// that authenticated WITH a key keeps the one it has (KeyOk).
				let mut issue_key = false;
				let now = Self::now();
				let mut proof = proof;
				// Without an operator secret, a password-only relay signs access keys from the
				// password alone, so an unknown key counts as a password guess: a source that
				// sent too many of them is asked to log in instead. Keys of the other relays
				// can't be computed from a guess.
				if self.key_secret.is_none() && self.auth.is_password_only() {
					if let Some(p) = proof.as_mut() {
						if let Some(key) = p.key.take() {
							if !self.auth_throttle.keys_blocked(from.ip(), proven, now) {
								if auth::key_is_valid(&self.auth, None, &key, &pubkey) {
									p.key = Some(key);
								} else {
									self.auth_throttle.key_failed(
										from.ip(),
										proven,
										(&pubkey, &key),
										now,
									);
								}
							}
						}
					}
				}
				let checked = auth::check(
					&self.auth,
					self.key_secret.as_ref(),
					proof.as_ref(),
					&self.server_secret,
					from.ip(),
					Self::unix_now(),
					&pubkey,
				);
				// Always-on limit on typed credentials. While a source is blocked, right and wrong
				// ones get the same answer.
				if self.auth.needs_credential()
					&& matches!(checked, AuthCheck::Ok | AuthCheck::Bad { .. })
				{
					if self.auth_throttle.blocked(from.ip(), now) {
						tracing::warn!(%from, "register: too many failed logins, not checked");
						return Some((Self::err(ErrCode::BadAuth, TOO_MANY_ATTEMPTS), from));
					}
					if let (AuthCheck::Bad { wrong_code }, Some(p)) = (&checked, &proof) {
						// The same code can be right in a later time step: the step is part of
						// the guess, so only a repeated datagram counts once.
						let guess = (p.nonce, p.password, &p.totp, Self::unix_now() / 30);
						self.auth_throttle
							.failed(from.ip(), guess, *wrong_code, now);
					}
				}
				match checked {
					AuthCheck::Ok => issue_key = self.auth.needs_credential(),
					AuthCheck::KeyOk => {}
					AuthCheck::Challenge { password, totp } => {
						let nonce =
							auth::challenge_nonce(&self.server_secret, from.ip(), Self::unix_now());
						tracing::debug!(%from, password, totp, "register: auth challenge issued");
						return Some((
							encode(&RelayMsg::AuthRequired {
								password,
								totp,
								nonce,
							}),
							from,
						));
					}
					AuthCheck::Bad { .. } => {
						tracing::warn!(%from, "register: auth failed (bad credential)");
						return Some((
							Self::err(ErrCode::BadAuth, "relay authentication failed"),
							from,
						));
					}
				}
				if !self
					.devices
					.admit(self.live_id(&pubkey), from.ip(), proven, now)
				{
					tracing::warn!(%from, proven, "register: too many devices from this address");
					return Some((
						Self::err(
							ErrCode::RelayFull,
							"too many devices are registered from this address",
						),
						from,
					));
				}
				let (id, token) = self.register_with(from, pubkey, name, proven);
				tracing::info!(%id, %from, "device registered");
				Some((
					encode(&RelayMsg::Registered {
						id,
						token,
						e2e_required: self.auth.require_e2e,
						// Hand out the durable access key on the registration that just
						// passed the password/2FA prompt, so the client can store it and
						// never prompt again (until the operator rotates the credentials).
						auth_key: issue_key.then(|| {
							auth::issue_key(
								&self.auth,
								self.key_secret.as_ref(),
								&pubkey,
								Self::unix_now(),
							)
						}),
					}),
					from,
				))
			}

			ClientMsg::Heartbeat { id, token } => {
				if self.authed(id, token) {
					let now = Self::now();
					let mut moved = false;
					if let Some(dev) = self.devices.get_mut(&id) {
						dev.addr = from;
						dev.last_seen = now;
						moved = dev.synced != from
							&& dev
								.synced_at
								.is_none_or(|t| now.duration_since(t) >= MIN_MOVE_GAP);
						if moved {
							dev.synced = from;
							dev.synced_at = Some(now);
						}
					}
					// The device's address changed (roaming / NAT remap): move its live relay
					// sessions too, so a side that only receives (no RelayData of its own yet)
					// gets its traffic again. Token-authenticated like the RelayData rebind;
					// walked only on a change, at most once per `MIN_MOVE_GAP`, and only over the
					// device's own sessions.
					if moved {
						self.sessions.for_device(id, |s| {
							rebind_member(s, id, from, now);
						});
						tracing::info!(%id, new = %from, "relay: device moved — its sessions follow");
					}
					tracing::debug!(%id, "heartbeat");
					Some((encode(&RelayMsg::HeartbeatAck), from))
				} else {
					Some((Self::err(ErrCode::NotRegistered, "unknown id/token"), from))
				}
			}

			ClientMsg::Connect {
				id,
				token,
				target,
				session,
				hello,
			} => {
				if !self.authed(id, token) {
					return Some((Self::err(ErrCode::BadToken, "auth failed"), from));
				}
				// Cap the attacker-controllable `hello` blob, enforced UNCONDITIONALLY (like
				// MAX_RELAY_PAYLOAD): it's forwarded verbatim in the Incoming below, so an
				// oversized hello turns Connect into a reflection/amplification primitive
				// toward the target's address. A real handshake is ~70 bytes (see MAX_HELLO_LEN).
				if hello.len() > MAX_HELLO_LEN {
					return None;
				}
				// E2E-required relay: refuse to rendezvous a Connect that isn't carrying a real
				// end-to-end handshake. A Pulsar `hello` is `pubkey(32) || salt(32)` plus an
				// optional LAN candidate, so anything shorter than 64 bytes cannot be
				// establishing the encrypted session — reject it rather than forward a path
				// that would run without E2E. Compliant clients always send a full handshake,
				// so this only trips a deliberately non-E2E client. (Pulsar's own sessions are
				// always encrypted; this is the teeth behind the advertised policy.)
				if self.auth.require_e2e && hello.len() < 64 {
					tracing::warn!(requester = %id, %target, hello_len = hello.len(), "relay: rejecting non-E2E Connect (require_e2e)");
					return Some((
						Self::err(ErrCode::Protocol, "relay requires end-to-end encryption"),
						from,
					));
				}
				// keep requester's observed addr fresh
				let mut source = source_net(from.ip());
				if let Some(dev) = self.devices.get_mut(&id) {
					dev.addr = from;
					dev.last_seen = Self::now();
					source = dev.source;
				}
				tracing::info!(requester = %id, %target, "relay: Connect request received");
				let Some(tdev) = self.devices.get(&target).cloned() else {
					tracing::warn!(%target, "relay: Connect target NOT online");
					return Some((Self::err(ErrCode::TargetOffline, "target not online"), from));
				};
				// Session ownership: a SessionId is bound to the device that first created
				// it. Reject a Connect whose SessionId already exists under a DIFFERENT
				// requester — otherwise any registered device could pick a live session's
				// id and overwrite its record (requester/target/addrs), hijacking the
				// victim's relay path (redirect/blackhole + insert itself as a member).
				// A legitimate retry from the SAME requester (same id) is allowed and just
				// refreshes its own record (new target/addr/hello on re-Connect).
				if let Some(existing) = self.sessions.get(&session) {
					if existing.requester != id {
						return Some((Self::err(ErrCode::Protocol, "session id in use"), from));
					}
				}
				// Rate-limit the forwarded Incoming to guard against Connect-flood abuse, but
				// intentionally skip the cumulative VOLUME cap (use allow_signal, not allow).
				// The volume cap is monotonic — once an IP/device's total exceeds the cap it
				// never recovers within the meter's lifetime — so charging rendezvous signaling
				// against it would permanently lock out new relay-fallback connections from any
				// device behind that NAT/IP once the data budget is exhausted. Rate-only limiting
				// still prevents reflection/amplification abuse. No-op when no limit is configured.
				// IMPORTANT: evaluated BEFORE sessions.insert so a cap-rejected Connect
				// does not leave a stale session record in the map (the session is never
				// inserted, so there is nothing to clean up on the early return).
				if !self.allow_signal(id, from.ip(), hello.len()) {
					return None;
				}
				if !self.sessions.contains_key(&session) {
					let max_devices = self.devices.max_per_source;
					if !self
						.sessions
						.make_room(id, source, max_devices, Self::now())
					{
						tracing::warn!(requester = %id, sessions = self.sessions.len(), "relay: Connect refused, too many open sessions");
						return Some((
							Self::err(ErrCode::RelayFull, "too many open sessions"),
							from,
						));
					}
					self.stats.add_connection();
				}
				self.sessions.insert(
					session,
					Session {
						requester: id,
						requester_addr: from,
						source,
						target,
						target_addr: tdev.addr,
						last_seen: Self::now(),
						moved_at: None,
						member_moved: [None, None],
						relayed_at: None,
					},
				);
				tracing::info!(%target, target_addr = %tdev.addr, "relay: forwarding Incoming to target");
				// Notify the target so it can start hole-punching toward the requester.
				Some((
					encode_session(
						&RelayMsg::Incoming {
							from: id,
							from_addr: from,
							session,
							hello,
						},
						&self.session_ext(),
					),
					tdev.addr,
				))
			}

			ClientMsg::Accept {
				id,
				token,
				session,
				answer,
			} => {
				if !self.authed(id, token) {
					return Some((Self::err(ErrCode::BadToken, "auth failed"), from));
				}
				// Cap the attacker-controllable `answer` blob, enforced UNCONDITIONALLY (like
				// MAX_RELAY_PAYLOAD and the hello cap on Connect): it's forwarded verbatim in
				// PeerFound below, so an oversized answer turns Accept into a
				// reflection/amplification primitive toward the requester's address — the same
				// surface the hello cap closed on the Connect side. A real answer is the same
				// ~70-byte pubkey||salt as hello (see MAX_HELLO_LEN).
				if answer.len() > MAX_HELLO_LEN {
					return None;
				}
				let Some(sess) = self.sessions.get_mut(&session) else {
					return Some((Self::err(ErrCode::Protocol, "no such session"), from));
				};
				if sess.target != id {
					return Some((Self::err(ErrCode::Protocol, "not the session target"), from));
				}
				sess.target_addr = from;
				sess.last_seen = Self::now();
				let requester_id = sess.requester;
				let requester_addr = sess.requester_addr;
				// Rate-limit the forwarded PeerFound to guard against Accept-flood abuse, but
				// intentionally skip the cumulative VOLUME cap (use allow_signal, not allow) —
				// mirrors the allow_signal() call on the Connect side. See the Connect block
				// above for the full rationale: volume-capping rendezvous signaling would
				// permanently lock out new connections once the data budget is exhausted.
				// No-op when no limit is configured (the default).
				if !self.allow_signal(id, from.ip(), answer.len()) {
					return None;
				}
				// Used for symmetry with Connect; may wire to metrics later.
				let _ = requester_id;
				// Tell the requester the target accepted, with the target's address — and
				// advertise the per-session forwarding cap so a relayed client starts its
				// encoder within the pipe (0 = uncapped).
				Some((
					encode_session(
						&RelayMsg::PeerFound {
							target: id,
							target_addr: from,
							session,
							answer,
							rate_cap_kbps: self.session_cap_kbps(),
						},
						&self.session_ext(),
					),
					requester_addr,
				))
			}

			ClientMsg::RelayData {
				id,
				token,
				session,
				payload,
			} => {
				if !self.authed(id, token) {
					return Some((Self::err(ErrCode::BadToken, "auth failed"), from));
				}
				// Hard payload cap, enforced regardless of operator bandwidth limits (which
				// are off by default): drop oversized datagrams so the relay can't be used as
				// a full-rate UDP reflector/amplifier toward a session peer. Even the relayed
				// A/V path sends MTU-sized datagrams (the largest legitimate one is a control
				// DataMsg — the avatar; see MAX_RELAY_PAYLOAD), so anything this large is abuse
				// or a bug.
				if payload.len() > MAX_RELAY_PAYLOAD {
					return None;
				}
				// Resolve the other end of the session (scoped so the borrow ends before
				// the rate-limit check below mutates the meter maps).
				let dest = {
					let Some(sess) = self.sessions.get_mut(&session) else {
						return Some((Self::err(ErrCode::Protocol, "no such session"), from));
					};
					let now = Self::now();
					sess.last_seen = now;
					sess.relayed_at = Some(now);
					// The member's address moves with it (Wi-Fi ↔ LTE, a CGNAT port remap, a
					// rebinding NAT after sleep): the addresses pinned at Connect/Accept used to
					// stay, so the moved side could still SEND but never received anything and
					// the session died. Runs only for a datagram that carried the device's relay
					// token (`authed` above) and names a session the device is a member of: an
					// off-path sender cannot redirect it; an on-path replayer is rate-limited
					// (see `rebind_member`).
					if id != sess.requester && id != sess.target {
						return Some((Self::err(ErrCode::Protocol, "not a session member"), from));
					}
					if let Some(old) = rebind_member(sess, id, from, now) {
						if sess
							.moved_at
							.is_none_or(|t| now.duration_since(t) >= MOVE_LOG_EVERY)
						{
							tracing::info!(%id, session, %old, new = %from, "relay: session member moved");
						}
						sess.moved_at = Some(now);
					}
					if id == sess.requester {
						sess.target_addr
					} else {
						sess.requester_addr
					}
				};
				// Operator bandwidth limits: silently drop (don't forward) when the
				// sending device / source IP / SESSION is over its rate or volume cap.
				if !self.allow(id, from.ip(), session, payload.len()) {
					return None;
				}
				self.stats.add_in(payload.len());
				// B6: forward the hottest path WITHOUT a fresh per-datagram heap allocation.
				// `encode()` (used by the rare control replies above) allocates a new Vec on
				// every call; here we serialize the RelayData frame into the reusable scratch
				// buffer and send it inline (the "multi-send cases send inline" path noted on
				// `handle`), so a busy relay doesn't churn one allocation per forwarded datagram.
				// A6: try_send_to so a backpressured peer can't head-of-line block recv for the
				// other sessions (a full send buffer drops this datagram like any UDP loss).
				self.scratch.clear();
				bincode::serialize_into(
					&mut self.scratch,
					&RelayMsg::RelayData { session, payload },
				)
				.expect("protocol messages are always serializable");
				if let Ok(n) = self.sock.try_send_to(&self.scratch, dest) {
					self.stats.add_out(n);
				}
				None
			}

			ClientMsg::Bye { id, token } => {
				if self.authed(id, token) {
					self.devices.remove(&id);
					self.sessions.remove_device(id);
				}
				None
			}
		}
	}

	#[cfg(test)]
	fn register(
		&mut self,
		addr: SocketAddr,
		pubkey: PublicKey,
		name: Option<String>,
	) -> (DeviceId, Token) {
		self.register_with(addr, pubkey, name, false)
	}

	fn register_with(
		&mut self,
		addr: SocketAddr,
		pubkey: PublicKey,
		name: Option<String>,
		proven: bool,
	) -> (DeviceId, Token) {
		// Registration is unauthenticated, so a flood of distinct pubkeys must stay cheap:
		// the ID is derived (a few HMACs, no table to grow), and the attacker-controlled
		// `name` is truncated to MAX_NAME_LEN before storage so a single entry can't pin
		// unbounded memory. `devices` itself is bounded by DEVICE_TTL.
		let mut rng = rand::rng();
		let name = name.map(|mut n| {
			if n.len() > MAX_NAME_LEN {
				// Truncate on a char boundary so multi-byte UTF-8 names don't panic.
				let cut = (0..=MAX_NAME_LEN)
					.rev()
					.find(|&i| n.is_char_boundary(i))
					.unwrap_or(0);
				n.truncate(cut);
			}
			n
		});
		let id = self.assign_id(&pubkey, &mut rng);
		self.stats.saw_device(&self.id_key, &pubkey);
		let token = Token::random(&mut rng);
		self.devices.insert(
			id,
			Device {
				addr,
				token,
				pubkey,
				name,
				last_seen: Self::now(),
				proven,
				source: source_net(addr.ip()),
				synced: addr,
				synced_at: None,
			},
		);
		(id, token)
	}

	/// The `n`th ID candidate for `pubkey`: HMAC-SHA256(id_key, n || pubkey) mapped onto the
	/// 9-digit range. Candidate 0 is the device's ID; later ones only matter when another
	/// ONLINE device already holds an earlier candidate (a hash collision).
	fn derive_id(&self, pubkey: &PublicKey, n: u32) -> DeviceId {
		use hmac::{KeyInit, Mac};
		let mut mac = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(&self.id_key)
			.expect("HMAC takes any key length");
		mac.update(b"pulsar-device-id-v1");
		mac.update(&n.to_le_bytes());
		mac.update(pubkey.as_ref());
		let out = mac.finalize().into_bytes();
		let v = u64::from_le_bytes(out[..8].try_into().expect("8 bytes"));
		let span = u64::from(DeviceId::MAX - DeviceId::MIN) + 1;
		DeviceId(DeviceId::MIN + (v % span) as u32)
	}

	/// The ID `pubkey` is registered under right now, if it is online.
	fn live_id(&self, pubkey: &PublicKey) -> Option<DeviceId> {
		(0..ID_CANDIDATES)
			.map(|n| self.derive_id(pubkey, n))
			.find(|id| self.devices.get(id).is_some_and(|d| d.pubkey == *pubkey))
	}

	/// Stateless ID assignment. A device that is online keeps the ID it has; otherwise it
	/// takes its first derived candidate that no OTHER online device holds — candidate 0 in
	/// all but a hash collision, so the same device gets the same ID after any restart.
	fn assign_id(&self, pubkey: &PublicKey, rng: &mut impl rand::Rng) -> DeviceId {
		let mut free = None;
		for n in 0..ID_CANDIDATES {
			let id = self.derive_id(pubkey, n);
			match self.devices.get(&id) {
				Some(d) if d.pubkey == *pubkey => return id,
				None if free.is_none() => free = Some(id),
				_ => {}
			}
		}
		if let Some(id) = free {
			return id;
		}
		// Every candidate is held by another online device: practically impossible outside
		// an attack. Fall back to a random unused ID (not stable, but the device still works).
		loop {
			let id = DeviceId::random(rng);
			if !self.devices.contains_key(&id) {
				return id;
			}
		}
	}

	fn authed(&self, id: DeviceId, token: Token) -> bool {
		self.devices.get(&id).is_some_and(|d| d.token.ct_eq(&token))
	}

	/// Charge a `sz`-byte relayed datagram (from device `id` / source `ip`, on relay
	/// `session`) against the operator limits. Returns false when over the rate or volume
	/// cap; the caller then drops the datagram. No-op (always true) when no limit is set.
	fn allow(&mut self, id: DeviceId, ip: IpAddr, session: SessionId, sz: usize) -> bool {
		self.allow_inner(id, ip, sz, false, Some(session))
	}

	/// The per-session forwarding rate cap advertised to a relayed client in
	/// `PeerFound.rate_cap_kbps`, in **kbit/s** (`0` = no per-session cap configured). Only
	/// the dedicated per-session axis is signaled — the per-device/per-IP caps are shared
	/// across a device's traffic, so they don't map cleanly to one session's bitrate.
	fn session_cap_kbps(&self) -> u32 {
		match self.limits.per_session_bps {
			Some(bps) => ((bps.saturating_mul(8)) / 1000).min(u32::MAX as u64) as u32,
			None => 0,
		}
	}

	/// What both ends of a session are told about it, behind `PeerFound` and `Incoming`: after how
	/// many bytes everything of it is dropped. File copies then stop in time, and the picture stays.
	fn session_ext(&self) -> SessionExt {
		SessionExt {
			total_bytes: self.limits.per_session_total.unwrap_or(0),
		}
	}

	/// Charge a connection-setup signaling message (Connect/Accept) against the operator
	/// rate limit ONLY — intentionally skipping the cumulative volume cap.
	///
	/// The volume cap is a one-way monotonic counter (total never recovers). Folding
	/// rendezvous signaling into the same budget as bulk RelayData means that once an
	/// IP/device hits its data cap, no NEW relay-fallback connection can be established
	/// from behind that IP — even from an entirely different device sharing a NAT. Rate
	/// limiting still applies to prevent Connect/Accept flood abuse; only the permanent
	/// volume lockout is avoided.
	fn allow_signal(&mut self, id: DeviceId, ip: IpAddr, sz: usize) -> bool {
		// Rendezvous signaling isn't bound to an established session's data budget (the
		// session may not exist yet), so the per-session axis doesn't apply here.
		self.allow_inner(id, ip, sz, true, None)
	}

	/// Shared implementation for [`allow`] and [`allow_signal`].
	/// When `rate_only` is true, the cumulative volume (`total`) axis is skipped so
	/// connection-setup messages (Connect/Accept) are never permanently locked out by
	/// the data cap. `session` (Some only on the RelayData hot path) engages the
	/// per-session meter alongside the per-device/per-IP axes.
	fn allow_inner(
		&mut self,
		id: DeviceId,
		ip: IpAddr,
		sz: usize,
		rate_only: bool,
		session: Option<SessionId>,
	) -> bool {
		if self.limits.is_unlimited() {
			return true;
		}
		let now = Self::now();
		let sz = sz as u64;
		let (ubps, utot) = (
			self.limits.per_user_bps,
			if rate_only {
				None
			} else {
				self.limits.per_user_total
			},
		);
		let (ibps, itot) = (
			self.limits.per_ip_bps,
			if rate_only {
				None
			} else {
				self.limits.per_ip_total
			},
		);
		let (sbps, stot) = (
			self.limits.per_session_bps,
			if rate_only {
				None
			} else {
				self.limits.per_session_total
			},
		);
		// The per-session axis engages only on the RelayData hot path (a real SessionId).
		let session_active = (sbps.is_some() || stot.is_some()) && session.is_some();
		// Only engage the per-user meter for a validated DeviceId (id.0 >= DeviceId::MIN).
		// The Register path uses the out-of-range sentinel DeviceId(0) for brand-new pubkeys,
		// and allowing it into the user-meter would make ALL fresh registrations share one
		// token bucket — throttling an entire kiosk/appliance fleet's first-boot registrations
		// whenever --user-rate is configured without --ip-rate.
		let user_active = (ubps.is_some() || utot.is_some()) && id.0 >= pulsar_proto::DeviceId::MIN;
		let ip_active = ibps.is_some() || itot.is_some();
		// Dry-run both meters against the SAME `now` before charging either, so a reject by
		// one meter never consumes rate-bucket tokens / volume from the other. (Charging the
		// user meter first and only then discovering the IP meter rejects would otherwise
		// burn a device's own cap for bytes the relay never forwarded.)
		if user_active {
			let m = self
				.user_meters
				.entry(id)
				.or_insert_with(|| Meter::new(now));
			// Every consult counts as activity, REJECTED datagrams included: an over-cap
			// sender that keeps transmitting must not let its meter go "idle", get reaped
			// by gc(), and be reborn with a fresh volume allowance every METER_TTL.
			m.last_active = now;
			if !m.would_allow(now, sz, ubps, utot) {
				return false;
			}
		}
		if ip_active {
			let m = self.ip_meters.entry(ip).or_insert_with(|| Meter::new(now));
			m.last_active = now;
			if !m.would_allow(now, sz, ibps, itot) {
				return false;
			}
		}
		if session_active {
			let s = session.unwrap();
			let m = self
				.session_meters
				.entry(s)
				.or_insert_with(|| Meter::new(now));
			m.last_active = now;
			if !m.would_allow(now, sz, sbps, stot) {
				return false;
			}
		}
		// All approved → commit. The same `now` makes each refill an identical no-op delta.
		if user_active {
			self.user_meters
				.get_mut(&id)
				.unwrap()
				.charge(now, sz, ubps, utot);
		}
		if session_active {
			self.session_meters
				.get_mut(&session.unwrap())
				.unwrap()
				.charge(now, sz, sbps, stot);
		}
		if ip_active {
			self.ip_meters
				.get_mut(&ip)
				.unwrap()
				.charge(now, sz, ibps, itot);
		}
		true
	}

	fn err(code: ErrCode, message: &str) -> Vec<u8> {
		encode(&RelayMsg::Error {
			code,
			message: message.to_string(),
		})
	}

	/// The full periodic sweep (run on the slower 60s cadence in [`Self::run`]): expire
	/// stale devices/sessions AND reap idle meters.
	fn gc(&mut self) {
		self.gc_at(Self::now());
	}

	/// A20: the cheap half of GC, run on the tight 10s cadence — expire stale devices and
	/// sessions only. Kept separate from the meter reaping (which runs on
	/// the slower 60s cadence via [`Self::gc`]) so that O(n) sweep never stalls forwarding.
	fn gc_devices_sessions(&mut self, now: Instant) {
		self.auth_throttle.gc(now);
		self.devices
			.retain(|d| now.duration_since(d.last_seen) < DEVICE_TTL);
		self.sessions
			.retain(|s| now.duration_since(s.last_seen) < SESSION_TTL);
		if self.sessions.len() >= MAX_SESSIONS / 2 {
			tracing::warn!(
				sessions = self.sessions.len(),
				max = MAX_SESSIONS,
				"relay: many open sessions, the per-device limit is reduced"
			);
		}
		let relaying = self
			.sessions
			.values()
			.filter(|s| {
				s.relayed_at
					.is_some_and(|t| now.saturating_duration_since(t) < RELAYED_RECENTLY)
			})
			.count();
		self.stats.set_relayed_sessions(relaying);
		self.stats.set_devices_online(self.devices.len());
		self.stats
			.set_devices_proven(self.devices.values().filter(|d| d.proven).count());
	}

	/// [`Self::gc`] against an explicit `now`, so tests can drive long horizons. Performs the
	/// FULL sweep (cheap device/session expiry + meter reaping).
	fn gc_at(&mut self, now: Instant) {
		self.gc_devices_sessions(now);
		// Reap idle rate-limit meters so the maps don't grow unbounded.
		self.user_meters
			.retain(|_, m| now.saturating_duration_since(m.last_active) < METER_TTL);
		self.ip_meters
			.retain(|_, m| now.saturating_duration_since(m.last_active) < METER_TTL);
		self.session_meters
			.retain(|_, m| now.saturating_duration_since(m.last_active) < METER_TTL);
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use pulsar_proto::decode;

	/// A member's address follows it, but at most once per `MIN_MOVE_GAP`: a replayed
	/// datagram cannot keep a session pinned to an on-path observer.
	#[test]
	fn member_moves_are_rate_limited() {
		let a = |p: u16| -> SocketAddr { SocketAddr::from(([198, 51, 100, 1], p)) };
		let t0 = Instant::now();
		let mut sess = Session {
			requester: DeviceId(111_111_111),
			requester_addr: a(1),
			source: a(1).ip(),
			target: DeviceId(222_222_222),
			target_addr: a(2),
			last_seen: t0,
			moved_at: None,
			member_moved: [None, None],
			relayed_at: None,
		};
		// Not a member / the same address: nothing moves.
		assert_eq!(
			rebind_member(&mut sess, DeviceId(333_333_333), a(9), t0),
			None
		);
		assert_eq!(
			rebind_member(&mut sess, DeviceId(111_111_111), a(1), t0),
			None
		);
		// A real move.
		assert_eq!(
			rebind_member(&mut sess, DeviceId(111_111_111), a(3), t0),
			Some(a(1))
		);
		assert_eq!(sess.requester_addr, a(3));
		// A second move within the gap is refused; the other member is independent.
		let soon = t0 + Duration::from_millis(300);
		assert_eq!(
			rebind_member(&mut sess, DeviceId(111_111_111), a(1), soon),
			None
		);
		assert_eq!(sess.requester_addr, a(3));
		assert_eq!(
			rebind_member(&mut sess, DeviceId(222_222_222), a(4), soon),
			Some(a(2))
		);
		// After the gap the member moves again.
		let later = t0 + MIN_MOVE_GAP;
		assert_eq!(
			rebind_member(&mut sess, DeviceId(111_111_111), a(1), later),
			Some(a(3))
		);
		assert_eq!(sess.requester_addr, a(1));
	}

	fn connect(id: DeviceId, token: Token, target: DeviceId, session: SessionId) -> Vec<u8> {
		encode(&ClientMsg::Connect {
			id,
			token,
			target,
			session,
			hello: vec![0; 64],
		})
	}

	fn code(reply: Option<(Vec<u8>, SocketAddr)>) -> Option<ErrCode> {
		match decode(&reply?.0).unwrap() {
			RelayMsg::Error { code, .. } => Some(code),
			_ => None,
		}
	}

	async fn open_relay() -> Relay {
		Relay::bind("127.0.0.1:0".parse().unwrap()).await.unwrap()
	}

	#[tokio::test]
	async fn sessions_per_device_are_capped_and_idle_ones_make_room() {
		let mut relay = open_relay().await;
		let a: SocketAddr = "203.0.113.1:1".parse().unwrap();
		let b: SocketAddr = "203.0.113.2:2".parse().unwrap();
		let (ia, ta) = relay.register(a, [1; 32], None);
		let (ib, tb) = relay.register(b, [2; 32], None);
		for s in 0..MAX_SESSIONS_PER_DEVICE as u64 {
			assert_eq!(code(relay.handle(&connect(ia, ta, ib, s), a)), None);
		}
		let full = Some(ErrCode::RelayFull);
		assert_eq!(code(relay.handle(&connect(ia, ta, ib, 1000), a)), full);
		assert_eq!(relay.sessions.len(), MAX_SESSIONS_PER_DEVICE);
		// A retry of an existing one is fine, and the target's own room is untouched.
		assert_eq!(code(relay.handle(&connect(ia, ta, ib, 5), a)), None);
		assert_eq!(code(relay.handle(&connect(ib, tb, ia, 2000), b)), None);
		// Two idle sessions: the oldest makes room, the other one stays.
		let ago = |s| Instant::now().checked_sub(Duration::from_secs(s)).unwrap();
		relay.sessions.get_mut(&7).unwrap().last_seen = ago(90);
		relay.sessions.get_mut(&8).unwrap().last_seen = ago(100);
		assert_eq!(code(relay.handle(&connect(ia, ta, ib, 1000), a)), None);
		assert!(!relay.sessions.contains_key(&8));
		assert!(relay.sessions.contains_key(&7));
		assert!(relay.sessions.contains_key(&1000));
	}

	#[tokio::test]
	async fn leaving_drops_only_the_devices_own_sessions() {
		let mut relay = open_relay().await;
		let a: SocketAddr = "203.0.113.1:1".parse().unwrap();
		let (ia, ta) = relay.register(a, [1; 32], None);
		let (ib, tb) = relay.register(a, [2; 32], None);
		let (ic, tc) = relay.register(a, [3; 32], None);
		relay.handle(&connect(ia, ta, ib, 1), a);
		relay.handle(&connect(ic, tc, ia, 2), a);
		relay.handle(&connect(ib, tb, ic, 3), a);
		relay.handle(&connect(ia, ta, ia, 4), a); // to itself
		relay.handle(&encode(&ClientMsg::Bye { id: ia, token: ta }), a);
		assert_eq!(relay.sessions.keys().copied().collect::<Vec<_>>(), [3]);
		relay.gc_at(Instant::now() + SESSION_TTL * 2);
		assert!(relay.sessions.is_empty() && relay.sessions.indexes_are_empty());
		assert!(relay.devices.is_empty() && relay.devices.indexes_are_empty());
	}

	/// A re-Connect of a session to another target moves it to that device's index.
	#[tokio::test]
	async fn a_session_follows_its_new_target() {
		let mut relay = open_relay().await;
		let a: SocketAddr = "203.0.113.1:1".parse().unwrap();
		let b: SocketAddr = "203.0.113.2:2".parse().unwrap();
		let (ia, ta) = relay.register(a, [1; 32], None);
		let (ib, tb) = relay.register(b, [2; 32], None);
		let (ic, tc) = relay.register(b, [3; 32], None);
		relay.handle(&connect(ia, ta, ib, 1), a);
		relay.handle(&connect(ia, ta, ic, 1), a);
		relay.handle(&encode(&ClientMsg::Bye { id: ib, token: tb }), b);
		assert!(relay.sessions.contains_key(&1));
		let moved: SocketAddr = "203.0.113.9:9".parse().unwrap();
		relay.handle(&encode(&ClientMsg::Heartbeat { id: ic, token: tc }), moved);
		assert_eq!(relay.sessions[&1].target_addr, moved);
	}

	/// A device whose address flips on every heartbeat moves its sessions once per gap, and
	/// they end up at its last address.
	#[tokio::test]
	async fn heartbeat_moves_are_rate_limited_but_not_lost() {
		let mut relay = open_relay().await;
		let a = |p: u16| SocketAddr::from(([203, 0, 113, 1], p));
		let (ia, ta) = relay.register(a(1), [1; 32], None);
		let (ib, _) = relay.register(a(100), [2; 32], None);
		relay.handle(&connect(ia, ta, ib, 1), a(1));
		let beat = encode(&ClientMsg::Heartbeat { id: ia, token: ta });
		relay.handle(&beat, a(2));
		relay.handle(&beat, a(3));
		assert_eq!(relay.sessions[&1].requester_addr, a(2));
		// The device stays at the third address; a later heartbeat catches up.
		let ago = Instant::now().checked_sub(MIN_MOVE_GAP).unwrap();
		relay.devices.get_mut(&ia).unwrap().synced_at = Some(ago);
		relay.sessions.get_mut(&1).unwrap().member_moved = [Some(ago), None];
		relay.handle(&beat, a(3));
		assert_eq!(relay.sessions[&1].requester_addr, a(3));
	}

	/// Heartbeats stay cheap with the session table at its cap: what a device pays depends on
	/// its own sessions only.
	#[tokio::test]
	async fn heartbeats_do_not_walk_other_devices_sessions() {
		let mut relay = open_relay().await;
		let a = |p: u16| SocketAddr::from(([203, 0, 113, 1], p));
		let (ia, ta) = relay.register(a(1), [1; 32], None);
		let now = Instant::now();
		for s in 0..MAX_SESSIONS as u64 {
			let peer = |n: u64| DeviceId(200_000_000 + (n % 5000) as u32);
			relay.sessions.insert(
				s,
				Session {
					requester: peer(s),
					requester_addr: a(9),
					source: a(9).ip(),
					target: peer(s + 1),
					target_addr: a(9),
					last_seen: now,
					moved_at: None,
					member_moved: [None, None],
					relayed_at: None,
				},
			);
		}
		// Full: nobody opens a new session, not even a device that has none.
		assert_eq!(
			code(relay.handle(&connect(ia, ta, ia, u64::MAX), a(1))),
			Some(ErrCode::RelayFull)
		);
		let beat = encode(&ClientMsg::Heartbeat { id: ia, token: ta });
		let t = std::time::Instant::now();
		for i in 0..2000u16 {
			relay.devices.get_mut(&ia).unwrap().synced_at = None;
			relay.handle(&beat, a(10 + i));
		}
		let each = t.elapsed() / 2000;
		println!("heartbeat with {} sessions: {each:?}", relay.sessions.len());
		assert!(each < Duration::from_micros(200), "{each:?}");
	}

	/// One network cannot fill the session table, however many addresses and devices it has.
	#[tokio::test]
	async fn one_network_cannot_use_up_all_sessions() {
		let mut relay = open_relay().await;
		let user: SocketAddr = "203.0.113.1:1".parse().unwrap();
		let (iu, tu) = relay.register(user, [1; 32], None);
		// Every device has its own /64 (a source of its own for the device limit) in one /48.
		let mut sid = 0;
		for n in 0..8000u32 {
			let from = SocketAddr::from(([0x2001, 0xdb8, 1, n as u16, 0, 0, 0, 1], 1));
			let mut pk = [0xee; 32];
			pk[..4].copy_from_slice(&n.to_be_bytes());
			let (id, token) = relay.register(from, pk, None);
			for _ in 0..MAX_SESSIONS_PER_DEVICE {
				sid += 1;
				if code(relay.handle(&connect(id, token, id, sid), from)).is_some() {
					break;
				}
			}
		}
		println!("sessions held by one /48: {}", relay.sessions.len());
		assert!(relay.sessions.len() <= MAX_SESSIONS / 2);
		assert_eq!(
			code(relay.handle(&connect(iu, tu, iu, u64::MAX), user)),
			None,
			"others still connect"
		);
		// With the limit per source switched off, sources are not limited here either.
		relay.devices.max_per_source = 0;
		let from = SocketAddr::from(([0x2001, 0xdb8, 1, 9, 0, 0, 0, 1], 1));
		let (id, token) = relay.register(from, [2; 32], None);
		assert_eq!(code(relay.handle(&connect(id, token, id, 0), from)), None);
	}

	#[tokio::test]
	async fn devices_per_source_are_capped_and_stale_ones_make_room() {
		let mut relay = open_relay().await.with_max_devices_per_source(3);
		let a: SocketAddr = "203.0.113.1:1".parse().unwrap();
		let b: SocketAddr = "203.0.113.2:1".parse().unwrap();
		let reg =
			|relay: &mut Relay, n: u8, from| code(relay.handle(&reg_bytes([n; 32], None), from));
		let full = Some(ErrCode::RelayFull);
		for n in 1..=3 {
			assert_eq!(reg(&mut relay, n, a), None);
		}
		assert_eq!(reg(&mut relay, 4, a), full);
		assert_eq!(
			reg(&mut relay, 4, b),
			None,
			"another source has its own room"
		);
		assert_eq!(
			reg(&mut relay, 2, a),
			None,
			"an online device registers again"
		);
		// Spoofable registrations do not take the room of devices that proved their key.
		let sk = x25519_dalek::StaticSecret::from([5u8; 32]);
		let pk = x25519_dalek::PublicKey::from(&sk).to_bytes();
		let (nonce, relay_pk) = challenge(&mut relay, pk, a);
		let proof = reg_bytes(pk, Some(answer(&sk, nonce, relay_pk)));
		assert_eq!(code(relay.handle(&proof, a)), None);
		// A device that stopped sending heartbeats gives way (looked for once per second).
		let id = relay.live_id(&[1; 32]).unwrap();
		relay.devices.get_mut(&id).unwrap().last_seen =
			Instant::now().checked_sub(Duration::from_secs(21)).unwrap();
		assert_eq!(reg(&mut relay, 5, a), full);
		tokio::time::sleep(Duration::from_millis(1100)).await;
		assert_eq!(reg(&mut relay, 5, a), None);
		assert!(relay.live_id(&[1; 32]).is_none());
		assert_eq!(relay.device_count(), 5);

		let mut open = open_relay().await.with_max_devices_per_source(0);
		for n in 0..200 {
			assert_eq!(reg(&mut open, n, a), None);
		}
	}

	#[test]
	fn android_and_linux_report_doubled_buffers() {
		let doubled = cfg!(any(target_os = "linux", target_os = "android"));
		assert_eq!(
			effective_buf(2 << 20),
			if doubled { 1 << 20 } else { 2 << 20 }
		);
	}

	#[tokio::test]
	async fn id_is_derived_so_it_survives_restarts() {
		let addr: SocketAddr = "203.0.113.9:1000".parse().unwrap();
		let pk: PublicKey = [7u8; 32];
		let mut relay = Relay::bind("127.0.0.1:0".parse().unwrap())
			.await
			.unwrap()
			.with_id_secret(b"s1");
		let t0 = Instant::now();
		let (id, _) = relay.register(addr, pk, None);
		assert!((DeviceId::MIN..=DeviceId::MAX).contains(&id.0));
		// Offline for a day: the device is evicted, nothing is kept, and it comes back
		// with the SAME ID.
		relay.gc_at(t0 + Duration::from_secs(24 * 60 * 60));
		assert_eq!(relay.device_count(), 0, "offline device must be evicted");
		assert_eq!(relay.register(addr, pk, None).0, id);
		// A fresh process (restart / upgrade) with the same secret: same ID.
		let mut again = Relay::bind("127.0.0.1:0".parse().unwrap())
			.await
			.unwrap()
			.with_id_secret(b"s1");
		assert_eq!(again.register(addr, pk, None).0, id);
		// Another secret: another ID (an operator rotating it renumbers once).
		let mut other = Relay::bind("127.0.0.1:0".parse().unwrap())
			.await
			.unwrap()
			.with_id_secret(b"s2");
		assert_ne!(other.register(addr, pk, None).0, id);
		// No secret: still stable, from the default key.
		let mut d1 = Relay::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
		let mut d2 = Relay::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
		assert_eq!(d1.register(addr, pk, None).0, d2.register(addr, pk, None).0);
	}

	// Two ONLINE devices whose derived IDs collide: the first keeps it, the second takes its
	// next candidate and keeps that while online; once the first leaves it gets its own back.
	#[tokio::test]
	async fn colliding_ids_fall_back_to_the_next_candidate() {
		let mut relay = Relay::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
		let addr: SocketAddr = "203.0.113.9:1000".parse().unwrap();
		let victim: PublicKey = [9u8; 32];
		let squatter: PublicKey = [8u8; 32];
		let own = relay.derive_id(&victim, 0);
		// Fake the collision: put another device on the victim's ID.
		relay.devices.insert(
			own,
			Device {
				addr,
				token: Token::random(&mut rand::rng()),
				pubkey: squatter,
				name: None,
				last_seen: Instant::now(),
				proven: false,
				source: addr.ip(),
				synced: addr,
				synced_at: None,
			},
		);
		let (fallback, _) = relay.register(addr, victim, None);
		assert_eq!(fallback, relay.derive_id(&victim, 1));
		assert_eq!(relay.live_id(&victim), Some(fallback));
		// Re-registering while online keeps the fallback (no flapping mid-use).
		assert_eq!(relay.register(addr, victim, None).0, fallback);
		// Both go offline; the victim returns first and gets its own ID.
		relay.devices.retain(|_| false);
		assert_eq!(relay.register(addr, victim, None).0, own);
	}

	#[tokio::test]
	async fn distinct_devices_get_distinct_ids() {
		let mut relay = Relay::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
		let addr: SocketAddr = "203.0.113.9:1000".parse().unwrap();
		let mut seen = std::collections::HashSet::new();
		for i in 0..2000u32 {
			let mut pk = [0u8; 32];
			pk[..4].copy_from_slice(&i.to_le_bytes());
			assert!(
				seen.insert(relay.register(addr, pk, None).0),
				"duplicate live id"
			);
		}
	}

	// A SessionId is owned by its creating requester: a second device can't reuse a
	// live session's id to overwrite (hijack) its record. The owner's own retry can.
	#[tokio::test]
	async fn connect_cannot_hijack_another_devices_session_id() {
		let mut relay = Relay::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
		let a: SocketAddr = "203.0.113.1:1".parse().unwrap();
		let b: SocketAddr = "203.0.113.2:2".parse().unwrap();
		let c: SocketAddr = "203.0.113.3:3".parse().unwrap();
		let (a_id, a_tok) = relay.register(a, [1u8; 32], None);
		let (b_id, _b_tok) = relay.register(b, [2u8; 32], None);
		let (c_id, c_tok) = relay.register(c, [3u8; 32], None);
		let session: SessionId = 0xABCD;

		// A → B establishes the session.
		let connect = |id, token, target, addr: SocketAddr| {
			move |relay: &mut Relay| {
				relay.handle(
					&encode(&ClientMsg::Connect {
						id,
						token,
						target,
						session,
						hello: vec![],
					}),
					addr,
				)
			}
		};
		assert!(connect(a_id, a_tok, b_id, a)(&mut relay).is_some());
		let sess = relay.sessions.get(&session).cloned().unwrap();
		assert_eq!(sess.requester, a_id);

		// C tries to hijack the SAME session id → rejected, record untouched.
		let reply = connect(c_id, c_tok, b_id, c)(&mut relay);
		assert!(reply.is_some(), "hijack attempt should get an error reply");
		let after = relay.sessions.get(&session).unwrap();
		assert_eq!(after.requester, a_id, "owner's session must be unchanged");
		assert_ne!(
			after.requester, c_id,
			"attacker must not become the requester"
		);

		// A's own retry (same requester) is allowed and refreshes the record.
		assert!(connect(a_id, a_tok, b_id, a)(&mut relay).is_some());
		assert_eq!(relay.sessions.get(&session).unwrap().requester, a_id);
	}

	// An over-long, attacker-controlled `hello` blob on a Connect is dropped (no Incoming
	// forwarded), so Connect can't be used to reflect a large hello-padded datagram at the
	// target. A normal-sized hello is still forwarded verbatim.
	#[tokio::test]
	async fn connect_caps_hello_blob_and_drops_oversized() {
		let mut relay = Relay::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
		let a: SocketAddr = "203.0.113.1:1".parse().unwrap();
		let b: SocketAddr = "203.0.113.2:2".parse().unwrap();
		let (a_id, a_tok) = relay.register(a, [1u8; 32], None);
		let (b_id, _b_tok) = relay.register(b, [2u8; 32], None);
		let connect = |hello: Vec<u8>, session: SessionId, relay: &mut Relay| {
			relay.handle(
				&encode(&ClientMsg::Connect {
					id: a_id,
					token: a_tok,
					target: b_id,
					session,
					hello,
				}),
				a,
			)
		};
		// Oversized hello → dropped (no reply, no session created, nothing forwarded).
		let huge = vec![0u8; MAX_HELLO_LEN + 1];
		assert!(
			connect(huge, 0x1111, &mut relay).is_none(),
			"oversized hello must be dropped"
		);
		assert!(
			!relay.sessions.contains_key(&0x1111),
			"no session for a dropped Connect"
		);
		// A realistic hello (pubkey||salt||LAN ≈ 70 B) is forwarded to the target's address.
		let (reply, to) =
			connect(vec![7u8; 70], 0x2222, &mut relay).expect("normal hello forwarded");
		assert_eq!(to, b, "Incoming goes to the target's last-seen address");
		match decode(&reply).unwrap() {
			RelayMsg::Incoming { hello, .. } => assert_eq!(hello, vec![7u8; 70]),
			other => panic!("expected Incoming, got {other:?}"),
		}
	}

	// An over-long, attacker-controlled `answer` blob on an Accept is dropped (no PeerFound
	// forwarded), so Accept can't be used to reflect a large answer-padded datagram at the
	// requester. This is the symmetric cap to connect_caps_hello_blob_and_drops_oversized.
	// A normal-sized answer is still forwarded verbatim.
	#[tokio::test]
	async fn accept_caps_answer_blob_and_drops_oversized() {
		let mut relay = Relay::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
		let a: SocketAddr = "203.0.113.1:1".parse().unwrap();
		let b: SocketAddr = "203.0.113.2:2".parse().unwrap();
		let (a_id, a_tok) = relay.register(a, [1u8; 32], None);
		let (b_id, b_tok) = relay.register(b, [2u8; 32], None);
		let session: SessionId = 0xBEEF;

		// Establish the session: A connects to B.
		relay.handle(
			&encode(&ClientMsg::Connect {
				id: a_id,
				token: a_tok,
				target: b_id,
				session,
				hello: vec![7u8; 70],
			}),
			a,
		);
		assert!(
			relay.sessions.contains_key(&session),
			"session must exist after Connect"
		);

		// B (the target) sends an oversized answer → must be dropped, no PeerFound emitted.
		let huge_answer = vec![0u8; MAX_HELLO_LEN + 1];
		let reply = relay.handle(
			&encode(&ClientMsg::Accept {
				id: b_id,
				token: b_tok,
				session,
				answer: huge_answer,
			}),
			b,
		);
		assert!(
			reply.is_none(),
			"oversized answer must be dropped — no PeerFound emitted"
		);

		// B sends a normal-sized answer → PeerFound must reach the requester's address.
		let reply = relay.handle(
			&encode(&ClientMsg::Accept {
				id: b_id,
				token: b_tok,
				session,
				answer: vec![9u8; 70],
			}),
			b,
		);
		let (reply_bytes, to) = reply.expect("normal answer must produce a PeerFound reply");
		assert_eq!(to, a, "PeerFound goes to the requester's last-seen address");
		match decode(&reply_bytes).unwrap() {
			RelayMsg::PeerFound { answer, .. } => assert_eq!(answer, vec![9u8; 70]),
			other => panic!("expected PeerFound, got {other:?}"),
		}
	}

	// An over-long (attacker-controlled) device name is truncated to MAX_NAME_LEN before
	// storage so a Register flood can't pin unbounded per-entry memory. Truncation is on a
	// char boundary so multi-byte UTF-8 names never panic.
	#[tokio::test]
	async fn register_caps_stored_name_length() {
		let mut relay = Relay::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
		let addr: SocketAddr = "203.0.113.9:1000".parse().unwrap();
		let huge = "a".repeat(10_000);
		let (id, _) = relay.register(addr, [1u8; 32], Some(huge));
		let stored = relay.devices.get(&id).unwrap().name.as_ref().unwrap();
		assert!(stored.len() <= MAX_NAME_LEN, "name must be capped");
		// A multi-byte name truncated near the cap must stay valid UTF-8 (no panic, no split
		// codepoint): 'ş' is 2 bytes, so MAX_NAME_LEN/2 + a few of them straddle the cap.
		let multibyte = "ş".repeat(MAX_NAME_LEN); // 2*MAX_NAME_LEN bytes
		let (id2, _) = relay.register(
			"203.0.113.9:1001".parse().unwrap(),
			[2u8; 32],
			Some(multibyte),
		);
		let stored2 = relay.devices.get(&id2).unwrap().name.as_ref().unwrap();
		assert!(stored2.len() <= MAX_NAME_LEN);
		assert!(
			stored2.chars().all(|c| c == 'ş'),
			"must not split a codepoint"
		);
	}

	// Register rate-limit is no longer a no-op: flooding Register from one IP eventually
	// causes handle() to return None (dropped), while a single Register from a fresh IP
	// with an identical pubkey still succeeds.  Verifies the bug-fix for the hard-coded
	// `0` charge in allow_signal that made the throttle permanently bypass-able.
	#[tokio::test]
	async fn register_rate_limit_throttles_flood_from_single_ip() {
		// per_ip_bps = MAX_DATAGRAM (1400 B/s): the token bucket starts full at 1 second of
		// rate = 1400 tokens, so the FIRST Register (charged 1400 B) passes; every subsequent
		// one at the same instant is dropped because the bucket is empty.
		let limits = Limits {
			per_ip_bps: Some(MAX_DATAGRAM as u64),
			..Limits::default()
		};
		let mut relay = Relay::bind("127.0.0.1:0".parse().unwrap())
			.await
			.unwrap()
			.with_limits(limits);

		let flooder_ip: SocketAddr = "203.0.113.1:1234".parse().unwrap();
		let victim_ip: SocketAddr = "203.0.113.2:5678".parse().unwrap();

		// Build a valid Register datagram (version + fresh pubkey).
		let make_register = |pk: PublicKey| {
			encode(&ClientMsg::Register {
				version: PROTOCOL_VERSION,
				pubkey: pk,
				name: None,
				auth: None,
			})
		};

		// First Register from the flooder's IP — should pass (bucket full).
		let first = relay.handle(&make_register([0xAA; 32]), flooder_ip);
		assert!(first.is_some(), "first Register must pass (bucket full)");

		// Subsequent Registers from the SAME IP at the same instant — must be dropped.
		let mut any_dropped = false;
		for i in 0..10u8 {
			let mut pk = [0u8; 32];
			pk[0] = i.wrapping_add(1);
			if relay.handle(&make_register(pk), flooder_ip).is_none() {
				any_dropped = true;
				break;
			}
		}
		assert!(
			any_dropped,
			"flood from one IP must be rate-limited (handle returns None)"
		);

		// A single Register from a DIFFERENT IP must still succeed — the per-IP meter is
		// independent; the flood from another address must not lock out this one.
		let legit = relay.handle(&make_register([0xFF; 32]), victim_ip);
		assert!(
			legit.is_some(),
			"Register from a fresh IP must not be blocked by another IP's flood"
		);
	}

	// When ONLY per_user_bps is set (no per_ip_bps), two brand-new pubkeys from DIFFERENT
	// IPs must both succeed at the same instant. Before the fix, both hits the SAME
	// DeviceId(0) shared user bucket, so the second registration was incorrectly throttled.
	#[tokio::test]
	async fn register_fresh_pubkeys_from_different_ips_not_throttled_by_user_meter() {
		// per_user_bps = MAX_DATAGRAM (1400 B/s): the token bucket starts full at exactly
		// one Register's worth of tokens. If the sentinel DeviceId(0) were shared across
		// all fresh registrations the FIRST one would drain the bucket and the SECOND would
		// be dropped — even from a completely different IP. The fix skips the user meter for
		// the out-of-range sentinel so both must succeed.
		let limits = Limits {
			per_user_bps: Some(MAX_DATAGRAM as u64),
			..Limits::default()
		};
		let mut relay = Relay::bind("127.0.0.1:0".parse().unwrap())
			.await
			.unwrap()
			.with_limits(limits);

		let ip_a: SocketAddr = "203.0.113.10:1000".parse().unwrap();
		let ip_b: SocketAddr = "203.0.113.11:2000".parse().unwrap();

		let make_register = |pk: PublicKey| {
			encode(&ClientMsg::Register {
				version: PROTOCOL_VERSION,
				pubkey: pk,
				name: None,
				auth: None,
			})
		};

		// Two brand-new (unknown) pubkeys each from a distinct IP — both must be accepted.
		let r1 = relay.handle(&make_register([0xA1; 32]), ip_a);
		let r2 = relay.handle(&make_register([0xB2; 32]), ip_b);
		assert!(
			r1.is_some(),
			"first fresh-pubkey Register must succeed under user-only rate limit"
		);
		assert!(r2.is_some(), "second fresh-pubkey Register from different IP must also succeed (sentinel must not share user bucket)");
	}

	// ---- proof of possession ----

	fn reg_bytes(pk: PublicKey, ext: Option<RegisterExt>) -> Vec<u8> {
		let msg = ClientMsg::Register {
			version: PROTOCOL_VERSION,
			pubkey: pk,
			name: None,
			auth: None,
		};
		match ext {
			Some(e) => pulsar_proto::encode_register(&msg, &e),
			None => encode(&msg),
		}
	}

	/// What a client does with a PopChallenge: DH with its own secret, MAC the result.
	fn answer(sk: &x25519_dalek::StaticSecret, nonce: [u8; 16], relay_pk: [u8; 32]) -> RegisterExt {
		let pk = x25519_dalek::PublicKey::from(sk).to_bytes();
		let shared = sk.diffie_hellman(&x25519_dalek::PublicKey::from(relay_pk));
		RegisterExt {
			pop: Some(pulsar_proto::PopProof {
				nonce,
				mac: pulsar_proto::pop_proof(shared.as_bytes(), &nonce, &pk, &relay_pk),
			}),
		}
	}

	fn challenge(relay: &mut Relay, pk: PublicKey, from: SocketAddr) -> ([u8; 16], [u8; 32]) {
		let (reply, _) = relay
			.handle(&reg_bytes(pk, Some(RegisterExt::default())), from)
			.expect("a capable client is challenged");
		match decode(&reply).unwrap() {
			RelayMsg::PopChallenge { nonce, relay_pk } => (nonce, relay_pk),
			other => panic!("expected PopChallenge, got {other:?}"),
		}
	}

	#[tokio::test]
	async fn pop_challenge_then_proof_registers_a_proven_device() {
		let mut relay = Relay::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
		let from: SocketAddr = "203.0.113.5:4000".parse().unwrap();
		let sk = x25519_dalek::StaticSecret::from([5u8; 32]);
		let pk = x25519_dalek::PublicKey::from(&sk).to_bytes();
		let (nonce, relay_pk) = challenge(&mut relay, pk, from);
		let (reply, _) = relay
			.handle(&reg_bytes(pk, Some(answer(&sk, nonce, relay_pk))), from)
			.unwrap();
		let RelayMsg::Registered { id, .. } = decode(&reply).unwrap() else {
			panic!("proof must register");
		};
		assert!(relay.devices[&id].proven);
	}

	#[tokio::test]
	async fn pop_with_the_wrong_key_is_refused() {
		let mut relay = Relay::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
		let from: SocketAddr = "203.0.113.5:4000".parse().unwrap();
		let victim =
			x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([5u8; 32])).to_bytes();
		let attacker = x25519_dalek::StaticSecret::from([6u8; 32]);
		let (nonce, relay_pk) = challenge(&mut relay, victim, from);
		let (reply, _) = relay
			.handle(
				&reg_bytes(victim, Some(answer(&attacker, nonce, relay_pk))),
				from,
			)
			.unwrap();
		assert!(matches!(
			decode(&reply).unwrap(),
			RelayMsg::Error {
				code: ErrCode::BadProof,
				..
			}
		));
		assert_eq!(relay.device_count(), 0);
	}

	// An unproven (old-style) Register can't take over a device that proved its key, and a
	// relay that requires the proof refuses unproven registrations outright.
	#[tokio::test]
	async fn unproven_register_cannot_displace_a_proven_device() {
		let mut relay = Relay::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
		let from: SocketAddr = "203.0.113.5:4000".parse().unwrap();
		let sk = x25519_dalek::StaticSecret::from([5u8; 32]);
		let pk = x25519_dalek::PublicKey::from(&sk).to_bytes();
		let (nonce, relay_pk) = challenge(&mut relay, pk, from);
		relay
			.handle(&reg_bytes(pk, Some(answer(&sk, nonce, relay_pk))), from)
			.unwrap();
		let id = relay.live_id(&pk).unwrap();
		let token = relay.devices[&id].token;
		let attacker: SocketAddr = "198.51.100.7:5000".parse().unwrap();
		let (reply, _) = relay.handle(&reg_bytes(pk, None), attacker).unwrap();
		assert!(matches!(
			decode(&reply).unwrap(),
			RelayMsg::Error {
				code: ErrCode::Protocol,
				..
			}
		));
		assert_eq!(relay.devices[&id].addr, from, "address unchanged");
		assert!(relay.devices[&id].token.ct_eq(&token), "token unchanged");
		// An old client for a device nobody proved still registers.
		let (reply, _) = relay
			.handle(&reg_bytes([42u8; 32], None), attacker)
			.unwrap();
		assert!(matches!(
			decode(&reply).unwrap(),
			RelayMsg::Registered { .. }
		));

		let mut strict = Relay::bind("127.0.0.1:0".parse().unwrap())
			.await
			.unwrap()
			.with_require_pop(true);
		let (reply, _) = strict
			.handle(&reg_bytes([42u8; 32], None), attacker)
			.unwrap();
		assert!(matches!(
			decode(&reply).unwrap(),
			RelayMsg::Error {
				code: ErrCode::Protocol,
				..
			}
		));
	}
}
