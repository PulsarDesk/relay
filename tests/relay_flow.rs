//! Integration test: drive the relay with raw UDP sockets the way two real
//! clients would — register, rendezvous, accept, and relay-forward payloads.

use std::net::SocketAddr;
use std::time::Duration;

use pulsar_proto::{
	decode, decode_relay, encode, ClientMsg, DeviceId, ErrCode, RelayMsg, SessionExt, Token,
	PROTOCOL_VERSION,
};
use pulsar_relay::{Limits, Relay};
use tokio::net::UdpSocket;
use tokio::time::timeout;

async fn start_relay() -> SocketAddr {
	start_with(Limits::default()).await
}

async fn start_with(limits: Limits) -> SocketAddr {
	let relay = Relay::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
	let relay = relay.with_limits(limits);
	let addr = relay.local_addr().unwrap();
	tokio::spawn(relay.run());
	addr
}

async fn client() -> UdpSocket {
	UdpSocket::bind("127.0.0.1:0").await.unwrap()
}

async fn send(sock: &UdpSocket, relay: SocketAddr, msg: &ClientMsg) {
	sock.send_to(&encode(msg), relay).await.unwrap();
}

async fn recv(sock: &UdpSocket) -> RelayMsg {
	let mut buf = vec![0u8; 65_536];
	let (n, _) = timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
		.await
		.expect("timed out waiting for relay reply")
		.unwrap();
	decode(&buf[..n]).expect("decodable RelayMsg")
}

async fn register(sock: &UdpSocket, relay: SocketAddr, name: &str) -> (DeviceId, Token) {
	// Derive a distinct pubkey per device name — real devices have distinct
	// identities, and the relay now maps pubkey → id (stable id), so two different
	// devices must present different pubkeys (and the same name → same identity).
	let mut pubkey = [0u8; 32];
	for (i, b) in name.bytes().take(32).enumerate() {
		pubkey[i] = b;
	}
	send(
		sock,
		relay,
		&ClientMsg::Register {
			version: PROTOCOL_VERSION,
			pubkey,
			name: Some(name.into()),
			auth: None,
		},
	)
	.await;
	match recv(sock).await {
		RelayMsg::Registered { id, token, .. } => (id, token),
		other => panic!("expected Registered, got {other:?}"),
	}
}

#[tokio::test]
async fn registration_assigns_unique_nine_digit_ids() {
	let relay = start_relay().await;
	let a = client().await;
	let b = client().await;
	let (id_a, _) = register(&a, relay, "A").await;
	let (id_b, _) = register(&b, relay, "B").await;
	assert_ne!(id_a, id_b, "two devices got the same id");
	assert_eq!(id_a.0.to_string().len(), 9);
	assert_eq!(id_b.0.to_string().len(), 9);
}

#[tokio::test]
async fn same_identity_keeps_its_id_across_reregistration() {
	// A device that persists its identity (same pubkey) must get the SAME 9-digit id
	// when it re-registers — this is what makes the user's device ID stable.
	let relay = start_relay().await;
	let first = client().await;
	let (id1, _) = register(&first, relay, "Stable").await;
	let again = client().await;
	let (id2, _) = register(&again, relay, "Stable").await; // same name → same pubkey
	assert_eq!(
		id1, id2,
		"same identity must keep its id across re-registration"
	);
}

#[tokio::test]
async fn heartbeat_requires_valid_token() {
	let relay = start_relay().await;
	let a = client().await;
	let (id, token) = register(&a, relay, "A").await;

	send(&a, relay, &ClientMsg::Heartbeat { id, token }).await;
	assert!(matches!(recv(&a).await, RelayMsg::HeartbeatAck));

	send(
		&a,
		relay,
		&ClientMsg::Heartbeat {
			id,
			token: Token([0xFF; 16]),
		},
	)
	.await;
	assert!(matches!(
		recv(&a).await,
		RelayMsg::Error {
			code: ErrCode::NotRegistered,
			..
		}
	));
}

#[tokio::test]
async fn connect_to_offline_target_errors() {
	let relay = start_relay().await;
	let a = client().await;
	let (id_a, token_a) = register(&a, relay, "A").await;

	send(
		&a,
		relay,
		&ClientMsg::Connect {
			id: id_a,
			token: token_a,
			target: DeviceId::new(123_456_789).unwrap(),
			session: 1,
			hello: vec![],
		},
	)
	.await;
	assert!(matches!(
		recv(&a).await,
		RelayMsg::Error {
			code: ErrCode::TargetOffline,
			..
		}
	));
}

#[tokio::test]
async fn full_rendezvous_and_relay_forwarding() {
	let relay = start_relay().await;
	let a = client().await;
	let b = client().await;
	let (id_a, token_a) = register(&a, relay, "A").await;
	let (id_b, token_b) = register(&b, relay, "B").await;
	let a_addr = a.local_addr().unwrap();
	let b_addr = b.local_addr().unwrap();
	let session = 0xABCD;

	// A asks the relay to reach B.
	send(
		&a,
		relay,
		&ClientMsg::Connect {
			id: id_a,
			token: token_a,
			target: id_b,
			session,
			hello: vec![1, 2, 3],
		},
	)
	.await;

	// B receives the incoming request, with A's observed address.
	match recv(&b).await {
		RelayMsg::Incoming {
			from,
			from_addr,
			session: s,
			hello,
		} => {
			assert_eq!(from, id_a);
			assert_eq!(from_addr, a_addr);
			assert_eq!(s, session);
			assert_eq!(hello, vec![1, 2, 3]);
		}
		other => panic!("B expected Incoming, got {other:?}"),
	}

	// B accepts.
	send(
		&b,
		relay,
		&ClientMsg::Accept {
			id: id_b,
			token: token_b,
			session,
			answer: vec![4, 5, 6],
		},
	)
	.await;

	// A learns B's address + answer.
	match recv(&a).await {
		RelayMsg::PeerFound {
			target,
			target_addr,
			session: s,
			answer,
			..
		} => {
			assert_eq!(target, id_b);
			assert_eq!(target_addr, b_addr);
			assert_eq!(s, session);
			assert_eq!(answer, vec![4, 5, 6]);
		}
		other => panic!("A expected PeerFound, got {other:?}"),
	}

	// Relay-fallback path: A -> relay -> B.
	send(
		&a,
		relay,
		&ClientMsg::RelayData {
			id: id_a,
			token: token_a,
			session,
			payload: vec![9, 9, 9],
		},
	)
	.await;
	match recv(&b).await {
		RelayMsg::RelayData {
			session: s,
			payload,
		} => {
			assert_eq!(s, session);
			assert_eq!(payload, vec![9, 9, 9]);
		}
		other => panic!("B expected RelayData, got {other:?}"),
	}

	// ...and back B -> relay -> A.
	send(
		&b,
		relay,
		&ClientMsg::RelayData {
			id: id_b,
			token: token_b,
			session,
			payload: vec![7, 7],
		},
	)
	.await;
	match recv(&a).await {
		RelayMsg::RelayData { payload, .. } => assert_eq!(payload, vec![7, 7]),
		other => panic!("A expected RelayData, got {other:?}"),
	}
}

/// Rendezvous A → B on `session`, draining Incoming / PeerFound.
async fn rendezvous(
	relay: SocketAddr,
	a: &UdpSocket,
	(id_a, token_a): (DeviceId, Token),
	b: &UdpSocket,
	(id_b, token_b): (DeviceId, Token),
	session: u64,
) {
	send(
		a,
		relay,
		&ClientMsg::Connect {
			id: id_a,
			token: token_a,
			target: id_b,
			session,
			hello: vec![1],
		},
	)
	.await;
	assert!(matches!(recv(b).await, RelayMsg::Incoming { .. }));
	send(
		b,
		relay,
		&ClientMsg::Accept {
			id: id_b,
			token: token_b,
			session,
			answer: vec![2],
		},
	)
	.await;
	assert!(matches!(recv(a).await, RelayMsg::PeerFound { .. }));
}

/// A session member that moved (Wi-Fi ↔ LTE, a CGNAT port remap) keeps receiving: its next
/// token-authenticated RelayData from the new address moves the session's return path there.
#[tokio::test]
async fn relay_session_follows_a_member_that_moved() {
	let relay = start_relay().await;
	let a = client().await;
	let b = client().await;
	let (id_a, token_a) = register(&a, relay, "A").await;
	let (id_b, token_b) = register(&b, relay, "B").await;
	let session = 0x5151;
	rendezvous(relay, &a, (id_a, token_a), &b, (id_b, token_b), session).await;

	// B "moves": same identity + token, a new socket (a new source address).
	let b2 = client().await;
	send(
		&b2,
		relay,
		&ClientMsg::RelayData {
			id: id_b,
			token: token_b,
			session,
			payload: vec![1],
		},
	)
	.await;
	assert!(matches!(recv(&a).await, RelayMsg::RelayData { .. }));
	// A's traffic now reaches B at the NEW address.
	send(
		&a,
		relay,
		&ClientMsg::RelayData {
			id: id_a,
			token: token_a,
			session,
			payload: vec![4, 2],
		},
	)
	.await;
	match recv(&b2).await {
		RelayMsg::RelayData { payload, .. } => assert_eq!(payload, vec![4, 2]),
		other => panic!("moved B expected RelayData, got {other:?}"),
	}
}

/// A heartbeat from a new address moves the device's sessions too (a side that only
/// receives sends no RelayData of its own).
#[tokio::test]
async fn heartbeat_from_a_new_address_moves_the_sessions() {
	let relay = start_relay().await;
	let a = client().await;
	let b = client().await;
	let (id_a, token_a) = register(&a, relay, "A").await;
	let (id_b, token_b) = register(&b, relay, "B").await;
	let session = 0x5252;
	rendezvous(relay, &a, (id_a, token_a), &b, (id_b, token_b), session).await;

	let b2 = client().await;
	send(
		&b2,
		relay,
		&ClientMsg::Heartbeat {
			id: id_b,
			token: token_b,
		},
	)
	.await;
	assert!(matches!(recv(&b2).await, RelayMsg::HeartbeatAck));
	send(
		&a,
		relay,
		&ClientMsg::RelayData {
			id: id_a,
			token: token_a,
			session,
			payload: vec![8],
		},
	)
	.await;
	assert!(matches!(recv(&b2).await, RelayMsg::RelayData { .. }));
}

/// Without the member's token a datagram from elsewhere cannot redirect the session.
#[tokio::test]
async fn a_wrong_token_does_not_move_the_session() {
	let relay = start_relay().await;
	let a = client().await;
	let b = client().await;
	let (id_a, token_a) = register(&a, relay, "A").await;
	let (id_b, token_b) = register(&b, relay, "B").await;
	let session = 0x5353;
	rendezvous(relay, &a, (id_a, token_a), &b, (id_b, token_b), session).await;

	let attacker = client().await;
	send(
		&attacker,
		relay,
		&ClientMsg::RelayData {
			id: id_b,
			token: Token([0xAA; 16]),
			session,
			payload: vec![0],
		},
	)
	.await;
	assert!(matches!(
		recv(&attacker).await,
		RelayMsg::Error {
			code: ErrCode::BadToken,
			..
		}
	));
	send(
		&a,
		relay,
		&ClientMsg::RelayData {
			id: id_a,
			token: token_a,
			session,
			payload: vec![3],
		},
	)
	.await;
	assert!(
		matches!(recv(&b).await, RelayMsg::RelayData { .. }),
		"still delivered to the real B"
	);
}

/// The stats endpoint reports server-wide totals only: bytes received and forwarded for
/// relayed sessions, and a 404 for anything but `GET /stats`.
#[tokio::test]
async fn stats_endpoint_counts_relayed_bytes() {
	use tokio::io::{AsyncReadExt, AsyncWriteExt};

	let relay = Relay::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
	let addr = relay.local_addr().unwrap();
	let stats = relay.stats();
	tokio::spawn(relay.run());
	let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
	let stats_addr = probe.local_addr().unwrap();
	drop(probe);
	tokio::spawn(pulsar_relay::serve_stats(stats_addr, stats.clone()));

	let a = client().await;
	let b = client().await;
	let (id_a, token_a) = register(&a, addr, "SA").await;
	let (id_b, token_b) = register(&b, addr, "SB").await;
	rendezvous(addr, &a, (id_a, token_a), &b, (id_b, token_b), 0x77).await;
	send(
		&a,
		addr,
		&ClientMsg::RelayData {
			id: id_a,
			token: token_a,
			session: 0x77,
			payload: vec![9; 100],
		},
	)
	.await;
	assert!(matches!(recv(&b).await, RelayMsg::RelayData { .. }));
	assert_eq!(stats.bytes_in(), 100);
	assert!(stats.bytes_out() >= 100);

	let get = |path: &'static str| async move {
		let mut s = tokio::net::TcpStream::connect(stats_addr).await.unwrap();
		s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
			.await
			.unwrap();
		let mut out = String::new();
		s.read_to_string(&mut out).await.unwrap();
		out
	};
	let ok = get("/stats").await;
	assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
	assert!(ok.contains("\"bytes_in\":100"), "{ok}");
	assert!(ok.contains("\"relayed_sessions\":"), "{ok}");
	assert!(get("/other").await.starts_with("HTTP/1.1 404"));
}

/// One datagram whose string length field lies must not take the relay down.
#[tokio::test]
async fn a_lying_string_length_does_not_kill_the_relay() {
	let relay = start_relay().await;
	let attacker = client().await;
	let mut evil = encode(&ClientMsg::Register {
		version: PROTOCOL_VERSION,
		pubkey: [9u8; 32],
		name: Some(String::new()),
		auth: None,
	});
	// The tail is: name length (8 bytes), auth tag (1 byte).
	let at = evil.len() - 9;
	evil[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
	attacker.send_to(&evil, relay).await.unwrap();

	let a = client().await;
	register(&a, relay, "still-alive").await;
}

// ---- relay credentials ----

const PK: [u8; 32] = [7; 32];

async fn auth_relay(auth: pulsar_relay::RelayAuth, id_secret: Option<&str>) -> SocketAddr {
	let mut r = Relay::bind("127.0.0.1:0".parse().unwrap())
		.await
		.unwrap()
		.with_auth(auth);
	if let Some(s) = id_secret {
		r = r.with_id_secret(s.as_bytes());
	}
	let addr = r.local_addr().unwrap();
	tokio::spawn(r.run());
	addr
}

fn policy(password: Option<&str>, totp: Option<&[u8]>) -> pulsar_relay::RelayAuth {
	pulsar_relay::RelayAuth {
		password: password.map(Into::into),
		totp_secret: totp.map(Into::into),
		require_e2e: false,
	}
}

/// A client at 127.0.0.`last`. Only Linux has more than 127.0.0.1 without any setup.
async fn source(last: u8) -> UdpSocket {
	UdpSocket::bind((std::net::Ipv4Addr::new(127, 0, 0, last), 0))
		.await
		.unwrap()
}

async fn login(
	s: &UdpSocket,
	relay: SocketAddr,
	auth: Option<pulsar_proto::AuthProof>,
) -> RelayMsg {
	let msg = ClientMsg::Register {
		version: PROTOCOL_VERSION,
		pubkey: PK,
		name: None,
		auth,
	};
	send(s, relay, &msg).await;
	recv(s).await
}

async fn nonce(s: &UdpSocket, relay: SocketAddr) -> [u8; 16] {
	match login(s, relay, None).await {
		RelayMsg::AuthRequired { nonce, .. } => nonce,
		other => panic!("expected AuthRequired, got {other:?}"),
	}
}

fn typed(
	nonce: [u8; 16],
	password: Option<&str>,
	code: Option<&str>,
) -> Option<pulsar_proto::AuthProof> {
	Some(pulsar_proto::AuthProof {
		nonce,
		password: password.map(|p| pulsar_proto::password_proof(&nonce, p)),
		totp: code.map(Into::into),
		key: None,
	})
}

fn stored(key: String) -> Option<pulsar_proto::AuthProof> {
	Some(pulsar_proto::AuthProof {
		nonce: [0; 16],
		password: None,
		totp: None,
		key: Some(key),
	})
}

/// The message of a refused login.
fn refused(m: RelayMsg) -> String {
	match m {
		RelayMsg::Error {
			code: ErrCode::BadAuth,
			message,
		} => message,
		other => panic!("expected BadAuth, got {other:?}"),
	}
}

fn issued(m: RelayMsg) -> String {
	match m {
		RelayMsg::Registered {
			auth_key: Some(key),
			..
		} => key,
		other => panic!("expected Registered with a key, got {other:?}"),
	}
}

/// The access key of a relay without an operator secret, as computed from a password.
fn key_for(password: &str) -> String {
	use hmac::{Hmac, KeyInit, Mac};
	use sha2::{Digest, Sha256};
	let mut h = Sha256::new();
	h.update(b"pulsar-relay-access-key-v1");
	h.update(password.as_bytes());
	let secret: [u8; 32] = h.finalize().into();
	let t = std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.unwrap()
		.as_secs();
	let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(&secret).unwrap();
	m.update(&PK);
	m.update(&t.to_be_bytes());
	let mac = m.finalize().into_bytes();
	t.to_be_bytes()
		.iter()
		.chain(mac[..16].iter())
		.map(|b| format!("{b:02x}"))
		.collect()
}

const BLOCKED: &str = "too many attempts, try again later";

#[tokio::test]
async fn failed_logins_block_the_source_with_one_answer() {
	let relay = auth_relay(policy(Some("right"), None), None).await;
	let s = source(1).await;
	let n = nonce(&s, relay).await;
	let key = issued(login(&s, relay, typed(n, Some("right"), None)).await);
	for i in 0..5 {
		let m = refused(login(&s, relay, typed(n, Some(&format!("x{i}")), None)).await);
		assert_ne!(m, BLOCKED);
	}
	for pw in ["right", "x9"] {
		let m = refused(login(&s, relay, typed(n, Some(pw), None)).await);
		assert_eq!(m, BLOCKED);
	}
	// A device that logged in before is not affected.
	assert!(matches!(
		login(&s, relay, stored(key)).await,
		RelayMsg::Registered { .. }
	));
}

#[tokio::test]
async fn unknown_keys_are_limited_on_a_password_only_relay() {
	let relay = auth_relay(policy(Some("right"), None), None).await;
	let s = source(1).await;
	// The same old key again and again is one guess.
	let old = key_for("before");
	for _ in 0..50 {
		let m = login(&s, relay, stored(old.clone())).await;
		assert!(matches!(m, RelayMsg::AuthRequired { .. }));
	}
	assert!(matches!(
		login(&s, relay, stored(key_for("right"))).await,
		RelayMsg::Registered { .. }
	));
	for i in 0..10 {
		login(&s, relay, stored(key_for(&format!("x{i}")))).await;
	}
	// Not checked any more: a right key gets the same answer as a wrong one.
	for pw in ["right", "x99"] {
		let m = login(&s, relay, stored(key_for(pw))).await;
		assert!(matches!(m, RelayMsg::AuthRequired { .. }), "{m:?}");
	}
	// The password still works, also next to an old key.
	let n = nonce(&s, relay).await;
	let mut proof = typed(n, Some("right"), None).unwrap();
	proof.key = Some(old);
	issued(login(&s, relay, Some(proof)).await);
}

#[tokio::test]
async fn an_operator_secret_makes_keys_independent_of_the_password() {
	let auth = || policy(Some("right"), None);
	let relay = auth_relay(auth(), Some("operator")).await;
	let s = source(1).await;
	let m = login(&s, relay, stored(key_for("right"))).await;
	assert!(matches!(m, RelayMsg::AuthRequired { .. }), "{m:?}");
	let n = nonce(&s, relay).await;
	let key = issued(login(&s, relay, typed(n, Some("right"), None)).await);
	// The key survives a restart with the same secret, not one with another secret.
	for (secret, valid) in [("operator", true), ("changed", false)] {
		let relay = auth_relay(auth(), Some(secret)).await;
		let m = login(&s, relay, stored(key.clone())).await;
		assert_eq!(matches!(m, RelayMsg::Registered { .. }), valid, "{m:?}");
	}
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn wrong_passwords_from_many_sources_do_not_block_others() {
	let secret: &[u8] = b"12345678901234567890";
	for auth in [
		policy(Some("right"), None),
		policy(Some("right"), Some(secret)),
	] {
		let relay = auth_relay(auth, None).await;
		for a in 2..42 {
			let s = source(a).await;
			let n = nonce(&s, relay).await;
			for i in 0..5 {
				let guess = typed(n, Some(&format!("x{i}")), Some("000000"));
				refused(login(&s, relay, guess).await);
			}
		}
		let s = source(200).await;
		let n = nonce(&s, relay).await;
		let m = refused(login(&s, relay, typed(n, Some("wrong"), None)).await);
		assert_ne!(m, BLOCKED);
	}
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn wrong_codes_from_many_sources_are_limited() {
	let relay = auth_relay(policy(None, Some(b"12345678901234567890")), None).await;
	for a in 2..22 {
		let s = source(a).await;
		let n = nonce(&s, relay).await;
		for i in 0..5 {
			// Not six digits: never right by accident.
			refused(login(&s, relay, typed(n, None, Some(&format!("x{i}")))).await);
		}
	}
	let s = source(200).await;
	let n = nonce(&s, relay).await;
	let m = refused(login(&s, relay, typed(n, None, Some("x"))).await);
	assert_eq!(m, BLOCKED);
}

/// Both ends hear after how many bytes the relay drops their session, and that is what it does:
/// it counts the payloads of both directions together.
#[tokio::test]
async fn both_ends_are_told_the_data_limit() {
	for limit in [Some(1000), None] {
		let relay = start_with(Limits {
			per_session_total: limit,
			..Default::default()
		})
		.await;
		let (a, b) = (client().await, client().await);
		let (id_a, token_a) = register(&a, relay, "A").await;
		let (id_b, token_b) = register(&b, relay, "B").await;
		let ext = |sock| async move {
			let mut buf = vec![0u8; 2048];
			let got = timeout(Duration::from_secs(2), UdpSocket::recv_from(sock, &mut buf));
			let (n, _) = got.await.expect("an answer").unwrap();
			// An older client reads the same datagram.
			let (msg, ext) = decode_relay(&buf[..n]).unwrap();
			assert_eq!(decode::<RelayMsg>(&buf[..n]).unwrap(), msg);
			ext
		};
		let told = limit.map(|total_bytes| SessionExt { total_bytes });
		let session = 0x5353;
		let connect = ClientMsg::Connect {
			id: id_a,
			token: token_a,
			target: id_b,
			session,
			hello: vec![1],
		};
		send(&a, relay, &connect).await;
		assert_eq!(ext(&b).await, told);
		let accept = ClientMsg::Accept {
			id: id_b,
			token: token_b,
			session,
			answer: vec![2],
		};
		send(&b, relay, &accept).await;
		assert_eq!(ext(&a).await, told);

		let data = |id, token, len| ClientMsg::RelayData {
			id,
			token,
			session,
			payload: vec![7; len],
		};
		send(&a, relay, &data(id_a, token_a, 600)).await;
		assert!(matches!(recv(&b).await, RelayMsg::RelayData { .. }));
		send(&b, relay, &data(id_b, token_b, 400)).await;
		assert!(matches!(recv(&a).await, RelayMsg::RelayData { .. }));
		send(&a, relay, &data(id_a, token_a, 1)).await;
		let mut buf = [0u8; 2048];
		let more = timeout(Duration::from_millis(300), b.recv_from(&mut buf)).await;
		assert_eq!(more.is_err(), limit.is_some());
	}
}
