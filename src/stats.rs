//! Server-wide relay counters and the optional internal stats endpoint.
//!
//! Only totals exist here: bytes received and forwarded for relayed sessions, how many
//! sessions are relaying right now, how many connections were set up, and a HyperLogLog
//! sketch that estimates how many distinct devices registered today (UTC). The sketch keeps
//! 4096 small counters — the longest run of leading zeros seen in a keyed hash — so no
//! device ID, key or address can be read back from it. The endpoint (`--stats-bind`) is
//! meant for a private network (the API next to the relay reads it for
//! pulsardesk.com/status); don't publish its port.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{timeout, Duration, Instant};

/// HyperLogLog precision: 2^12 registers, about 1.6 % standard error.
const HLL_BITS: u32 = 12;
const HLL_REGISTERS: usize = 1 << HLL_BITS;

/// Running totals since the relay started. Cheap to update from the event loop.
#[derive(Debug)]
pub struct RelayStats {
	started: Instant,
	bytes_in: AtomicU64,
	bytes_out: AtomicU64,
	relayed_sessions: AtomicU64,
	devices_online: AtomicU64,
	devices_proven: AtomicU64,
	connections: AtomicU64,
	session_cap_kbps: AtomicU64,
	session_cap_bytes: AtomicU64,
	/// UTC day (days since the epoch) the sketch below covers.
	unique_day: AtomicU32,
	unique: Vec<AtomicU8>,
}

impl Default for RelayStats {
	fn default() -> Self {
		Self {
			started: Instant::now(),
			bytes_in: AtomicU64::new(0),
			bytes_out: AtomicU64::new(0),
			relayed_sessions: AtomicU64::new(0),
			devices_online: AtomicU64::new(0),
			devices_proven: AtomicU64::new(0),
			connections: AtomicU64::new(0),
			session_cap_kbps: AtomicU64::new(0),
			session_cap_bytes: AtomicU64::new(0),
			unique_day: AtomicU32::new(utc_day()),
			unique: (0..HLL_REGISTERS).map(|_| AtomicU8::new(0)).collect(),
		}
	}
}

/// Days since the UNIX epoch, UTC.
fn utc_day() -> u32 {
	std::time::SystemTime::now()
		.duration_since(std::time::UNIX_EPOCH)
		.map(|d| (d.as_secs() / 86_400) as u32)
		.unwrap_or(0)
}

impl RelayStats {
	pub(crate) fn add_in(&self, n: usize) {
		self.bytes_in.fetch_add(n as u64, Ordering::Relaxed);
	}

	pub(crate) fn add_out(&self, n: usize) {
		self.bytes_out.fetch_add(n as u64, Ordering::Relaxed);
	}

	pub(crate) fn set_relayed_sessions(&self, n: usize) {
		self.relayed_sessions.store(n as u64, Ordering::Relaxed);
	}

	pub(crate) fn set_devices_online(&self, n: usize) {
		self.devices_online.store(n as u64, Ordering::Relaxed);
	}

	/// Online devices that proved possession of their key (how close `--require-pop` is).
	pub(crate) fn set_devices_proven(&self, n: usize) {
		self.devices_proven.store(n as u64, Ordering::Relaxed);
	}

	/// A new rendezvous (a Connect that created a session).
	pub(crate) fn add_connection(&self) {
		self.connections.fetch_add(1, Ordering::Relaxed);
	}

	/// The operator's per-session limits, published so the status page can show them.
	pub(crate) fn set_session_caps(&self, kbps: u32, bytes: Option<u64>) {
		self.session_cap_kbps
			.store(u64::from(kbps), Ordering::Relaxed);
		self.session_cap_bytes
			.store(bytes.unwrap_or(0), Ordering::Relaxed);
	}

	/// Count a registration in today's distinct-device sketch. Only the keyed hash's
	/// register index and leading-zero run are kept.
	pub(crate) fn saw_device(&self, key: &[u8; 32], pubkey: &[u8; 32]) {
		use sha2::Digest;
		let today = utc_day();
		if self.unique_day.swap(today, Ordering::Relaxed) != today {
			for r in &self.unique {
				r.store(0, Ordering::Relaxed);
			}
		}
		let mut h = sha2::Sha256::new();
		h.update(b"pulsar-relay-unique-v1");
		h.update(key);
		h.update(pubkey);
		let d = h.finalize();
		let v = u64::from_le_bytes(d[..8].try_into().expect("8 bytes"));
		let idx = (v >> (64 - HLL_BITS)) as usize;
		let rest = v << HLL_BITS;
		let rank = (rest.leading_zeros().min(64 - HLL_BITS) + 1) as u8;
		self.unique[idx].fetch_max(rank, Ordering::Relaxed);
	}

	/// Payload bytes received for relayed sessions.
	pub fn bytes_in(&self) -> u64 {
		self.bytes_in.load(Ordering::Relaxed)
	}

	/// Bytes forwarded to session peers.
	pub fn bytes_out(&self) -> u64 {
		self.bytes_out.load(Ordering::Relaxed)
	}

	/// Sessions that relayed data in the last [`crate::RELAYED_RECENTLY`].
	pub fn relayed_sessions(&self) -> u64 {
		self.relayed_sessions.load(Ordering::Relaxed)
	}

	/// Today's distinct-device sketch as hex (two characters per register).
	fn unique_hex(&self) -> String {
		let mut out = String::with_capacity(HLL_REGISTERS * 2);
		for r in &self.unique {
			out.push_str(&format!("{:02x}", r.load(Ordering::Relaxed)));
		}
		out
	}

	/// Estimated distinct devices today (HyperLogLog with the small-range correction).
	pub fn unique_today(&self) -> u64 {
		let m = HLL_REGISTERS as f64;
		let (mut sum, mut zeros) = (0.0f64, 0u32);
		for r in &self.unique {
			let v = r.load(Ordering::Relaxed);
			sum += 2f64.powi(-i32::from(v));
			if v == 0 {
				zeros += 1;
			}
		}
		let raw = 0.7213 / (1.0 + 1.079 / m) * m * m / sum;
		let est = if raw <= 2.5 * m && zeros > 0 {
			m * (m / f64::from(zeros)).ln()
		} else {
			raw
		};
		est.round() as u64
	}

	/// The counters as a JSON object.
	pub fn to_json(&self) -> String {
		format!(
			"{{\"version\":\"{}\",\"uptime_seconds\":{},\"bytes_in\":{},\"bytes_out\":{},\"relayed_sessions\":{},\"devices_online\":{},\"devices_proven\":{},\"connections\":{},\"session_cap_kbps\":{},\"session_cap_bytes\":{},\"unique_day\":{},\"unique_today\":{},\"unique_hll\":\"{}\"}}",
			env!("CARGO_PKG_VERSION"),
			self.started.elapsed().as_secs(),
			self.bytes_in(),
			self.bytes_out(),
			self.relayed_sessions(),
			self.devices_online.load(Ordering::Relaxed),
			self.devices_proven.load(Ordering::Relaxed),
			self.connections.load(Ordering::Relaxed),
			self.session_cap_kbps.load(Ordering::Relaxed),
			self.session_cap_bytes.load(Ordering::Relaxed),
			self.unique_day.load(Ordering::Relaxed),
			self.unique_today(),
			self.unique_hex()
		)
	}
}

/// Serve `GET /stats` (JSON) on `addr` over plain HTTP, one short request per connection.
/// Runs on its own task, so it never touches the relay's UDP event loop.
pub async fn serve_stats(addr: SocketAddr, stats: Arc<RelayStats>) -> std::io::Result<()> {
	let listener = TcpListener::bind(addr).await?;
	tracing::info!(%addr, "relay stats endpoint listening (keep it on a private network)");
	loop {
		let (mut conn, _) = match listener.accept().await {
			Ok(c) => c,
			Err(e) => {
				tracing::debug!(error = %e, "stats: accept failed");
				continue;
			}
		};
		let stats = stats.clone();
		tokio::spawn(async move {
			let mut buf = [0u8; 1024];
			let n = match timeout(Duration::from_secs(2), conn.read(&mut buf)).await {
				Ok(Ok(n)) => n,
				_ => return,
			};
			let req = String::from_utf8_lossy(&buf[..n]);
			let line = req.lines().next().unwrap_or("");
			let (status, body) = if line.starts_with("GET /stats ") || line == "GET /stats" {
				("200 OK", stats.to_json())
			} else {
				("404 Not Found", "{\"error\":\"not found\"}".to_string())
			};
			let resp = format!(
				"HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
				body.len()
			);
			let _ = timeout(Duration::from_secs(2), conn.write_all(resp.as_bytes())).await;
			let _ = conn.shutdown().await;
		});
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn sketch_estimates_distinct_devices_and_ignores_repeats() {
		let s = RelayStats::default();
		let key = [1u8; 32];
		for i in 0..5000u32 {
			let mut pk = [0u8; 32];
			pk[..4].copy_from_slice(&i.to_le_bytes());
			s.saw_device(&key, &pk);
			s.saw_device(&key, &pk); // a heartbeat re-register counts once
		}
		let est = s.unique_today() as f64;
		assert!((est - 5000.0).abs() < 5000.0 * 0.06, "estimate {est}");
		assert_eq!(s.unique_hex().len(), HLL_REGISTERS * 2);
	}

	#[test]
	fn empty_sketch_is_zero_and_json_has_the_fields() {
		let s = RelayStats::default();
		assert_eq!(s.unique_today(), 0);
		s.set_session_caps(20_000, Some(20_000_000_000));
		let j = s.to_json();
		for f in [
			"\"session_cap_kbps\":20000",
			"\"session_cap_bytes\":20000000000",
			"\"connections\":0",
			"\"unique_today\":0",
			"\"unique_hll\":\"",
		] {
			assert!(j.contains(f), "{f} missing in {j}");
		}
	}
}
