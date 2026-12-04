//! Server-wide relay counters and the optional internal stats endpoint.
//!
//! Only totals exist here: bytes received and forwarded for relayed sessions, and how many
//! sessions are relaying right now. Nothing is kept per device, address or session. The
//! endpoint (`--stats-bind`) is meant for a private network (the API next to the relay
//! reads it for pulsardesk.com/status); don't publish its port.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::{timeout, Duration, Instant};

/// Running totals since the relay started. Cheap to update from the event loop.
#[derive(Debug)]
pub struct RelayStats {
	started: Instant,
	bytes_in: AtomicU64,
	bytes_out: AtomicU64,
	relayed_sessions: AtomicU64,
}

impl Default for RelayStats {
	fn default() -> Self {
		Self {
			started: Instant::now(),
			bytes_in: AtomicU64::new(0),
			bytes_out: AtomicU64::new(0),
			relayed_sessions: AtomicU64::new(0),
		}
	}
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

	/// The counters as a JSON object.
	pub fn to_json(&self) -> String {
		format!(
			"{{\"version\":\"{}\",\"uptime_seconds\":{},\"bytes_in\":{},\"bytes_out\":{},\"relayed_sessions\":{}}}",
			env!("CARGO_PKG_VERSION"),
			self.started.elapsed().as_secs(),
			self.bytes_in(),
			self.bytes_out(),
			self.relayed_sessions()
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
