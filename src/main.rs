use std::net::SocketAddr;

use clap::Parser;
use pulsar_proto::DEFAULT_RELAY_PORT;
use pulsar_relay::{parse_rate, parse_size, Limits, Relay};
use tracing_subscriber::EnvFilter;

/// Pulsar relay / rendezvous server.
#[derive(Parser, Debug)]
#[command(name = "pulsar-relay", version, about)]
struct Args {
	/// Full bind address `host:port` (overrides --host/--port).
	#[arg(long, env = "PULSAR_RELAY_BIND")]
	bind: Option<SocketAddr>,

	/// Host/interface to bind.
	#[arg(long, env = "PULSAR_RELAY_HOST", default_value = "0.0.0.0")]
	host: String,

	/// UDP port to listen on.
	#[arg(long, short, env = "PULSAR_RELAY_PORT", default_value_t = DEFAULT_RELAY_PORT)]
	port: u16,

	/// Per-device forward-rate cap, e.g. `10mbit` / `2mb`. Default: unlimited.
	#[arg(long, env = "PULSAR_RELAY_USER_RATE")]
	user_rate: Option<String>,

	/// Per-device cumulative data cap, e.g. `5gb`. Default: unlimited.
	#[arg(long, env = "PULSAR_RELAY_USER_DATA")]
	user_data: Option<String>,

	/// Per-source-IP forward-rate cap, e.g. `50mbit`. Default: unlimited.
	#[arg(long, env = "PULSAR_RELAY_IP_RATE")]
	ip_rate: Option<String>,

	/// Per-source-IP cumulative data cap, e.g. `20gb`. Default: unlimited.
	#[arg(long, env = "PULSAR_RELAY_IP_DATA")]
	ip_data: Option<String>,

	/// Per-SESSION forward-rate cap, e.g. `10mbit`. Unlike `--user-rate`, this caps each
	/// relay session independently (two panes from one device each get the full budget), and
	/// is advertised to the client so its encoder starts within the cap. Default: unlimited.
	#[arg(long, env = "PULSAR_RELAY_SESSION_RATE")]
	session_rate: Option<String>,

	/// Per-session cumulative data cap, e.g. `2gb`. Default: unlimited.
	#[arg(long, env = "PULSAR_RELAY_SESSION_DATA")]
	session_data: Option<String>,

	/// Require a PASSWORD to register on this relay (v4 auth). Clients are prompted for it
	/// in Settings → Network. The raw password never travels the wire (nonce-bound SHA-256
	/// proof). Default: no password (open relay).
	#[arg(long, env = "PULSAR_RELAY_AUTH_PASSWORD", hide_env_values = true)]
	auth_password: Option<String>,

	/// Require a TOTP / 2FA code to register, given as the shared secret in base32 (the same
	/// string an authenticator app is seeded with). Combine with `--auth-password` for MFA.
	/// Default: no 2FA.
	#[arg(long, env = "PULSAR_RELAY_AUTH_TOTP", hide_env_values = true)]
	auth_totp: Option<String>,

	/// Advertise and enforce end-to-end encryption: the relay tells clients E2E is required
	/// (they always encrypt anyway) and refuses to rendezvous a Connect that isn't carrying a
	/// real handshake. Default: off (Pulsar sessions are still always E2E either way).
	#[arg(long, env = "PULSAR_RELAY_REQUIRE_E2E")]
	require_e2e: bool,

	/// Enroll 2FA: print a fresh TOTP secret with a scannable QR code, the manual-entry
	/// code for when a QR can't be scanned, and the flag to start the relay with. Prints
	/// and exits — nothing is stored, so re-running mints a NEW secret. Pass an existing
	/// `--auth-totp` alongside it to re-display THAT secret's QR instead of rotating it.
	#[arg(long)]
	generate_totp: bool,

	/// Serve server-wide counters (bytes relayed, relaying sessions, uptime) as JSON at
	/// `GET /stats` on this TCP address, e.g. `0.0.0.0:21117` inside a container. Nothing
	/// per device or address is exposed, but keep the port on a private network.
	#[arg(long, env = "PULSAR_RELAY_STATS_BIND")]
	stats_bind: Option<SocketAddr>,

	/// Secret that keys device-ID derivation. A device's 9-digit ID is computed from its
	/// public key, so it stays the same across restarts and upgrades with nothing stored.
	/// Set one on a public relay (any long random string) and keep it: without it IDs are
	/// still stable, but anyone can compute them. It also protects the access keys of a relay
	/// with a password. Changing it renumbers every device and asks for the relay login once.
	#[arg(long, env = "PULSAR_RELAY_ID_SECRET", hide_env_values = true)]
	id_secret: Option<String>,

	/// Devices that may be registered from one source address at once (IPv6: one /64);
	/// 0 = unlimited. Raise it when a proxy in front of the relay makes every client appear
	/// under one address.
	#[arg(long, env = "PULSAR_RELAY_MAX_DEVICES_PER_IP", default_value_t = pulsar_relay::DEFAULT_MAX_DEVICES_PER_SOURCE)]
	max_devices_per_ip: usize,

	/// Refuse devices that don't prove possession of their key at registration (clients
	/// from before the proof get an "update required" error). Default: off — they are let
	/// in, but can never displace a device that proved it.
	#[arg(long, env = "PULSAR_RELAY_REQUIRE_POP")]
	require_pop: bool,
}

fn opt_rate(v: &Option<String>, what: &str) -> anyhow::Result<Option<u64>> {
	match v {
		Some(s) => {
			Ok(Some(parse_rate(s).ok_or_else(|| {
				anyhow::anyhow!("invalid {what} rate: {s:?}")
			})?))
		}
		None => Ok(None),
	}
}

fn opt_size(v: &Option<String>, what: &str) -> anyhow::Result<Option<u64>> {
	match v {
		Some(s) => {
			Ok(Some(parse_size(s).ok_or_else(|| {
				anyhow::anyhow!("invalid {what} size: {s:?}")
			})?))
		}
		None => Ok(None),
	}
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
	tracing_subscriber::fmt()
		.with_env_filter(
			EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
		)
		.init();

	let args = Args::parse();
	let addr: SocketAddr = match args.bind {
		Some(a) => a,
		None => format!("{}:{}", args.host, args.port).parse()?,
	};

	// 2FA enrollment: print the QR + manual code and exit without starting the relay.
	if args.generate_totp {
		let label = addr.to_string();
		// Re-display an existing secret if one was passed, else mint a fresh one — so an
		// operator can recover a lost QR without invalidating everyone's enrollment.
		let e = match &args.auth_totp {
			Some(s) => {
				pulsar_relay::base32_decode(s)
					.filter(|b| !b.is_empty())
					.ok_or_else(|| anyhow::anyhow!("--auth-totp is not a valid base32 secret"))?;
				pulsar_relay::enrollment_from_secret(s, &label, "Pulsar")
			}
			None => pulsar_relay::generate_totp(&label, "Pulsar"),
		};
		println!("{}", e.qr_terminal);
		println!("Pulsar relay 2FA (TOTP) enrollment");
		println!("  Scan the QR above with any authenticator app (Google Authenticator, Aegis, 1Password, …).");
		println!("  Can't scan? Enter this code by hand:");
		println!("      {}", e.secret_grouped);
		println!("  Setup URI: {}", e.uri);
		println!();
		println!("  Then start the relay with:");
		println!("      pulsar-relay --auth-totp {}", e.secret);
		println!("  (add --auth-password <pw> to require BOTH factors)");
		return Ok(());
	}

	let limits = Limits {
		per_user_bps: opt_rate(&args.user_rate, "--user-rate")?,
		per_user_total: opt_size(&args.user_data, "--user-data")?,
		per_ip_bps: opt_rate(&args.ip_rate, "--ip-rate")?,
		per_ip_total: opt_size(&args.ip_data, "--ip-data")?,
		per_session_bps: opt_rate(&args.session_rate, "--session-rate")?,
		per_session_total: opt_size(&args.session_data, "--session-data")?,
	};
	// v4 auth policy (default open). A base32 TOTP secret is decoded up front so a typo
	// fails fast at startup rather than silently rejecting every 2FA login.
	let totp_secret = match &args.auth_totp {
		Some(s) => Some(
			pulsar_relay::base32_decode(s)
				.filter(|b| !b.is_empty())
				.ok_or_else(|| anyhow::anyhow!("--auth-totp is not a valid base32 secret"))?,
		),
		None => None,
	};
	let auth = pulsar_relay::RelayAuth {
		password: args.auth_password.clone(),
		totp_secret,
		require_e2e: args.require_e2e,
	};
	let auth_summary = (
		auth.password.is_some(),
		auth.totp_secret.is_some(),
		auth.require_e2e,
	);

	let mut relay = Relay::bind(addr)
		.await?
		.with_limits(limits)
		.with_auth(auth)
		.with_require_pop(args.require_pop)
		.with_max_devices_per_source(args.max_devices_per_ip);
	match args.id_secret.as_deref().filter(|s| !s.is_empty()) {
		Some(secret) => relay = relay.with_id_secret(secret.as_bytes()),
		None => tracing::warn!(
			"no --id-secret: device IDs are stable but computable by anyone; set PULSAR_RELAY_ID_SECRET on a public relay"
		),
	}
	if auth_summary.0 && !auth_summary.1 && args.id_secret.as_deref().unwrap_or_default().is_empty()
	{
		tracing::warn!("password without --id-secret or 2FA: use a long random password, or set PULSAR_RELAY_ID_SECRET as well (this gives every device a new ID once)");
	}
	tracing::info!(
		%addr, ?limits,
		password = auth_summary.0, totp = auth_summary.1, require_e2e = auth_summary.2,
		"pulsar-relay listening (UDP)"
	);
	if let Some(stats_addr) = args.stats_bind {
		let stats = relay.stats();
		tokio::spawn(async move {
			if let Err(e) = pulsar_relay::serve_stats(stats_addr, stats).await {
				tracing::error!(%stats_addr, error = %e, "relay stats endpoint failed");
			}
		});
	}
	relay.run().await?;
	Ok(())
}
