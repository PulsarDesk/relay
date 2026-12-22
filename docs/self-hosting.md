# Self-hosting details

Options for running your own relay. Back to the [README](../README.md).

The relay does three jobs:

- **Issues device IDs** — assigns each device its stable 9-digit ID
  (mapped by public key, so a device keeps its ID across restarts).
- **Coordinates P2P** — brokers the rendezvous + UDP hole-punch between two peers.
- **Relays traffic** — forwards ciphertext when direct P2P fails (NAT/firewall).

It is **zero-knowledge**: all session traffic is end-to-end encrypted (X25519 +
ChaCha20-Poly1305), so the relay only ever forwards opaque ciphertext. Run your
own and you own identity distribution + fallback transport end to end.

## Run

```bash
cargo run --release            # binds the default UDP port
cargo run --release -- --help  # options (bind addr/port, buffers, …)
```

### Authentication (optional — default OPEN)

A relay can require a **password**, a **TOTP (2FA) code**, or both, and can advertise +
enforce end-to-end encryption. All off by default.

```bash
pulsar-relay --auth-password s3cret                 # password only
pulsar-relay --auth-totp JBSWY3DPEHPK3PXP           # 2FA only (base32 secret)
pulsar-relay --auth-password s3cret --auth-totp …   # both = MFA
pulsar-relay --require-e2e                          # advertise + enforce E2E
```

The raw password never travels the plaintext UDP control wire — the relay issues a
per-attempt challenge nonce and the client returns `SHA-256(nonce || password)`. TOTP is
RFC 6238 (HMAC-SHA1, 6 digits, 30 s).

Use a **long random password**, and add 2FA or set `--id-secret` / `PULSAR_RELAY_ID_SECRET` (a
long random string, keep it) next to it. Setting the secret on a running relay gives every device
a new ID once and asks for the login once more. After 5 wrong logins an address has to wait 5
minutes; devices that already logged in are not affected. After you change the password, restart
Pulsar on the devices that were online: older versions keep sending the old password, which blocks
their address.

**Enrolling 2FA** prints a scannable QR plus a manual-entry code for when a QR can't be
scanned:

```bash
pulsar-relay --generate-totp                        # new secret + QR + manual code
pulsar-relay --generate-totp --auth-totp <secret>   # re-show an existing enrollment
```

Pulsar sessions are **always** end-to-end encrypted (the relay forwards only sealed blobs
and knows just which id talks to which), so `--require-e2e` states and enforces that
policy rather than adding a cipher.

### Limits per address

One source address may have 1024 devices online. If a proxy in front of the relay makes all
clients appear under one address, raise this with `--max-devices-per-ip` (0 = unlimited). The limit
on wrong logins then counts for all of them together, so on a relay with a password let it see the
real addresses (host networking, or no proxy).

### Docker

```bash
docker run -d --name pulsar-relay -p 21116:21116/udp ghcr.io/pulsardesk/relay
# with per-session bandwidth limits:
docker run -d -p 21116:21116/udp ghcr.io/pulsardesk/relay --session-rate 10mbit
# or build locally:
docker build -t pulsar-relay . && docker run -d -p 21116:21116/udp pulsar-relay
```

The image is a static musl build on a `scratch` base (a few MB); the port is
**UDP**, so the `/udp` suffix matters.

### Linux host: UDP buffers

A stock Linux kernel caps a socket's buffers at 208 KiB, and a relay that busy drops
datagrams in every burst (the relay logs a WARN at start when it got under 1 MiB). Raise the
caps once on the **host** (a container cannot change `net.core.*`), then restart the relay:

```bash
printf 'net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
' | sudo tee /etc/sysctl.d/60-pulsar-relay.conf
sudo sysctl --system
```

## Test

```bash
cargo test
```

Depends on the shared wire protocol
[`PulsarDesk/pulsar-proto`](https://github.com/PulsarDesk/pulsar-proto)
(git dependency).

