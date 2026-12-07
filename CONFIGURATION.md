# Configuration & Alternative Client Migration

This guide documents the file locations, schemas, validation rules, and cryptographic formats used by `bastiodon-gate` so you can author configuration files manually or migrate registrations from alternative Cloudflare WARP / MASQUE clients (such as `usque` or custom API tooling).

## File Locations & Multi-Instance Isolation

By default, `bastiodon-gate` follows the XDG Base Directory specification:

| File | Default Path | Purpose |
| --- | --- | --- |
| Credentials | `$XDG_CONFIG_HOME/bastiodon-gate/credentials.json` | Device identity, keys, endpoints, and tunnel IPs (`0600`) |
| Settings | `$XDG_CONFIG_HOME/bastiodon-gate/settings.toml` | Daemon, MASQUE tunnel, DNS, and logging preferences (optional) |
| IPC Socket | `$XDG_RUNTIME_DIR/bastiodon-gate/daemon.sock` | Local `AF_UNIX` control and stream-multiplexing socket |
| Spawn Lock | `$XDG_RUNTIME_DIR/bastiodon-gate/daemon.lock` | File lock preventing concurrent daemon auto-starts |
| Daemon Log | `$XDG_STATE_HOME/bastiodon-gate/daemon.log` | Rotating daemon log file |

### Named Profiles (`--profile`)

Pass `--profile <name>` (`-p <name>`, or `BASTIODON_GATE_PROFILE`) to isolate all files under a `profiles/<name>/` subdirectory of each XDG base directory (for example, `$XDG_CONFIG_HOME/bastiodon-gate/profiles/acme/credentials.json`).

Profile names must match `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`.

### Custom Paths (`--config` / `--credentials`)

You can point directly to files anywhere on disk using `--config <path>` (`-c`, `BASTIODON_GATE_CONFIG`) and `--credentials <path>` (`BASTIODON_GATE_CREDENTIALS`).

When either override is set, `bastiodon-gate` automatically scopes the runtime socket, lock, and log filenames to `daemon-<hash>.sock`, `daemon-<hash>.lock`, and `daemon-<hash>.log`, where `<hash>` is the first 12 hex characters of the SHA-256 digest of `<abs_settings_path>\0<abs_credentials_path>`. Multiple configurations can therefore run concurrently without colliding.

---

## `credentials.json` Schema

`credentials.json` stores the Cloudflare WARP / Zero Trust MASQUE (`CONNECT-IP`) device state. When saved by `bastiodon-gate`, it is written atomically with `0600` permissions; keep permissions restricted to owner read/write when creating it manually.

### Example

```json
{
  "private_key": "MHcCAQEEI...",
  "endpoint_v4": "162.159.197.4",
  "endpoint_v6": "2606:4700:d0::a29f:c504",
  "endpoint_h2_v4": "162.159.198.2",
  "endpoint_h2_v6": "",
  "endpoint_pub_key": "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...\n-----END PUBLIC KEY-----\n",
  "id": "00000000-0000-0000-0000-000000000000",
  "access_token": "your-device-access-token",
  "ipv4": "100.96.0.2",
  "ipv6": "fd01::2",
  "zero_trust": true
}
```

### Field Reference

| Field | Type | Required | Format & Notes |
| --- | --- | --- | --- |
| `private_key` | string | **Yes** | Standard Base64 of a DER-encoded SEC 1 (RFC 5915) ECDSA P-256 private key (`x509.MarshalECPrivateKey`). **Not** a WireGuard Curve25519 key. |
| `endpoint_pub_key` | string | **Yes** | PEM-encoded PKIX `PUBLIC KEY` (`SubjectPublicKeyInfo`) containing the Cloudflare endpoint's ECDSA public key. Used for TLS public-key pinning unless `tunnel.insecure = true`. |
| `endpoint_v4` | string | Conditional | Bare IPv4 address **without** `:port` (e.g. `"162.159.197.4"`). Required on load if `endpoint_v6` is empty, and required at tunnel startup when `tunnel.endpoint_ipv6 = false` (default). |
| `endpoint_v6` | string | Conditional | Bare IPv6 address **without** brackets or `:port` (e.g. `"2606:4700:d0::a29f:c504"`). Required on load if `endpoint_v4` is empty, and required at tunnel startup when `tunnel.endpoint_ipv6 = true`. |
| `ipv4` | string | Conditional | Tunnel-local IPv4 address **without** CIDR prefix length (e.g. `"100.96.0.2"` or `"172.16.0.2"`). Required on load if `ipv6` is empty, and required at tunnel startup when `tunnel.tunnel_ipv4 = true` (default). |
| `ipv6` | string | Conditional | Tunnel-local IPv6 address **without** CIDR prefix length (e.g. `"fd01::2"`). Required on load if `ipv4` is empty, and required at tunnel startup when `tunnel.tunnel_ipv6 = true` (default). |
| `zero_trust` | boolean | No | Defaults to `false`. Controls the default TLS SNI when `tunnel.sni` is empty: `true` uses `zt-masque.cloudflareclient.com`; `false` uses `consumer-masque.cloudflareclient.com`. |
| `id` | string | For `enroll` | Cloudflare device UUID. Required to run `bastiodon-gate enroll`; not needed solely to bring up the tunnel. |
| `access_token` | string | For `enroll` | Cloudflare device bearer token. Required to run `bastiodon-gate enroll`; not needed solely to bring up the tunnel. |
| `endpoint_h2_v4` | string | No | Optional HTTP/2 endpoint IPv4 kept for `usque` `config.json` compatibility. `bastiodon-gate` currently only uses HTTP/3 over QUIC (`endpoint_v4` / `endpoint_v6`). |
| `endpoint_h2_v6` | string | No | Optional HTTP/2 endpoint IPv6 kept for `usque` `config.json` compatibility. |

### Validation Pitfalls

1. **No ports or brackets in `endpoint_v4` / `endpoint_v6`:** `bastiodon-gate` parses these with Go's `net.ParseIP` and combines the result with `tunnel.connect_port` (default `443`). Values like `"162.159.197.4:0"`, `"162.159.197.4:443"`, or `"[2606:4700:d0::1]:0"` will fail startup with `invalid UDP endpoint IP`.
2. **No CIDR suffixes in `ipv4` / `ipv6`:** `bastiodon-gate` parses these with `netip.ParseAddr`. Strip any `/32` or `/128` suffix (e.g., use `"100.96.0.2"`, not `"100.96.0.2/32"`).
3. **Dual-stack settings must match populated addresses:** By default, both `tunnel.tunnel_ipv4` and `tunnel.tunnel_ipv6` are `true`. If your credentials only provide `ipv4` (or only `ipv6`), disable the missing family in `settings.toml` (`tunnel_ipv6 = false` or `tunnel_ipv4 = false`).

---

## Migrating from Alternative Clients

### From `usque`

`bastiodon-gate`'s `credentials.json` uses the exact same JSON schema as `usque`'s `config.json`.

You can either copy your existing file:

```sh
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/bastiodon-gate"
cp /path/to/usque/config.json "${XDG_CONFIG_HOME:-$HOME/.config}/bastiodon-gate/credentials.json"
chmod 600 "${XDG_CONFIG_HOME:-$HOME/.config}/bastiodon-gate/credentials.json"
```

or pass it in place with `--credentials /path/to/usque/config.json` (or `BASTIODON_GATE_CREDENTIALS`).

If your `usque` `config.json` came from an older version or manual edit, double-check that:
- `endpoint_v4` / `endpoint_v6` contain bare IP addresses without `:port` or `[...]`.
- `zero_trust` is `true` for Zero Trust accounts (or set `tunnel.sni = "zt-masque.cloudflareclient.com"` in `settings.toml`).

### From WireGuard-Based WARP Clients (`wgcf`, `warp-cli`, `.conf` profiles)

`bastiodon-gate` connects over Cloudflare's **MASQUE (`CONNECT-IP` over HTTP/3)** protocol rather than WireGuard:

- WireGuard configs (`wgcf-profile.conf`, `wg0.conf`) use **Curve25519** keys and WireGuard endpoints/ports.
- MASQUE requires an **ECDSA P-256** device keypair enrolled with the Cloudflare WARP API (`PATCH /reg/<id>` with the DER-encoded PKIX public key), which returns the MASQUE `endpoint_pub_key` and MASQUE peer endpoints.

Because Curve25519 WireGuard keys cannot be converted offline into an enrolled ECDSA P-256 MASQUE key:

- **Recommended:** Register a MASQUE device directly with `bastiodon-gate register` (pass `--jwt "<your-jwt>"` for Zero Trust).
- **Reusing an existing device registration:** If you already have the device `id` and `access_token` (for example `device_id` and `access_token` from `wgcf-account.toml`), you can enroll a fresh ECDSA P-256 keypair onto that existing device instead of creating a new device slot. Either call Cloudflare's registration API yourself to obtain the MASQUE fields below, or seed `credentials.json` with your `id`, `access_token`, and `zero_trust` flag (plus placeholder non-empty strings for `private_key`, `endpoint_pub_key`, `endpoint_v4`, and `ipv4` so initial load validation passes) and immediately run:
  ```sh
  bastiodon-gate enroll --regen-key
  ```
  `enroll --regen-key` generates a new ECDSA P-256 keypair, enrolls it using `id` and `access_token`, and overwrites `credentials.json` with the live MASQUE endpoints, `endpoint_pub_key`, and tunnel IPs. Note that enrolling a new MASQUE key on an existing device replaces that device's active public key on Cloudflare's side.

### From Custom Cloudflare WARP API Tooling

If you register and enroll devices with your own scripts against the Cloudflare WARP client API, map the enrollment response (`AccountData`) into `credentials.json` as follows:

- `private_key`: Base64 (`StdEncoding`) of the RFC 5915 SEC 1 DER ECDSA P-256 private key whose PKIX public key you enrolled.
- `endpoint_pub_key`: `config.peers[0].public_key` (PEM PKIX ECDSA public key).
- `endpoint_v4`: `config.peers[0].endpoint.v4` with any `:port` stripped.
- `endpoint_v6`: `config.peers[0].endpoint.v6` with any `:port` and `[...]` brackets stripped.
- `ipv4`: `config.interface.addresses.v4` (bare IP, no CIDR mask).
- `ipv6`: `config.interface.addresses.v6` (bare IP, no CIDR mask).
- `id`: `id`.
- `access_token`: `token` returned during initial device registration.
- `zero_trust`: `true` if `account.account_type` is `"team"` (case-insensitive) or `account.organization` / `account.managed` is non-empty; otherwise `false`.

---

## `settings.toml` Schema

`settings.toml` is optional; any omitted file or omitted key falls back to its built-in default. Durations use Go duration syntax (e.g. `"10m"`, `"30s"`, `"1s"`, `"0s"`).

### Full Annotated Example

```toml
[daemon]
# Override the local AF_UNIX socket path. When set, the lock file becomes
# "<socket_path>.lock". Leave empty to use the resolved XDG/profile path.
socket_path = ""
# Exit after this duration with no active SSH streams ("0s" disables idle exit).
idle_timeout = "10m"
# Timeout for daemon auto-start, in-tunnel DNS lookup, and remote TCP dial.
connect_timeout = "15s"

[tunnel]
# Only "http3" is currently supported.
transport = "http3"
# Connect to Cloudflare's MASQUE endpoint over IPv6 (uses endpoint_v6).
endpoint_ipv6 = false
# Remote UDP port for the QUIC/HTTP3 MASQUE connection (1..65535).
connect_port = 443
# Enable IPv4 / IPv6 inside the userspace gVisor netstack tunnel.
# At least one must be true; enabled families must exist in credentials.json.
tunnel_ipv4 = true
tunnel_ipv6 = true
# Override TLS SNI. Empty auto-selects based on credentials.json "zero_trust":
#   false -> "consumer-masque.cloudflareclient.com"
#   true  -> "zt-masque.cloudflareclient.com"
sni = ""
# Userspace TUN MTU (minimum 576).
mtu = 1280
# Initial QUIC packet size in bytes. Set to 0 to enable Path MTU Discovery;
# values > 0 fix the initial QUIC packet size and disable PMTUD.
initial_packet_size = 1350
# QUIC keepalive interval.
keepalive = "30s"
# Delay before reconnecting after tunnel loss or read failure.
reconnect_delay = "1s"
# Keep the MASQUE tunnel connected whenever the daemon is running.
always_reconnect = true
# Disable endpoint_pub_key TLS certificate pinning (not recommended).
insecure = false

[dns]
# Default in-tunnel DNS servers (must be non-empty list of valid IP literals).
# Queries are sent to UDP port 53 inside the tunnel with TCP fallback on truncation.
servers = ["1.1.1.1", "2606:4700:4700::1111"]
# Per-lookup DNS timeout.
timeout = "2s"
# Cache DNS A/AAAA answers in memory by record TTL.
cache = true

# Optional split-DNS rules. Suffixes are matched case-insensitively after
# stripping leading "*." / "." and trailing "."; longest matching suffix wins.
[[dns.split]]
suffix = ".corp.internal"
servers = ["10.0.0.2"]

[log]
# Log level: "debug", "info", "warn" (or "warning"), "error".
level = "info"
# Daemon log file path. Leave empty to use the resolved XDG/profile log path.
file = ""
# Maximum log file size in megabytes before rotation.
max_size_mb = 10
# Number of rotated log backups to retain.
max_backups = 3
```

### Validation & Runtime Behavior

- **`tunnel.transport`:** Must be `"http3"` (or omitted/empty).
- **`tunnel.connect_port`:** Must be between `1` and `65535`.
- **`tunnel.tunnel_ipv4` / `tunnel.tunnel_ipv6`:** At least one must be `true`.
- **`tunnel.mtu`:** Must be `>= 576`.
- **`dns.servers`:** Must contain at least one valid IPv4 or IPv6 literal (without port).
- **`dns.split`:** Each entry must have a non-empty `suffix` and at least one valid IP literal in `servers`. When querying a hostname, `bastiodon-gate` compares normalized suffixes (`host == suffix` or `strings.HasSuffix(host, "."+suffix)`) and routes to the longest matching rule; if none match, it uses `dns.servers`.
- **CLI overrides:** When launching the daemon directly (`bastiodon-gate daemon`), `--connect-port`, `--idle-timeout`, `--sni`, `--mtu`, `--endpoint-ipv6`, `--insecure`, `--always-reconnect`, and global `--log-level` override the corresponding `settings.toml` values for that run.

---

## Verifying a Manual Configuration

1. **Test tunnel startup in the foreground:**
   ```sh
   bastiodon-gate daemon --log-level debug
   ```
   Watch for `MASQUE tunnel connected` (or `--profile <name>` / `--config` / `--credentials` if using non-default paths).

2. **Inspect live tunnel status from another terminal:**
   ```sh
   bastiodon-gate status --json
   ```

3. **Test an SSH connection through the gate:**
   ```sh
   ssh -o ProxyCommand="bastiodon-gate connect %h %p" user@your-host.internal
   ```
