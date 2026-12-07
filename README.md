# Bastiodon Gate

An SSH `ProxyCommand` gate that multiplexes concurrent SSH sessions (with in-tunnel DNS) over a single Cloudflare WARP or Zero Trust tunnel.

## Highlights

- **Native `ProxyCommand`:** `bastiodon-gate connect %h %p` bridges `stdin`/`stdout` directly—no local SOCKS or HTTP proxy port exposed.
- **Concurrent SSH multiplexing:** Automatically starts a background user daemon on demand and shares one tunnel across all simultaneous `ssh`, `scp`, and `git` sessions.
- **Auto-idle shutdown:** Exits cleanly after `daemon.idle_timeout` when no SSH sessions are active.
- **In-tunnel DNS:** Resolves internal hostnames through the tunnel with caching and per-suffix split-DNS rules.
- **Multiple Zero Trust networks:** Run isolated instances side-by-side via `--profile` or custom `--config` / `--credentials` paths.

## Quickstart

1. **Build:**
   ```sh
   go build -o bastiodon-gate .
   ```

2. **Register** (consumer WARP or Cloudflare Zero Trust):
   ```sh
   # Consumer WARP
   ./bastiodon-gate register --accept-tos

   # Cloudflare Zero Trust
   ./bastiodon-gate register --jwt "<your-jwt>" --name my-laptop --accept-tos
   ```

3. **Configure SSH** (`~/.ssh/config`, or generate with `./bastiodon-gate ssh-config`):
   ```sshconfig
   Host *.corp.internal
       ProxyCommand /path/to/bastiodon-gate connect %h %p
   ```

4. **Connect normally:**
   ```sh
   ssh user@git.corp.internal
   ```
   The background daemon starts automatically on the first connection.

## Multiple Zero Trust Networks

Use `--profile` to keep separate accounts, settings, and background daemons completely isolated:

```sh
./bastiodon-gate register --profile acme --jwt "<acme-jwt>" --accept-tos
./bastiodon-gate register --profile globex --jwt "<globex-jwt>" --accept-tos
```

```sshconfig
Host *.acme.internal
    ProxyCommand /path/to/bastiodon-gate connect --profile acme %h %p

Host *.globex.internal
    ProxyCommand /path/to/bastiodon-gate connect --profile globex %h %p
```

You can also pass `--config <path>` and `--credentials <path>` directly; each distinct path pair automatically gets an isolated background daemon.

## Configuration (Optional)

`bastiodon-gate` works out of the box with defaults. To customize behavior, create `$XDG_CONFIG_HOME/bastiodon-gate/settings.toml` (or `profiles/<name>/settings.toml`). See [CONFIGURATION.md](CONFIGURATION.md) for the full `settings.toml` and `credentials.json` specification, path isolation rules, and migration instructions for `usque` and other clients.

```toml
[daemon]
idle_timeout = "10m"          # Set to "0s" to keep the daemon running indefinitely

[dns]
servers = ["1.1.1.1", "2606:4700:4700::1111"]

[[dns.split]]
suffix = ".corp.internal"
servers = ["10.0.0.2"]
```

<details>
<summary>All <code>settings.toml</code> options</summary>

| Key | Default | Description |
| --- | --- | --- |
| `daemon.socket_path` | XDG runtime path | Override local socket path |
| `daemon.idle_timeout` | `"10m"` | Exit after this idle duration (`"0s"` disables) |
| `daemon.connect_timeout` | `"15s"` | Timeout for daemon startup, DNS, and dial |
| `tunnel.connect_port` | `443` | Remote Cloudflare endpoint port |
| `tunnel.endpoint_ipv6` | `false` | Connect to Cloudflare over IPv6 |
| `tunnel.tunnel_ipv4` | `true` | Enable IPv4 inside the tunnel |
| `tunnel.tunnel_ipv6` | `true` | Enable IPv6 inside the tunnel |
| `tunnel.mtu` | `1280` | Tunnel MTU |
| `tunnel.initial_packet_size` | `1350` | Initial QUIC packet size (`0` enables PMTU discovery) |
| `tunnel.keepalive` | `"30s"` | Tunnel keepalive interval |
| `tunnel.reconnect_delay` | `"1s"` | Delay before reconnecting after tunnel loss |
| `tunnel.always_reconnect` | `true` | Keep the tunnel connected while the daemon is alive |
| `tunnel.sni` | `""` | Override TLS SNI (auto-selected by default) |
| `tunnel.insecure` | `false` | Disable endpoint key pinning (not recommended) |
| `dns.servers` | `["1.1.1.1", "2606:4700:4700::1111"]` | Default in-tunnel DNS servers |
| `dns.timeout` | `"2s"` | Per-lookup DNS timeout |
| `dns.cache` | `true` | Cache DNS responses by record TTL |
| `dns.split` | `[]` | List of `{ suffix, servers }` split-DNS rules |
| `log.level` | `"info"` | Log level (`debug`, `info`, `warn`, `error`) |
| `log.file` | XDG state path | Daemon log file path |
| `log.max_size_mb` | `10` | Max log file size before rotation |
| `log.max_backups` | `3` | Rotated log files to retain |

</details>

## Operations & Troubleshooting

```sh
./bastiodon-gate status                # Check daemon and tunnel state
./bastiodon-gate stop                  # Stop the background daemon
./bastiodon-gate enroll --regen-key    # Rotate device keypair
./bastiodon-gate daemon --log-level debug  # Run in foreground for live logs
```

- Background daemon logs are written to `$XDG_STATE_HOME/bastiodon-gate/daemon.log`.
- To run under `systemd --user` or `launchd`, invoke `bastiodon-gate daemon` with `daemon.idle_timeout = "0s"` (or `--idle-timeout 0s`).
- Migrating from `usque` or another client? See [CONFIGURATION.md](CONFIGURATION.md) for `credentials.json` field formats and migration steps.
