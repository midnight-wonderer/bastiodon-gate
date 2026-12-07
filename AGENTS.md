# AGENTS.md

## Objective
`bastiodon-gate` is an SSH `ProxyCommand` gate and persistent user daemon multiplexing concurrent SSH connections (with in-tunnel DNS) over a single Cloudflare WARP / Zero Trust MASQUE (`CONNECT-IP`) tunnel.

## Architecture & Dependency Direction (DIP)
All dependencies point inward toward `core/`:
- `core/` — Stdlib-only ports (`StreamDialer`, `Tunnel`, `DNSResolver`, `Registrar`, `CredentialsStore`, `SettingsStore`, `IPCServer`, `IPCClient`, `DaemonSpawner`) and domain types (`Target`, `Credentials`, `Settings`, `Duration`, `TunnelStatus`).
- `internal/gate/` — Pure SSH gate orchestration (`Daemon`, `Shim`, `Relay`, JSON-line wire protocol) depending only on `core/` and `golang.org/x/sync/errgroup`.
- `internal/warp/` — `github.com/Diniboy1123/usque` (`api`, `models`) + `golang.zx2c4.com/wireguard/tun/netstack` adapter implementing `core.Tunnel` and `core.Registrar`.
- `internal/dns/` — `github.com/miekg/dns` + `golang.org/x/sync/singleflight` in-tunnel DNS resolver with TTL cache, TCP fallback, and split-horizon suffix rules.
- `internal/ipc/` — Local `AF_UNIX` server/client (`net.Listen("unix", ...)`) and cross-platform auto-spawner (`github.com/gofrs/flock` + `detach_unix.go`/`detach_windows.go`).
- `internal/config/` & `internal/logging/` — XDG paths (`github.com/adrg/xdg`), `settings.toml` (`pelletier/go-toml/v2`), atomic `0600` `credentials.json`, and `log/slog` + `lumberjack.v2` rotating daemon logs.
- `cmd/` & `main.go` — Thin `github.com/alecthomas/kong` CLI and composition root (`App`).

## Key Invariants
- **Never write logs to `os.Stdout` during `connect`:** `stdout` is exclusively the SSH wire stream. Shim logs go to `os.Stderr`; daemon logs go to the rotating log file (mirrored to `stderr` only when running in foreground).
- **Single L3 tunnel session per daemon:** Cloudflare WARP L3 `CONNECT-IP` uses fixed device tunnel IPs from `credentials.json`; multiple `ssh` sessions multiplex through `netstack` over the single daemon's tunnel.
- **Half-close propagation:** `Relay` propagates `CloseWrite` between `net.Conn` endpoints, and `relayStdio` exits once the remote daemon stream closes without blocking on `os.Stdin.Read`.

## Checks
```sh
go build ./...
go vet ./...
go test -race ./...
```
