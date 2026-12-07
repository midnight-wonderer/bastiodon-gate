package cmd

import (
	"time"
)

// CLI defines the top-level Kong command tree for bastiodon-gate.
type CLI struct {
	Profile     string `short:"p" env:"BASTIODON_GATE_PROFILE" help:"Named profile for isolated config, credentials, and daemon runtime (e.g. for multiple Zero Trust networks)."`
	Config      string `short:"c" env:"BASTIODON_GATE_CONFIG" help:"Path to settings.toml (default: XDG config dir)."`
	Credentials string `env:"BASTIODON_GATE_CREDENTIALS" help:"Path to credentials.json (default: XDG config dir)."`
	LogLevel    string `env:"BASTIODON_GATE_LOG_LEVEL" help:"Override log level (debug, info, warn, error)."`

	Connect   ConnectCmd   `cmd:"" help:"Bridge stdin/stdout to <host> <port> through the tunnel (SSH ProxyCommand)."`
	Daemon    DaemonCmd    `cmd:"" help:"Run the persistent WARP tunnel multiplexer daemon."`
	Status    StatusCmd    `cmd:"" help:"Show status of the running daemon and tunnel."`
	Stop      StopCmd      `cmd:"" help:"Stop the running background daemon."`
	Register  RegisterCmd  `cmd:"" help:"Register a new WARP / Zero Trust device and enroll a MASQUE key."`
	Enroll    EnrollCmd    `cmd:"" help:"Re-enroll or rotate the MASQUE key for the existing device."`
	SSHConfig SSHConfigCmd `cmd:"" name:"ssh-config" help:"Print an example ~/.ssh/config snippet using bastiodon-gate."`
	Version   VersionCmd   `cmd:"" help:"Print bastiodon-gate version information."`
}

// ConnectCmd handles `bastiodon-gate connect <host> <port>` (or `<host:port>`).
type ConnectCmd struct {
	Target      []string `arg:"" name:"target" help:"Destination as '<host> <port>' or '<host:port>'."`
	NoAutostart bool     `help:"Fail instead of auto-starting the background daemon."`
}

// DaemonCmd handles `bastiodon-gate daemon`.
type DaemonCmd struct {
	Background      bool           `hidden:"" help:"Run detached in background (used by auto-spawner)."`
	ConnectPort     *int           `help:"Override tunnel.connect_port."`
	IdleTimeout     *time.Duration `help:"Override daemon.idle_timeout (e.g. 10m, 0s)."`
	SNI             *string        `help:"Override tunnel.sni."`
	MTU             *int           `help:"Override tunnel.mtu."`
	EndpointIPv6    *bool          `help:"Override tunnel.endpoint_ipv6."`
	Insecure        *bool          `help:"Override tunnel.insecure (disables endpoint cert pinning)."`
	AlwaysReconnect *bool          `help:"Override tunnel.always_reconnect."`
}

// StatusCmd handles `bastiodon-gate status`.
type StatusCmd struct {
	JSON bool `help:"Output status as JSON."`
}

// StopCmd handles `bastiodon-gate stop`.
type StopCmd struct{}

// RegisterCmd handles `bastiodon-gate register`.
type RegisterCmd struct {
	JWT       string `help:"Cloudflare Zero Trust enrollment JWT."`
	Name      string `short:"n" help:"Device display name."`
	Locale    string `short:"l" default:"en_US" help:"Registration locale."`
	Model     string `short:"m" default:"PC" help:"Device model identifier."`
	AcceptTOS bool   `short:"a" help:"Accept Cloudflare Terms of Service non-interactively."`
	Force     bool   `short:"f" help:"Overwrite existing credentials without prompting."`
}

// EnrollCmd handles `bastiodon-gate enroll`.
type EnrollCmd struct {
	Name     string `short:"n" help:"Update device display name."`
	RegenKey bool   `short:"r" help:"Generate and enroll a new ECDSA keypair."`
}

// SSHConfigCmd handles `bastiodon-gate ssh-config`.
type SSHConfigCmd struct {
	Host string `default:"*.internal" help:"Host pattern to place in the snippet."`
}

// VersionCmd handles `bastiodon-gate version`.
type VersionCmd struct{}
