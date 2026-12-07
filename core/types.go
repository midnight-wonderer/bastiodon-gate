package core

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Default configuration constants.
const (
	DefaultConnectPort       = 443
	DefaultMTU               = 1280
	DefaultInitialPacketSize = 1350
	DefaultKeepalive         = 30 * time.Second
	DefaultReconnectDelay    = 1 * time.Second
	DefaultIdleTimeout       = 10 * time.Minute
	DefaultConnectTimeout    = 15 * time.Second
	DefaultDNSTimeout        = 2 * time.Second
	DefaultLogMaxSizeMB      = 10
	DefaultLogMaxBackups     = 3
)

// Target represents a validated destination host and TCP port for SSH forwarding.
type Target struct {
	Host string
	Port uint16
}

// Address returns the host:port string, bracketed when Host is an IPv6 literal.
func (t Target) Address() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(int(t.Port)))
}

// ParseTargetArgs parses either ["host", "port"] or ["host:port"] into a Target.
func ParseTargetArgs(args []string) (Target, error) {
	var host, portStr string
	switch len(args) {
	case 1:
		h, p, err := net.SplitHostPort(args[0])
		if err != nil {
			return Target{}, fmt.Errorf("invalid target %q (expected host:port or host port): %w", args[0], err)
		}
		host, portStr = h, p
	case 2:
		host = strings.Trim(args[0], "[]")
		portStr = args[1]
	default:
		return Target{}, fmt.Errorf("expected <host> <port> or <host:port>, got %d arguments", len(args))
	}

	host = strings.TrimSpace(host)
	if host == "" {
		return Target{}, errors.New("target host is empty")
	}

	p, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || p < 1 || p > 65535 {
		return Target{}, fmt.Errorf("invalid target port %q", portStr)
	}
	return Target{Host: host, Port: uint16(p)}, nil
}

// Credentials holds Cloudflare WARP / Zero Trust MASQUE device state.
// JSON tags remain compatible with usque config.json files.
type Credentials struct {
	PrivateKey     string `json:"private_key"`
	EndpointV4     string `json:"endpoint_v4"`
	EndpointV6     string `json:"endpoint_v6"`
	EndpointH2V4   string `json:"endpoint_h2_v4,omitempty"`
	EndpointH2V6   string `json:"endpoint_h2_v6,omitempty"`
	EndpointPubKey string `json:"endpoint_pub_key"`
	ID             string `json:"id"`
	AccessToken    string `json:"access_token"`
	IPv4           string `json:"ipv4"`
	IPv6           string `json:"ipv6"`
	ZeroTrust      bool   `json:"zero_trust"`
}

// Validate checks that mandatory credential fields are present.
func (c Credentials) Validate() error {
	if c.PrivateKey == "" {
		return errors.New("credentials missing private_key")
	}
	if c.EndpointPubKey == "" {
		return errors.New("credentials missing endpoint_pub_key")
	}
	if c.EndpointV4 == "" && c.EndpointV6 == "" {
		return errors.New("credentials missing endpoint_v4 and endpoint_v6")
	}
	if c.IPv4 == "" && c.IPv6 == "" {
		return errors.New("credentials missing ipv4 and ipv6")
	}
	return nil
}

// Settings holds user-configurable daemon, tunnel, DNS, and logging preferences.
type Settings struct {
	Daemon DaemonSettings `toml:"daemon"`
	Tunnel TunnelSettings `toml:"tunnel"`
	DNS    DNSSettings    `toml:"dns"`
	Log    LogSettings    `toml:"log"`
}

// Duration is a time.Duration that marshals/unmarshals via Go duration strings (e.g. "10m", "2s").
type Duration time.Duration

// Std returns the underlying time.Duration.
func (d Duration) Std() time.Duration {
	return time.Duration(d)
}

// MarshalText formats Duration as a Go duration string.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(time.Duration(d).String()), nil
}

// UnmarshalText parses a Go duration string into Duration.
func (d *Duration) UnmarshalText(text []byte) error {
	parsed, err := time.ParseDuration(strings.TrimSpace(string(text)))
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

// DaemonSettings configures the background daemon lifecycle and IPC socket.
type DaemonSettings struct {
	SocketPath     string   `toml:"socket_path"`
	IdleTimeout    Duration `toml:"idle_timeout"`
	ConnectTimeout Duration `toml:"connect_timeout"`
}

// TunnelSettings configures the MASQUE L3 tunnel and userspace stack.
type TunnelSettings struct {
	Transport         string   `toml:"transport"` // "http3"
	EndpointIPv6      bool     `toml:"endpoint_ipv6"`
	ConnectPort       int      `toml:"connect_port"`
	TunnelIPv4        bool     `toml:"tunnel_ipv4"`
	TunnelIPv6        bool     `toml:"tunnel_ipv6"`
	SNI               string   `toml:"sni"`
	MTU               int      `toml:"mtu"`
	InitialPacketSize uint16   `toml:"initial_packet_size"`
	Keepalive         Duration `toml:"keepalive"`
	ReconnectDelay    Duration `toml:"reconnect_delay"`
	AlwaysReconnect   bool     `toml:"always_reconnect"`
	Insecure          bool     `toml:"insecure"`
}

// DNSSettings configures in-tunnel DNS resolution, caching, and split-DNS rules.
type DNSSettings struct {
	Servers []string       `toml:"servers"`
	Timeout Duration       `toml:"timeout"`
	Cache   bool           `toml:"cache"`
	Split   []SplitDNSRule `toml:"split"`
}

// SplitDNSRule routes queries matching Suffix to dedicated in-tunnel DNS Servers.
type SplitDNSRule struct {
	Suffix  string   `toml:"suffix"`
	Servers []string `toml:"servers"`
}

// LogSettings configures structured logging and daemon log rotation.
type LogSettings struct {
	Level      string `toml:"level"`
	File       string `toml:"file"`
	MaxSizeMB  int    `toml:"max_size_mb"`
	MaxBackups int    `toml:"max_backups"`
}

// DefaultSettings returns a Settings populated with safe defaults.
func DefaultSettings() Settings {
	return Settings{
		Daemon: DaemonSettings{
			IdleTimeout:    Duration(DefaultIdleTimeout),
			ConnectTimeout: Duration(DefaultConnectTimeout),
		},
		Tunnel: TunnelSettings{
			Transport:         "http3",
			EndpointIPv6:      false,
			ConnectPort:       DefaultConnectPort,
			TunnelIPv4:        true,
			TunnelIPv6:        true,
			MTU:               DefaultMTU,
			InitialPacketSize: DefaultInitialPacketSize,
			Keepalive:         Duration(DefaultKeepalive),
			ReconnectDelay:    Duration(DefaultReconnectDelay),
			AlwaysReconnect:   true,
		},
		DNS: DNSSettings{
			Servers: []string{"1.1.1.1", "2606:4700:4700::1111"},
			Timeout: Duration(DefaultDNSTimeout),
			Cache:   true,
		},
		Log: LogSettings{
			Level:      "info",
			MaxSizeMB:  DefaultLogMaxSizeMB,
			MaxBackups: DefaultLogMaxBackups,
		},
	}
}

// Validate checks Settings fields for invalid values.
func (s Settings) Validate() error {
	if s.Tunnel.Transport != "" && s.Tunnel.Transport != "http3" {
		return fmt.Errorf("unsupported tunnel transport %q (supported: http3)", s.Tunnel.Transport)
	}
	if s.Tunnel.ConnectPort < 1 || s.Tunnel.ConnectPort > 65535 {
		return fmt.Errorf("invalid tunnel.connect_port %d", s.Tunnel.ConnectPort)
	}
	if !s.Tunnel.TunnelIPv4 && !s.Tunnel.TunnelIPv6 {
		return errors.New("at least one of tunnel.tunnel_ipv4 or tunnel.tunnel_ipv6 must be true")
	}
	if s.Tunnel.MTU < 576 {
		return fmt.Errorf("invalid tunnel.mtu %d (minimum 576)", s.Tunnel.MTU)
	}
	if len(s.DNS.Servers) == 0 {
		return errors.New("dns.servers must not be empty")
	}
	for _, srv := range s.DNS.Servers {
		if _, err := netip.ParseAddr(srv); err != nil {
			return fmt.Errorf("invalid dns server IP %q: %w", srv, err)
		}
	}
	for _, rule := range s.DNS.Split {
		if strings.TrimSpace(rule.Suffix) == "" {
			return errors.New("dns.split rule has empty suffix")
		}
		if len(rule.Servers) == 0 {
			return fmt.Errorf("dns.split rule %q has no servers", rule.Suffix)
		}
		for _, srv := range rule.Servers {
			if _, err := netip.ParseAddr(srv); err != nil {
				return fmt.Errorf("invalid dns.split server IP %q for %q: %w", srv, rule.Suffix, err)
			}
		}
	}
	return nil
}

// TunnelStatus describes the live state of the daemon's MASQUE tunnel.
type TunnelStatus struct {
	Connected     bool          `json:"connected"`
	Endpoint      string        `json:"endpoint,omitempty"`
	IPv4          string        `json:"ipv4,omitempty"`
	IPv6          string        `json:"ipv6,omitempty"`
	ActiveStreams int           `json:"active_streams"`
	Uptime        time.Duration `json:"uptime"`
	LastError     string        `json:"last_error,omitempty"`
}

// RegisterOptions configures device registration and initial MASQUE key enrollment.
type RegisterOptions struct {
	Model      string
	Locale     string
	DeviceName string
	JWT        string
	AcceptTOS  bool
}

// EnrollOptions configures key/name re-enrollment on an existing registration.
type EnrollOptions struct {
	DeviceName    string
	RegenerateKey bool
}
