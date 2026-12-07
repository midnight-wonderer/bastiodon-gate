package core

import (
	"context"
	"errors"
	"net"
)

// ErrInvalidPublicKey indicates Cloudflare rejected the enrolled MASQUE public key.
var ErrInvalidPublicKey = errors.New("invalid public key rejected by server")

// StreamDialer dials outbound network connections (TCP or UDP) through the tunnel.
type StreamDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// StreamDialerFunc adapts a function to StreamDialer.
type StreamDialerFunc func(ctx context.Context, network, address string) (net.Conn, error)

// DialContext delegates to the wrapped function.
func (f StreamDialerFunc) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return f(ctx, network, address)
}

// Tunnel manages the lifecycle of a MASQUE tunnel and exposes its StreamDialer.
type Tunnel interface {
	StreamDialer
	Run(ctx context.Context) error
	WaitReady(ctx context.Context) error
	Status() TunnelStatus
}

// DNSResolver resolves hostnames to IP addresses inside the tunnel.
type DNSResolver interface {
	Resolve(ctx context.Context, host string) (net.IP, error)
}

// Registrar handles Cloudflare WARP / Zero Trust registration and key enrollment.
type Registrar interface {
	Register(ctx context.Context, opts RegisterOptions) (Credentials, error)
	Enroll(ctx context.Context, creds Credentials, opts EnrollOptions) (Credentials, error)
}

// CredentialsStore persists device credentials safely.
type CredentialsStore interface {
	Load() (Credentials, error)
	Save(creds Credentials) error
	Path() string
}

// SettingsStore loads application settings.
type SettingsStore interface {
	Load() (Settings, error)
	Path() string
}

// IPCServer accepts local client connections for the daemon.
type IPCServer interface {
	Serve(ctx context.Context, handler func(context.Context, net.Conn)) error
	Address() string
}

// IPCClient dials the running daemon over local IPC.
type IPCClient interface {
	Dial(ctx context.Context) (net.Conn, error)
	Address() string
}

// DaemonSpawner ensures the background daemon is running and reachable over IPC.
type DaemonSpawner interface {
	EnsureRunning(ctx context.Context) error
}
