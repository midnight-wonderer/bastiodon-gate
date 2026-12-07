package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/midnight-wonderer/bastiodon-gate/core"
)

func TestTOMLSettingsStoreDefaultsAndOverrides(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.toml")
	store := NewSettingsStore(path)

	// Missing file returns defaults.
	cfg, err := store.Load()
	if err != nil {
		t.Fatalf("load missing settings: %v", err)
	}
	if cfg.Tunnel.ConnectPort != core.DefaultConnectPort {
		t.Fatalf("expected default connect_port %d, got %d", core.DefaultConnectPort, cfg.Tunnel.ConnectPort)
	}

	tomlData := `
[daemon]
idle_timeout = "3m"

[tunnel]
connect_port = 8443
endpoint_ipv6 = true

[[dns.split]]
suffix = ".corp.internal"
servers = ["10.0.0.2"]
`
	if err := os.WriteFile(path, []byte(tomlData), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err = store.Load()
	if err != nil {
		t.Fatalf("load custom settings: %v", err)
	}
	if cfg.Daemon.IdleTimeout.Std() != 3*time.Minute {
		t.Fatalf("expected idle_timeout 3m, got %v", cfg.Daemon.IdleTimeout)
	}
	if cfg.Tunnel.ConnectPort != 8443 || !cfg.Tunnel.EndpointIPv6 {
		t.Fatalf("unexpected tunnel overrides: %+v", cfg.Tunnel)
	}
	if !cfg.Tunnel.TunnelIPv4 || !cfg.Tunnel.TunnelIPv6 {
		t.Fatalf("expected unspecified tunnel IP booleans to retain defaults")
	}
	if len(cfg.DNS.Split) != 1 || cfg.DNS.Split[0].Suffix != ".corp.internal" {
		t.Fatalf("unexpected split dns rules: %+v", cfg.DNS.Split)
	}
}

func TestJSONCredentialsStoreAtomic0600(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "credentials.json")
	store := NewCredentialsStore(path)

	want := core.Credentials{
		PrivateKey:     "privkey",
		EndpointV4:     "162.159.197.4",
		EndpointV6:     "2606:4700:d0::a29f:c504",
		EndpointPubKey: "pubkey",
		ID:             "dev-123",
		AccessToken:    "tok-abc",
		IPv4:           "100.96.0.2",
		IPv6:           "fd01::2",
		ZeroTrust:      true,
	}

	if err := store.Save(want); err != nil {
		t.Fatalf("save credentials: %v", err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat credentials: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected 0600 permissions, got %o", perm)
	}

	got, err := store.Load()
	if err != nil {
		t.Fatalf("load credentials: %v", err)
	}
	if got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
