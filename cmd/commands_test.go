package cmd

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alecthomas/kong"
	"github.com/midnight-wonderer/bastiodon-gate/core"
	"github.com/midnight-wonderer/bastiodon-gate/internal/config"
)

type fakeRegistrar struct {
	registerCalls int
	enrollCalls   int
	failFirstKey  bool
	lastRegOpts   core.RegisterOptions
}

func (f *fakeRegistrar) Register(_ context.Context, opts core.RegisterOptions) (core.Credentials, error) {
	f.registerCalls++
	f.lastRegOpts = opts
	return core.Credentials{
		PrivateKey:     "priv-1",
		EndpointV4:     "162.159.197.4",
		EndpointV6:     "2606:4700:d0::a29f:c504",
		EndpointPubKey: "pub-ep",
		ID:             "dev-1",
		AccessToken:    "tok-1",
		IPv4:           "100.96.0.2",
		IPv6:           "fd01::2",
		ZeroTrust:      opts.JWT != "",
	}, nil
}

func (f *fakeRegistrar) Enroll(_ context.Context, creds core.Credentials, opts core.EnrollOptions) (core.Credentials, error) {
	f.enrollCalls++
	if f.failFirstKey && !opts.RegenerateKey {
		return core.Credentials{}, core.ErrInvalidPublicKey
	}
	if opts.RegenerateKey {
		creds.PrivateKey = "priv-rotated"
	}
	return creds, nil
}

func TestRegisterAndEnrollFlow(t *testing.T) {
	dir := t.TempDir()
	credsPath := filepath.Join(dir, "credentials.json")
	settingsPath := filepath.Join(dir, "settings.toml")

	reg := &fakeRegistrar{failFirstKey: true}
	var out, errBuf bytes.Buffer
	app := &App{
		Build:            BuildInfo{Version: "test", Commit: "abc"},
		Paths:            config.Paths{Settings: settingsPath, Credentials: credsPath},
		SettingsStore:    config.NewSettingsStore(settingsPath),
		CredentialsStore: config.NewCredentialsStore(credsPath),
		Registrar:        reg,
		Stdin:            strings.NewReader("y\n"),
		Stdout:           &out,
		Stderr:           &errBuf,
	}

	// Register non-interactively with Zero Trust JWT.
	var cli CLI
	parser, err := kong.New(&cli)
	if err != nil {
		t.Fatal(err)
	}
	kctx, err := parser.Parse([]string{"register", "--jwt", "jwt-token", "--accept-tos", "--name", "laptop"})
	if err != nil {
		t.Fatal(err)
	}
	if err := kctx.Run(app); err != nil {
		t.Fatalf("register command failed: %v", err)
	}
	if reg.registerCalls != 1 || !reg.lastRegOpts.AcceptTOS || reg.lastRegOpts.JWT != "jwt-token" {
		t.Fatalf("unexpected register opts: %+v", reg.lastRegOpts)
	}

	loaded, err := app.CredentialsStore.Load()
	if err != nil || !loaded.ZeroTrust {
		t.Fatalf("expected ZeroTrust credentials saved, got %+v err=%v", loaded, err)
	}

	// Enroll triggers ErrInvalidPublicKey, user answers "y", retries with RegenerateKey=true.
	kctx, err = parser.Parse([]string{"enroll", "--name", "laptop-v2"})
	if err != nil {
		t.Fatal(err)
	}
	if err := kctx.Run(app); err != nil {
		t.Fatalf("enroll command failed: %v", err)
	}
	if reg.enrollCalls != 2 {
		t.Fatalf("expected 2 enroll attempts (retry with regen), got %d", reg.enrollCalls)
	}
	loaded, err = app.CredentialsStore.Load()
	if err != nil || loaded.PrivateKey != "priv-rotated" {
		t.Fatalf("expected rotated private key, got %+v err=%v", loaded, err)
	}
}

func TestDaemonOverrideFlags(t *testing.T) {
	port := 8443
	idle := 2 * time.Minute
	insecure := true
	cmd := DaemonCmd{
		ConnectPort: &port,
		IdleTimeout: &idle,
		Insecure:    &insecure,
	}
	s := core.DefaultSettings()
	cmd.applyOverrides(&s)
	if s.Tunnel.ConnectPort != 8443 || s.Daemon.IdleTimeout.Std() != 2*time.Minute || !s.Tunnel.Insecure {
		t.Fatalf("overrides not applied: %+v", s)
	}
}

func TestConnectMissingCredentialsHint(t *testing.T) {
	dir := t.TempDir()
	app := &App{
		Paths:            config.Paths{Settings: filepath.Join(dir, "s.toml"), Credentials: filepath.Join(dir, "c.json")},
		SettingsStore:    config.NewSettingsStore(filepath.Join(dir, "s.toml")),
		CredentialsStore: config.NewCredentialsStore(filepath.Join(dir, "c.json")),
	}
	cmd := ConnectCmd{Target: []string{"host", "22"}}
	err := cmd.Run(app)
	if err == nil || !strings.Contains(err.Error(), "bastiodon-gate register") {
		t.Fatalf("expected register hint, got %v", err)
	}
}

func TestMultiInstanceAppSettingsAndSSHConfigSnippet(t *testing.T) {
	dir := t.TempDir()
	cliA := &CLI{
		Profile:     "zt-a",
		Config:      filepath.Join(dir, "a.toml"),
		Credentials: filepath.Join(dir, "a.json"),
	}
	appA, err := NewApp(cliA, BuildInfo{Version: "test", Commit: "1"})
	if err != nil {
		t.Fatalf("NewApp A: %v", err)
	}

	cliB := &CLI{
		Profile:     "zt-b",
		Config:      filepath.Join(dir, "b.toml"),
		Credentials: filepath.Join(dir, "b.json"),
	}
	appB, err := NewApp(cliB, BuildInfo{Version: "test", Commit: "1"})
	if err != nil {
		t.Fatalf("NewApp B: %v", err)
	}

	sA, lockA, err := appA.loadSettings()
	if err != nil {
		t.Fatal(err)
	}
	sB, lockB, err := appB.loadSettings()
	if err != nil {
		t.Fatal(err)
	}
	if sA.Daemon.SocketPath == sB.Daemon.SocketPath || lockA == lockB {
		t.Fatalf("expected isolated sockets/locks, got A=(%s,%s) B=(%s,%s)", sA.Daemon.SocketPath, lockA, sB.Daemon.SocketPath, lockB)
	}

	var out bytes.Buffer
	appA.Stdout = &out
	if err := (&SSHConfigCmd{Host: "*.corp-a.internal"}).Run(appA); err != nil {
		t.Fatal(err)
	}
	snippet := out.String()
	if !strings.Contains(snippet, "--profile zt-a") || !strings.Contains(snippet, "--config "+appA.Paths.Settings) || !strings.Contains(snippet, "--credentials "+appA.Paths.Credentials) {
		t.Fatalf("unexpected ssh-config snippet: %s", snippet)
	}
}
