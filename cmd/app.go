package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/midnight-wonderer/bastiodon-gate/core"
	"github.com/midnight-wonderer/bastiodon-gate/internal/config"
	"github.com/midnight-wonderer/bastiodon-gate/internal/dns"
	"github.com/midnight-wonderer/bastiodon-gate/internal/gate"
	"github.com/midnight-wonderer/bastiodon-gate/internal/ipc"
	"github.com/midnight-wonderer/bastiodon-gate/internal/logging"
	"github.com/midnight-wonderer/bastiodon-gate/internal/warp"
)

// BuildInfo identifies the binary version.
type BuildInfo struct {
	Version string
	Commit  string
}

// App is the composition root wiring core interfaces to concrete adapters.
type App struct {
	Build            BuildInfo
	Profile          string
	CustomConfig     bool
	CustomCreds      bool
	Paths            config.Paths
	LogLevel         string
	SettingsStore    core.SettingsStore
	CredentialsStore core.CredentialsStore
	Registrar        core.Registrar
	Stdin            io.Reader
	Stdout           io.Writer
	Stderr           io.Writer
}

// NewApp constructs the production App composition root.
func NewApp(cli *CLI, build BuildInfo) (*App, error) {
	paths, err := config.ResolvePaths(config.PathOptions{
		Profile:     cli.Profile,
		Settings:    cli.Config,
		Credentials: cli.Credentials,
	})
	if err != nil {
		return nil, err
	}

	return &App{
		Build:            build,
		Profile:          cli.Profile,
		CustomConfig:     cli.Config != "",
		CustomCreds:      cli.Credentials != "",
		Paths:            paths,
		LogLevel:         cli.LogLevel,
		SettingsStore:    config.NewSettingsStore(paths.Settings),
		CredentialsStore: config.NewCredentialsStore(paths.Credentials),
		Registrar:        warp.NewRegistrar(),
		Stdin:            os.Stdin,
		Stdout:           os.Stdout,
		Stderr:           os.Stderr,
	}, nil
}

func (a *App) loadSettings() (core.Settings, string, error) {
	cfg, err := a.SettingsStore.Load()
	if err != nil {
		return core.Settings{}, "", err
	}
	lockPath := a.Paths.Lock
	if cfg.Daemon.SocketPath == "" {
		cfg.Daemon.SocketPath = a.Paths.Socket
	} else {
		lockPath = cfg.Daemon.SocketPath + ".lock"
	}
	if cfg.Log.File == "" {
		cfg.Log.File = a.Paths.Log
	}
	if a.LogLevel != "" {
		cfg.Log.Level = a.LogLevel
	}
	return cfg, lockPath, nil
}

func (a *App) newIPCClient(settings core.Settings) core.IPCClient {
	return ipc.NewUnixClient(settings.Daemon.SocketPath)
}

func (a *App) newShim(settings core.Settings, lockPath string, autoStart bool) *gate.Shim {
	client := a.newIPCClient(settings)
	var spawner core.DaemonSpawner
	if autoStart {
		spawner = ipc.NewProcessSpawner(ipc.SpawnerConfig{
			Client:       client,
			LockPath:     lockPath,
			Profile:      a.Profile,
			SettingsPath: a.SettingsStore.Path(),
			CredsPath:    a.CredentialsStore.Path(),
			LogLevel:     a.LogLevel,
			WaitTimeout:  settings.Daemon.ConnectTimeout.Std(),
		})
	}
	return gate.NewShim(gate.ShimConfig{
		Client:         client,
		Spawner:        spawner,
		AutoStart:      autoStart,
		ConnectTimeout: settings.Daemon.ConnectTimeout.Std(),
	})
}

func (a *App) promptYesNo(prompt string) (bool, error) {
	_, _ = fmt.Fprint(a.Stderr, prompt)
	var answer string
	if _, err := fmt.Fscanln(a.Stdin, &answer); err != nil {
		return false, err
	}
	answer = strings.ToLower(strings.TrimSpace(answer))
	return answer == "y" || answer == "yes", nil
}

func (a *App) newDaemon(settings core.Settings, creds core.Credentials, mirrorStderr bool) (*gate.Daemon, io.Closer, error) {
	logger, logCloser, err := logging.NewDaemonLogger(settings.Log, settings.Log.File, mirrorStderr)
	if err != nil {
		return nil, nil, fmt.Errorf("init daemon logger: %w", err)
	}

	tun, err := warp.NewTunnel(creds, settings, logger)
	if err != nil {
		_ = logCloser.Close()
		return nil, nil, err
	}

	resolver, err := dns.NewTunnelResolver(dns.Config{
		Dialer:   tun,
		Settings: settings.DNS,
		AllowV4:  settings.Tunnel.TunnelIPv4,
		AllowV6:  settings.Tunnel.TunnelIPv6,
	})
	if err != nil {
		_ = logCloser.Close()
		return nil, nil, err
	}

	srv := ipc.NewUnixServer(settings.Daemon.SocketPath)
	d := gate.NewDaemon(gate.DaemonConfig{
		Tunnel:         tun,
		Resolver:       resolver,
		IPC:            srv,
		IdleTimeout:    settings.Daemon.IdleTimeout.Std(),
		ConnectTimeout: settings.Daemon.ConnectTimeout.Std(),
		Logger:         logger,
	})
	return d, logCloser, nil
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
}

func (a *App) ensureCredsHint(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		var flags []string
		if a.Profile != "" {
			flags = append(flags, "--profile "+a.Profile)
		}
		if a.CustomCreds {
			flags = append(flags, "--credentials "+a.CredentialsStore.Path())
		}
		hint := "bastiodon-gate register"
		if len(flags) > 0 {
			hint += " " + strings.Join(flags, " ")
		}
		return fmt.Errorf("credentials not found at %s (run '%s' first)", a.CredentialsStore.Path(), hint)
	}
	return err
}

func executableForSnippet() string {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return "bastiodon-gate"
	}
	return filepath.Base(exe)
}
