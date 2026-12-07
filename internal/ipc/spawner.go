package ipc

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
	"github.com/midnight-wonderer/bastiodon-gate/core"
)

const (
	spawnPollInterval = 40 * time.Millisecond
	defaultSpawnWait  = 10 * time.Second
)

// ProcessSpawner ensures a detached daemon process is running using an OS file lock.
type ProcessSpawner struct {
	client       core.IPCClient
	lockPath     string
	profile      string
	settingsPath string
	credsPath    string
	logLevel     string
	waitTimeout  time.Duration
}

// SpawnerConfig configures ProcessSpawner.
type SpawnerConfig struct {
	Client       core.IPCClient
	LockPath     string
	Profile      string
	SettingsPath string
	CredsPath    string
	LogLevel     string
	WaitTimeout  time.Duration
}

// NewProcessSpawner creates a ProcessSpawner.
func NewProcessSpawner(cfg SpawnerConfig) *ProcessSpawner {
	wait := cfg.WaitTimeout
	if wait <= 0 {
		wait = defaultSpawnWait
	}
	return &ProcessSpawner{
		client:       cfg.Client,
		lockPath:     cfg.LockPath,
		profile:      cfg.Profile,
		settingsPath: cfg.SettingsPath,
		credsPath:    cfg.CredsPath,
		logLevel:     cfg.LogLevel,
		waitTimeout:  wait,
	}
}

// EnsureRunning checks if the daemon socket is reachable and otherwise starts a detached daemon.
func (s *ProcessSpawner) EnsureRunning(ctx context.Context) error {
	if s.probe(ctx) {
		return nil
	}

	if err := os.MkdirAll(filepath.Dir(s.lockPath), 0o700); err != nil {
		return fmt.Errorf("create lock dir: %w", err)
	}

	lockCtx, cancelLock := context.WithTimeout(ctx, s.waitTimeout)
	defer cancelLock()

	fileLock := flock.New(s.lockPath)
	locked, err := fileLock.TryLockContext(lockCtx, 25*time.Millisecond)
	if err != nil {
		return fmt.Errorf("acquire daemon spawn lock: %w", err)
	}
	if !locked {
		return fmt.Errorf("timed out waiting for daemon spawn lock")
	}
	defer func() { _ = fileLock.Unlock() }()

	// Another process may have spawned the daemon while we waited for the lock.
	if s.probe(ctx) {
		return nil
	}

	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}

	args := []string{"daemon", "--background"}
	if s.profile != "" {
		args = append(args, "--profile", s.profile)
	}
	if s.settingsPath != "" {
		args = append(args, "--config", s.settingsPath)
	}
	if s.credsPath != "" {
		args = append(args, "--credentials", s.credsPath)
	}
	if s.logLevel != "" {
		args = append(args, "--log-level", s.logLevel)
	}

	cmd := exec.Command(exe, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	detachProcess(cmd)

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start background daemon: %w", err)
	}
	// Reap asynchronously if it exits early; ignore if parent exits first.
	exitCh := make(chan error, 1)
	go func() {
		exitCh <- cmd.Wait()
	}()

	deadline := time.NewTimer(s.waitTimeout)
	defer deadline.Stop()
	ticker := time.NewTicker(spawnPollInterval)
	defer ticker.Stop()

	for {
		if s.probe(ctx) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("timed out waiting for daemon socket %s", s.client.Address())
		case waitErr := <-exitCh:
			if s.probe(ctx) {
				return nil
			}
			if waitErr != nil {
				return fmt.Errorf("daemon exited prematurely: %w", waitErr)
			}
			return fmt.Errorf("daemon exited before listening on %s", s.client.Address())
		case <-ticker.C:
		}
	}
}

func (s *ProcessSpawner) probe(ctx context.Context) bool {
	probeCtx, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	conn, err := s.client.Dial(probeCtx)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
