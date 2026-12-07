package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"regexp"

	"github.com/adrg/xdg"
)

const appName = "bastiodon-gate"

var validProfileRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// Paths holds resolved XDG or custom-scoped file locations for a bastiodon-gate instance.
type Paths struct {
	Settings    string
	Credentials string
	Socket      string
	Lock        string
	Log         string
}

// PathOptions configures profile and custom config/credentials path overrides.
type PathOptions struct {
	Profile     string
	Settings    string
	Credentials string
}

// DefaultPaths resolves standard XDG paths for the default instance.
func DefaultPaths() Paths {
	p, _ := ResolvePaths(PathOptions{})
	return p
}

// ResolvePaths computes isolated config, runtime, and state paths for an instance.
// When custom Settings or Credentials paths are provided, Socket, Lock, and Log
// are scoped by a deterministic hash of those canonical paths so concurrent
// instances for different Zero Trust networks do not collide.
func ResolvePaths(opts PathOptions) (Paths, error) {
	if opts.Profile != "" && !validProfileRe.MatchString(opts.Profile) {
		return Paths{}, fmt.Errorf("invalid profile name %q (allowed: alphanumeric, '.', '_', '-')", opts.Profile)
	}

	configDir := filepath.Join(xdg.ConfigHome, appName)
	runtimeDir := filepath.Join(xdg.RuntimeDir, appName)
	stateDir := filepath.Join(xdg.StateHome, appName)
	if opts.Profile != "" {
		configDir = filepath.Join(configDir, "profiles", opts.Profile)
		runtimeDir = filepath.Join(runtimeDir, "profiles", opts.Profile)
		stateDir = filepath.Join(stateDir, "profiles", opts.Profile)
	}

	settingsPath := filepath.Join(configDir, "settings.toml")
	if opts.Settings != "" {
		abs, err := filepath.Abs(opts.Settings)
		if err != nil {
			return Paths{}, fmt.Errorf("resolve settings path %q: %w", opts.Settings, err)
		}
		settingsPath = abs
	}

	credsPath := filepath.Join(configDir, "credentials.json")
	if opts.Credentials != "" {
		abs, err := filepath.Abs(opts.Credentials)
		if err != nil {
			return Paths{}, fmt.Errorf("resolve credentials path %q: %w", opts.Credentials, err)
		}
		credsPath = abs
	}

	sockName := "daemon.sock"
	lockName := "daemon.lock"
	logName := "daemon.log"
	if opts.Settings != "" || opts.Credentials != "" {
		suffix := instanceHash(settingsPath, credsPath)
		sockName = "daemon-" + suffix + ".sock"
		lockName = "daemon-" + suffix + ".lock"
		logName = "daemon-" + suffix + ".log"
	}

	return Paths{
		Settings:    settingsPath,
		Credentials: credsPath,
		Socket:      filepath.Join(runtimeDir, sockName),
		Lock:        filepath.Join(runtimeDir, lockName),
		Log:         filepath.Join(stateDir, logName),
	}, nil
}

func instanceHash(settingsPath, credsPath string) string {
	sum := sha256.Sum256([]byte(settingsPath + "\x00" + credsPath))
	return hex.EncodeToString(sum[:6])
}
