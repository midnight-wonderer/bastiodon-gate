package config

import (
	"errors"
	"fmt"
	"os"

	"github.com/midnight-wonderer/bastiodon-gate/core"
	"github.com/pelletier/go-toml/v2"
)

// TOMLSettingsStore loads Settings from a TOML file, falling back to defaults when absent.
type TOMLSettingsStore struct {
	path string
}

// NewSettingsStore returns a SettingsStore reading from path.
func NewSettingsStore(path string) *TOMLSettingsStore {
	return &TOMLSettingsStore{path: path}
}

// Path returns the configured settings file path.
func (s *TOMLSettingsStore) Path() string {
	return s.path
}

// Load reads and validates Settings from disk, or returns DefaultSettings when the file does not exist.
func (s *TOMLSettingsStore) Load() (core.Settings, error) {
	cfg := core.DefaultSettings()

	data, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return core.Settings{}, fmt.Errorf("read settings %q: %w", s.path, err)
	}

	if err := toml.Unmarshal(data, &cfg); err != nil {
		return core.Settings{}, fmt.Errorf("parse settings %q: %w", s.path, err)
	}
	if err := cfg.Validate(); err != nil {
		return core.Settings{}, fmt.Errorf("invalid settings %q: %w", s.path, err)
	}
	return cfg, nil
}
