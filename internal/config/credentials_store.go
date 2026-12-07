package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/midnight-wonderer/bastiodon-gate/core"
)

// JSONCredentialsStore persists Credentials atomically with 0600 permissions.
type JSONCredentialsStore struct {
	path string
}

// NewCredentialsStore returns a CredentialsStore backed by path.
func NewCredentialsStore(path string) *JSONCredentialsStore {
	return &JSONCredentialsStore{path: path}
}

// Path returns the configured credentials file path.
func (s *JSONCredentialsStore) Path() string {
	return s.path
}

// Load reads and validates Credentials from disk.
func (s *JSONCredentialsStore) Load() (core.Credentials, error) {
	data, err := os.ReadFile(s.path)
	if err != nil {
		return core.Credentials{}, fmt.Errorf("read credentials %q: %w", s.path, err)
	}

	var creds core.Credentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return core.Credentials{}, fmt.Errorf("decode credentials %q: %w", s.path, err)
	}
	if err := creds.Validate(); err != nil {
		return core.Credentials{}, fmt.Errorf("invalid credentials %q: %w", s.path, err)
	}
	return creds, nil
}

// Save writes Credentials atomically to disk with 0600 file permissions.
func (s *JSONCredentialsStore) Save(creds core.Credentials) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create credentials dir %q: %w", dir, err)
	}

	data, err := json.MarshalIndent(creds, "", "  ")
	if err != nil {
		return fmt.Errorf("encode credentials: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, ".credentials-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp credentials file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp credentials file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp credentials file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp credentials file: %w", err)
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("rename credentials file: %w", err)
	}
	cleanup = false
	return nil
}
