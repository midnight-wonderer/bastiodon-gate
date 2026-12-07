package config

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestResolvePathsMultiInstanceIsolation(t *testing.T) {
	def, err := ResolvePaths(PathOptions{})
	if err != nil {
		t.Fatalf("default ResolvePaths: %v", err)
	}
	if !strings.HasSuffix(def.Socket, filepath.Join("bastiodon-gate", "daemon.sock")) {
		t.Fatalf("unexpected default socket path: %s", def.Socket)
	}

	// Distinct profiles must isolate settings, credentials, socket, lock, and log.
	profA, err := ResolvePaths(PathOptions{Profile: "acme"})
	if err != nil {
		t.Fatalf("profile acme: %v", err)
	}
	profB, err := ResolvePaths(PathOptions{Profile: "globex"})
	if err != nil {
		t.Fatalf("profile globex: %v", err)
	}
	if profA.Settings == profB.Settings || profA.Credentials == profB.Credentials ||
		profA.Socket == profB.Socket || profA.Lock == profB.Lock || profA.Log == profB.Log {
		t.Fatalf("profiles did not isolate paths:\nA=%+v\nB=%+v", profA, profB)
	}

	// Custom --config / --credentials paths must automatically isolate socket, lock, and log.
	dir := t.TempDir()
	custom1, err := ResolvePaths(PathOptions{
		Settings:    filepath.Join(dir, "zt1", "settings.toml"),
		Credentials: filepath.Join(dir, "zt1", "credentials.json"),
	})
	if err != nil {
		t.Fatalf("custom1: %v", err)
	}
	custom2, err := ResolvePaths(PathOptions{
		Settings:    filepath.Join(dir, "zt2", "settings.toml"),
		Credentials: filepath.Join(dir, "zt2", "credentials.json"),
	})
	if err != nil {
		t.Fatalf("custom2: %v", err)
	}
	if custom1.Socket == def.Socket || custom1.Socket == custom2.Socket {
		t.Fatalf("expected unique socket paths, got def=%s c1=%s c2=%s", def.Socket, custom1.Socket, custom2.Socket)
	}
	if custom1.Lock == custom2.Lock || custom1.Log == custom2.Log {
		t.Fatalf("expected unique lock/log paths: c1=%+v c2=%+v", custom1, custom2)
	}

	// Reject unsafe profile names.
	for _, bad := range []string{"../escape", "a/b", `a\b`, "bad space"} {
		if _, err := ResolvePaths(PathOptions{Profile: bad}); err == nil {
			t.Fatalf("expected error for invalid profile %q", bad)
		}
	}
}
