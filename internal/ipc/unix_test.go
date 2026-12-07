package ipc

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUnixServerRemovesStaleSocketAndRefusesLiveDuplicate(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "test.sock")

	// Create a stale socket file by binding and closing a raw listener without removing it,
	// or placing an unlistening file at sock.
	if err := os.WriteFile(sock, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	srv := NewUnixServer(sock)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, func(_ context.Context, c net.Conn) {
			_, _ = c.Write([]byte("pong"))
		})
	}()

	client := NewUnixClient(sock)
	deadline := time.Now().Add(2 * time.Second)
	var conn net.Conn
	for {
		var err error
		conn, err = client.Dial(ctx)
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("failed to dial unix server: %v", err)
		}
		time.Sleep(15 * time.Millisecond)
	}
	buf := make([]byte, 4)
	if _, err := conn.Read(buf); err != nil {
		t.Fatalf("read pong: %v", err)
	}
	_ = conn.Close()
	if string(buf) != "pong" {
		t.Fatalf("got %q, want pong", string(buf))
	}

	// Second server on the same live socket must fail instead of clobbering it.
	dup := NewUnixServer(sock)
	if err := dup.Serve(ctx, func(_ context.Context, _ net.Conn) {}); err == nil {
		t.Fatal("expected duplicate server to fail on live socket")
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("server exit error: %v", err)
	}
}
