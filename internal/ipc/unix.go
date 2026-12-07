package ipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// UnixServer implements core.IPCServer over a Unix domain socket.
type UnixServer struct {
	path string
}

// NewUnixServer constructs a UnixServer listening at path.
func NewUnixServer(path string) *UnixServer {
	return &UnixServer{path: path}
}

// Address returns the socket filesystem path.
func (s *UnixServer) Address() string {
	return s.path
}

// Serve binds the Unix socket, accepts connections until ctx is canceled, and waits for handlers.
func (s *UnixServer) Serve(ctx context.Context, handler func(context.Context, net.Conn)) error {
	if s.path == "" {
		return errors.New("ipc: socket path is empty")
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("ipc: create socket dir: %w", err)
	}

	if err := s.removeStaleSocket(); err != nil {
		return err
	}

	ln, err := net.Listen("unix", s.path)
	if err != nil {
		return fmt.Errorf("ipc: listen unix %q: %w", s.path, err)
	}
	_ = os.Chmod(s.path, 0o600)

	defer func() {
		_ = ln.Close()
		_ = os.Remove(s.path)
	}()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	var wg sync.WaitGroup
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			return fmt.Errorf("ipc: accept: %w", err)
		}

		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer func() { _ = c.Close() }()
			handler(ctx, c)
		}(conn)
	}
}

func (s *UnixServer) removeStaleSocket() error {
	if _, err := os.Stat(s.path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	probe, err := net.DialTimeout("unix", s.path, 200*time.Millisecond)
	if err == nil {
		_ = probe.Close()
		return fmt.Errorf("ipc: daemon already running on %s", s.path)
	}
	if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("ipc: remove stale socket %q: %w", s.path, err)
	}
	return nil
}

// UnixClient implements core.IPCClient over a Unix domain socket.
type UnixClient struct {
	path string
}

// NewUnixClient constructs a UnixClient dialing path.
func NewUnixClient(path string) *UnixClient {
	return &UnixClient{path: path}
}

// Address returns the socket filesystem path.
func (c *UnixClient) Address() string {
	return c.path
}

// Dial connects to the Unix domain socket honoring ctx deadlines/cancellation.
func (c *UnixClient) Dial(ctx context.Context) (net.Conn, error) {
	if c.path == "" {
		return nil, errors.New("ipc: socket path is empty")
	}
	var d net.Dialer
	return d.DialContext(ctx, "unix", c.path)
}
