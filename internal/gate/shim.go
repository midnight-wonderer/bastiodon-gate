package gate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/midnight-wonderer/bastiodon-gate/core"
)

// ShimConfig configures the client-side IPC shim used by connect/status/stop commands.
type ShimConfig struct {
	Client         core.IPCClient
	Spawner        core.DaemonSpawner
	AutoStart      bool
	ConnectTimeout time.Duration
}

// Shim communicates with the running daemon (auto-starting it when needed).
type Shim struct {
	client         core.IPCClient
	spawner        core.DaemonSpawner
	autoStart      bool
	connectTimeout time.Duration
}

// NewShim constructs a Shim from ShimConfig.
func NewShim(cfg ShimConfig) *Shim {
	timeout := cfg.ConnectTimeout
	if timeout <= 0 {
		timeout = core.DefaultConnectTimeout
	}
	return &Shim{
		client:         cfg.Client,
		spawner:        cfg.Spawner,
		autoStart:      cfg.AutoStart,
		connectTimeout: timeout,
	}
}

// Connect opens a proxied TCP connection to target through the daemon and bridges in/out.
func (s *Shim) Connect(ctx context.Context, target core.Target, in io.Reader, out io.Writer) error {
	conn, err := s.dialDaemon(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	if err := writeMessage(conn, Request{
		Op:   OpConnect,
		Host: target.Host,
		Port: target.Port,
	}); err != nil {
		return fmt.Errorf("send connect request: %w", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(s.connectTimeout))
	var resp Response
	if err := readMessage(conn, &resp); err != nil {
		return fmt.Errorf("read connect response: %w", err)
	}
	_ = conn.SetReadDeadline(time.Time{})

	if !resp.OK {
		if resp.Error == "" {
			return errors.New("daemon rejected connect request")
		}
		return errors.New(resp.Error)
	}

	err = relayStdio(ctx, in, out, conn)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// Status queries the running daemon's tunnel status.
func (s *Shim) Status(ctx context.Context) (core.TunnelStatus, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	conn, err := s.client.Dial(dialCtx)
	if err != nil {
		return core.TunnelStatus{}, err
	}
	defer func() { _ = conn.Close() }()

	if err := writeMessage(conn, Request{Op: OpStatus}); err != nil {
		return core.TunnelStatus{}, err
	}
	var resp Response
	if err := readMessage(conn, &resp); err != nil {
		return core.TunnelStatus{}, err
	}
	if !resp.OK || resp.Status == nil {
		return core.TunnelStatus{}, errors.New(resp.Error)
	}
	return *resp.Status, nil
}

// Stop asks the running daemon to shut down gracefully.
func (s *Shim) Stop(ctx context.Context) error {
	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	conn, err := s.client.Dial(dialCtx)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	if err := writeMessage(conn, Request{Op: OpStop}); err != nil {
		return err
	}
	var resp Response
	if err := readMessage(conn, &resp); err != nil {
		return err
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}
	return nil
}

func (s *Shim) dialDaemon(ctx context.Context) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	conn, err := s.client.Dial(dialCtx)
	cancel()
	if err == nil {
		return conn, nil
	}
	if !s.autoStart || s.spawner == nil {
		return nil, fmt.Errorf("connect to daemon %s: %w", s.client.Address(), err)
	}

	spawnCtx, cancelSpawn := context.WithTimeout(ctx, s.connectTimeout)
	defer cancelSpawn()
	if err := s.spawner.EnsureRunning(spawnCtx); err != nil {
		return nil, err
	}

	dialCtx2, cancel2 := context.WithTimeout(ctx, 2*time.Second)
	defer cancel2()
	conn, err = s.client.Dial(dialCtx2)
	if err != nil {
		return nil, fmt.Errorf("connect to daemon after spawn %s: %w", s.client.Address(), err)
	}
	return conn, nil
}

// relayStdio bridges stdin/stdout with a daemon net.Conn.
// When stdin reaches EOF it half-closes conn's write side so server responses can drain;
// when conn->stdout finishes (EOF or error) it returns immediately without blocking on os.Stdin.Read.
func relayStdio(ctx context.Context, in io.Reader, out io.Writer, conn net.Conn) error {
	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	go func() {
		_, _ = io.Copy(conn, in)
		closeWrite(conn)
	}()

	_, err := io.Copy(out, conn)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
