package gate

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/midnight-wonderer/bastiodon-gate/core"
	"github.com/midnight-wonderer/bastiodon-gate/internal/ipc"
)

type fakeTunnel struct {
	readyCh       chan struct{}
	activeStreams atomic.Int64
	dialFn        func(ctx context.Context, network, address string) (net.Conn, error)
}

func (t *fakeTunnel) Run(ctx context.Context) error {
	<-ctx.Done()
	return nil
}

func (t *fakeTunnel) WaitReady(ctx context.Context) error {
	select {
	case <-t.readyCh:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *fakeTunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := t.dialFn(ctx, network, address)
	if err != nil {
		return nil, err
	}
	t.activeStreams.Add(1)
	return &countingConn{Conn: conn, dec: func() { t.activeStreams.Add(-1) }}, nil
}

func (t *fakeTunnel) Status() core.TunnelStatus {
	return core.TunnelStatus{
		Connected:     true,
		Endpoint:      "162.159.197.4:443",
		IPv4:          "100.96.0.2",
		IPv6:          "fd01::2",
		ActiveStreams: int(t.activeStreams.Load()),
		Uptime:        2 * time.Second,
	}
}

type countingConn struct {
	net.Conn
	once sync.Once
	dec  func()
}

func (c *countingConn) Close() error {
	c.once.Do(c.dec)
	return c.Conn.Close()
}

func (c *countingConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func TestDaemonShimConcurrentSSHSessionsAndControl(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "gate.sock")

	// Start a real loopback TCP server (supporting CloseWrite half-close just like gonet.TCPConn / SSH).
	mockLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mockLn.Close() }()

	go func() {
		for {
			c, err := mockLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.WriteString(conn, "SSH-2.0-MockServer\r\n")
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Mock remote SSH-like tunnel dialer routing "10.20.30.40:22" to mockLn.
	tun := &fakeTunnel{
		readyCh: make(chan struct{}),
		dialFn: func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != "10.20.30.40:22" {
				return nil, fmt.Errorf("unexpected dial target %s", address)
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", mockLn.Addr().String())
		},
	}
	close(tun.readyCh)

	resolver := fakeResolver{ip: net.ParseIP("10.20.30.40")}
	daemon := NewDaemon(DaemonConfig{
		Tunnel:         tun,
		Resolver:       resolver,
		IPC:            ipc.NewUnixServer(sockPath),
		ConnectTimeout: 5 * time.Second,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	daemonDone := make(chan error, 1)
	go func() {
		daemonDone <- daemon.Run(ctx)
	}()

	shim := NewShim(ShimConfig{
		Client:         ipc.NewUnixClient(sockPath),
		ConnectTimeout: 5 * time.Second,
	})

	// Wait briefly for Unix socket bind.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := shim.Status(ctx); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("daemon socket did not become ready")
		}
		time.Sleep(15 * time.Millisecond)
	}

	// Launch 8 concurrent SSH proxy sessions simultaneously.
	const workers = 8
	var wg sync.WaitGroup
	for i := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := fmt.Sprintf("session-%d-auth-hello\n", id)
			in := bytes.NewBufferString(payload)
			var out bytes.Buffer

			err := shim.Connect(ctx, core.Target{Host: "git.corp.internal", Port: 22}, in, &out)
			if err != nil {
				t.Errorf("worker %d connect failed: %v", id, err)
				return
			}
			want := "SSH-2.0-MockServer\r\n" + payload
			if out.String() != want {
				t.Errorf("worker %d output mismatch:\ngot:  %q\nwant: %q", id, out.String(), want)
			}
		}(i)
	}
	wg.Wait()

	st, err := shim.Status(ctx)
	if err != nil {
		t.Fatalf("status after sessions: %v", err)
	}
	if !st.Connected || st.IPv4 != "100.96.0.2" {
		t.Fatalf("unexpected status: %+v", st)
	}

	if err := shim.Stop(ctx); err != nil {
		t.Fatalf("stop daemon: %v", err)
	}

	select {
	case err := <-daemonDone:
		if err != nil {
			t.Fatalf("daemon exited with error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("daemon did not exit after stop")
	}
}

func TestDaemonIdleTimeoutShutdown(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "idle.sock")
	tun := &fakeTunnel{
		readyCh: make(chan struct{}),
		dialFn: func(ctx context.Context, network, address string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		},
	}
	close(tun.readyCh)

	daemon := NewDaemon(DaemonConfig{
		Tunnel:         tun,
		Resolver:       fakeResolver{ip: net.ParseIP("10.0.0.1")},
		IPC:            ipc.NewUnixServer(sockPath),
		IdleTimeout:    250 * time.Millisecond,
		ConnectTimeout: time.Second,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	if err := daemon.Run(ctx); err != nil {
		t.Fatalf("daemon returned error: %v", err)
	}
	if ctx.Err() != nil {
		t.Fatalf("expected idle timeout before test deadline, got %v", ctx.Err())
	}
}

func TestTwoConcurrentZeroTrustDaemonsIsolated(t *testing.T) {
	dir := t.TempDir()
	startEcho := func(banner string) string {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer func() { _ = conn.Close() }()
					_, _ = io.WriteString(conn, banner)
					_, _ = io.Copy(conn, conn)
				}(c)
			}
		}()
		return ln.Addr().String()
	}

	addrA := startEcho("ZT-A:")
	addrB := startEcho("ZT-B:")

	makeDaemon := func(sock, targetAddr, resolvedIP string) *Shim {
		tun := &fakeTunnel{
			readyCh: make(chan struct{}),
			dialFn: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", targetAddr)
			},
		}
		close(tun.readyCh)
		d := NewDaemon(DaemonConfig{
			Tunnel:         tun,
			Resolver:       fakeResolver{ip: net.ParseIP(resolvedIP)},
			IPC:            ipc.NewUnixServer(sock),
			ConnectTimeout: 2 * time.Second,
		})
		ctx, cancel := context.WithCancel(context.Background())
		t.Cleanup(cancel)
		go func() { _ = d.Run(ctx) }()

		shim := NewShim(ShimConfig{Client: ipc.NewUnixClient(sock), ConnectTimeout: 2 * time.Second})
		for range 50 {
			if _, err := shim.Status(ctx); err == nil {
				return shim
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("daemon on %s not ready", sock)
		return nil
	}

	shimA := makeDaemon(filepath.Join(dir, "zt-a.sock"), addrA, "10.1.0.1")
	shimB := makeDaemon(filepath.Join(dir, "zt-b.sock"), addrB, "10.2.0.1")

	var outA, outB bytes.Buffer
	ctx := context.Background()
	if err := shimA.Connect(ctx, core.Target{Host: "git.internal", Port: 22}, bytes.NewBufferString("hiA"), &outA); err != nil {
		t.Fatalf("shimA connect: %v", err)
	}
	if err := shimB.Connect(ctx, core.Target{Host: "git.internal", Port: 22}, bytes.NewBufferString("hiB"), &outB); err != nil {
		t.Fatalf("shimB connect: %v", err)
	}
	if outA.String() != "ZT-A:hiA" || outB.String() != "ZT-B:hiB" {
		t.Fatalf("unexpected outputs: A=%q B=%q", outA.String(), outB.String())
	}
}

type fakeResolver struct {
	ip net.IP
}

func (r fakeResolver) Resolve(_ context.Context, _ string) (net.IP, error) {
	return r.ip, nil
}
