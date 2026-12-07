package gate

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/midnight-wonderer/bastiodon-gate/core"
	"golang.org/x/sync/errgroup"
)

const headerReadTimeout = 5 * time.Second

// DaemonConfig configures a Gate daemon instance.
type DaemonConfig struct {
	Tunnel         core.Tunnel
	Resolver       core.DNSResolver
	IPC            core.IPCServer
	IdleTimeout    time.Duration
	ConnectTimeout time.Duration
	Logger         *slog.Logger
}

// Daemon hosts one MASQUE tunnel and multiplexes concurrent SSH connections over local IPC.
type Daemon struct {
	tunnel         core.Tunnel
	resolver       core.DNSResolver
	ipc            core.IPCServer
	idleTimeout    time.Duration
	connectTimeout time.Duration
	logger         *slog.Logger

	activeStreams atomic.Int64
	lastActivity  atomic.Int64
	stopFn        atomic.Pointer[context.CancelFunc]
}

// NewDaemon constructs a Daemon from DaemonConfig.
func NewDaemon(cfg DaemonConfig) *Daemon {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	connectTimeout := cfg.ConnectTimeout
	if connectTimeout <= 0 {
		connectTimeout = core.DefaultConnectTimeout
	}
	d := &Daemon{
		tunnel:         cfg.Tunnel,
		resolver:       cfg.Resolver,
		ipc:            cfg.IPC,
		idleTimeout:    cfg.IdleTimeout,
		connectTimeout: connectTimeout,
		logger:         logger,
	}
	d.touchActivity()
	return d
}

// Run starts the tunnel, IPC server, and optional idle-shutdown monitor until stopped or ctx is canceled.
func (d *Daemon) Run(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	d.stopFn.Store(&cancel)

	g, gCtx := errgroup.WithContext(runCtx)

	g.Go(func() error {
		return d.tunnel.Run(gCtx)
	})

	g.Go(func() error {
		err := d.ipc.Serve(gCtx, d.handleConn)
		cancel()
		return err
	})

	if d.idleTimeout > 0 {
		g.Go(func() error {
			d.watchIdle(gCtx, cancel)
			return nil
		})
	}

	return g.Wait()
}

func (d *Daemon) watchIdle(ctx context.Context, cancel context.CancelFunc) {
	interval := min(max(d.idleTimeout/4, 100*time.Millisecond), 5*time.Second)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if d.activeStreams.Load() > 0 {
				d.touchActivity()
				continue
			}
			last := time.Unix(0, d.lastActivity.Load())
			if time.Since(last) >= d.idleTimeout {
				d.logger.Info("idle timeout reached; shutting down daemon", "idle_timeout", d.idleTimeout)
				cancel()
				return
			}
		}
	}
}

func (d *Daemon) handleConn(ctx context.Context, conn net.Conn) {
	_ = conn.SetReadDeadline(time.Now().Add(headerReadTimeout))
	var req Request
	if err := readMessage(conn, &req); err != nil {
		_ = writeMessage(conn, Response{OK: false, Error: fmt.Sprintf("read request: %v", err)})
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	switch req.Op {
	case OpStatus:
		st := d.tunnel.Status()
		_ = writeMessage(conn, Response{OK: true, Status: &st})
	case OpStop:
		_ = writeMessage(conn, Response{OK: true})
		if fn := d.stopFn.Load(); fn != nil {
			(*fn)()
		}
	case OpConnect:
		d.handleConnect(ctx, conn, req)
	default:
		_ = writeMessage(conn, Response{OK: false, Error: fmt.Sprintf("unknown op %q", req.Op)})
	}
}

func (d *Daemon) handleConnect(ctx context.Context, clientConn net.Conn, req Request) {
	if req.Host == "" || req.Port == 0 {
		_ = writeMessage(clientConn, Response{OK: false, Error: "connect requires non-empty host and port"})
		return
	}

	d.activeStreams.Add(1)
	d.touchActivity()
	defer func() {
		d.activeStreams.Add(-1)
		d.touchActivity()
	}()

	dialCtx, cancelDial := context.WithTimeout(ctx, d.connectTimeout)
	defer cancelDial()

	if err := d.tunnel.WaitReady(dialCtx); err != nil {
		d.logger.Warn("tunnel not ready for connect", "target", net.JoinHostPort(req.Host, strconv.Itoa(int(req.Port))), "err", err)
		_ = writeMessage(clientConn, Response{OK: false, Error: fmt.Sprintf("tunnel not ready: %v", err)})
		return
	}

	ip, err := d.resolver.Resolve(dialCtx, req.Host)
	if err != nil {
		d.logger.Warn("in-tunnel DNS resolution failed", "host", req.Host, "err", err)
		_ = writeMessage(clientConn, Response{OK: false, Error: fmt.Sprintf("resolve %s: %v", req.Host, err)})
		return
	}

	remoteAddr := net.JoinHostPort(ip.String(), strconv.Itoa(int(req.Port)))
	remoteConn, err := d.tunnel.DialContext(dialCtx, "tcp", remoteAddr)
	if err != nil {
		d.logger.Warn("tunnel dial failed", "host", req.Host, "resolved", remoteAddr, "err", err)
		_ = writeMessage(clientConn, Response{OK: false, Error: fmt.Sprintf("dial %s (%s): %v", req.Host, remoteAddr, err)})
		return
	}

	if err := writeMessage(clientConn, Response{OK: true}); err != nil {
		_ = remoteConn.Close()
		return
	}

	d.logger.Debug("ssh stream connected", "host", req.Host, "resolved", remoteAddr)
	_ = Relay(ctx, clientConn, remoteConn)
	d.logger.Debug("ssh stream closed", "host", req.Host, "resolved", remoteAddr)
}

func (d *Daemon) touchActivity() {
	d.lastActivity.Store(time.Now().UnixNano())
}
