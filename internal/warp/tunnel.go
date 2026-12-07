package warp

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/Diniboy1123/usque/api"
	"github.com/midnight-wonderer/bastiodon-gate/core"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// Tunnel implements core.Tunnel over a MASQUE CONNECT-IP session and gVisor netstack.
type Tunnel struct {
	creds    core.Credentials
	settings core.Settings
	logger   *slog.Logger

	tlsConfig  *tls.Config
	quicConfig *quic.Config
	endpoint   *net.UDPAddr

	tunDev tun.Device
	tunNet *netstack.Net

	readyOnce sync.Once
	readyCh   chan struct{}
	readyErr  atomic.Pointer[error]

	startedAt     time.Time
	activeStreams atomic.Int64

	mu        sync.RWMutex
	connected bool
	lastErr   string
}

// NewTunnel builds a MASQUE L3 tunnel + userspace netstack from credentials and settings.
func NewTunnel(creds core.Credentials, settings core.Settings, logger *slog.Logger) (*Tunnel, error) {
	if err := creds.Validate(); err != nil {
		return nil, err
	}
	if err := settings.Validate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}

	privKey, err := parsePrivateKey(creds.PrivateKey)
	if err != nil {
		return nil, err
	}
	peerPubKey, err := parseEndpointPublicKey(creds.EndpointPubKey)
	if err != nil {
		return nil, err
	}
	cert, err := generateSelfSignedCert(privKey)
	if err != nil {
		return nil, fmt.Errorf("generate client cert: %w", err)
	}

	sni := resolveSNI(creds, settings.Tunnel)
	tlsCfg, err := api.PrepareTlsConfig(privKey, peerPubKey, cert, sni)
	if err != nil {
		return nil, fmt.Errorf("prepare tls config: %w", err)
	}
	if settings.Tunnel.Insecure {
		logger.Warn("tunnel.insecure is enabled; endpoint certificate pinning is disabled")
		tlsCfg.VerifyPeerCertificate = nil
	}

	endpoint, err := selectUDPEndpoint(creds, settings.Tunnel)
	if err != nil {
		return nil, err
	}

	localAddrs, err := parseLocalAddresses(creds, settings.Tunnel)
	if err != nil {
		return nil, err
	}
	dnsAddrs, err := parseDNSAddrs(settings.DNS.Servers)
	if err != nil {
		return nil, err
	}

	tunDev, tunNet, err := netstack.CreateNetTUN(localAddrs, dnsAddrs, settings.Tunnel.MTU)
	if err != nil {
		return nil, fmt.Errorf("create userspace netstack TUN: %w", err)
	}

	quicCfg := &quic.Config{
		EnableDatagrams: true,
		KeepAlivePeriod: settings.Tunnel.Keepalive.Std(),
	}
	if settings.Tunnel.InitialPacketSize > 0 {
		quicCfg.InitialPacketSize = settings.Tunnel.InitialPacketSize
		quicCfg.DisablePathMTUDiscovery = true
	}

	return &Tunnel{
		creds:      creds,
		settings:   settings,
		logger:     logger,
		tlsConfig:  tlsCfg,
		quicConfig: quicCfg,
		endpoint:   endpoint,
		tunDev:     tunDev,
		tunNet:     tunNet,
		readyCh:    make(chan struct{}),
		startedAt:  time.Now(),
	}, nil
}

// Run maintains the MASQUE CONNECT-IP tunnel until ctx is canceled.
func (t *Tunnel) Run(ctx context.Context) error {
	defer func() {
		_ = t.tunDev.Close()
		t.setConnected(false, "")
	}()

	// Allocate MTU + connectIPMaxHead so readTUNPacket leaves headroom for WritePacketBuffer
	// (api.NewNetstackAdapter hardcodes offset=0). Never reslice buf before bufPool.Put:
	// api.NetBuffer.Put validates cap(buf), not len(buf).
	bufPool := api.NewNetBuffer(connectIPMaxHead + t.settings.Tunnel.MTU)
	pktCh := make(chan readResult)

	// Single persistent TUN reader avoids leaking blocked Read goroutines on reconnect.
	go func() {
		readBufs := make([][]byte, 1)
		readSizes := make([]int, 1)
		for {
			if ctx.Err() != nil {
				return
			}
			buf := bufPool.Get()
			n, err := readTUNPacket(t.tunDev, readBufs, readSizes, buf, connectIPMaxHead)
			if err != nil {
				bufPool.Put(buf)
				select {
				case pktCh <- readResult{err: err}:
				case <-ctx.Done():
					return
				}
				if !sleepContext(ctx, t.settings.Tunnel.ReconnectDelay.Std()) {
					return
				}
				continue
			}
			select {
			case pktCh <- readResult{buf: buf, n: n}:
			case <-ctx.Done():
				bufPool.Put(buf)
				return
			}
		}
	}()

	firstConnect := true
	for {
		if ctx.Err() != nil {
			return nil
		}

		if !firstConnect && !t.settings.Tunnel.AlwaysReconnect {
			t.logger.Debug("tunnel idle; waiting for outbound traffic before connecting")
			select {
			case <-ctx.Done():
				return nil
			case pkt := <-pktCh:
				if pkt.err != nil {
					if !sleepContext(ctx, t.settings.Tunnel.ReconnectDelay.Std()) {
						return nil
					}
					continue
				}
				bufPool.Put(pkt.buf)
			}
		}
		firstConnect = false

		t.logger.Info("connecting MASQUE tunnel", "endpoint", t.endpoint.String(), "sni", t.tlsConfig.ServerName)
		dialCtx, cancelDial := context.WithTimeout(ctx, t.settings.Daemon.ConnectTimeout.Std())
		udpConn, tr, ipConn, rsp, err := api.ConnectTunnel(dialCtx, t.tlsConfig, t.quicConfig, connectURI, t.endpoint)
		cancelDial()

		if err != nil {
			closeConnectArtifacts(udpConn, tr, ipConn)
			t.recordError(err)
			t.logger.Warn("failed to connect MASQUE tunnel", "err", err)
			if !sleepContext(ctx, t.settings.Tunnel.ReconnectDelay.Std()) {
				return nil
			}
			continue
		}
		if rsp == nil || rsp.StatusCode != 200 {
			status := "<nil>"
			if rsp != nil {
				status = rsp.Status
			}
			closeConnectArtifacts(udpConn, tr, ipConn)
			statusErr := fmt.Errorf("unexpected CONNECT-IP status: %s", status)
			t.recordError(statusErr)
			t.logger.Warn("MASQUE handshake rejected", "status", status)
			if !sleepContext(ctx, t.settings.Tunnel.ReconnectDelay.Std()) {
				return nil
			}
			continue
		}

		t.setConnected(true, "")
		t.signalReady()
		t.logger.Info("MASQUE tunnel connected", "endpoint", t.endpoint.String())

		sessionErr := t.pumpSession(ctx, bufPool, pktCh, ipConn)
		t.setConnected(false, errString(sessionErr))
		closeConnectArtifacts(udpConn, tr, ipConn)

		if ctx.Err() != nil {
			return nil
		}
		t.logger.Warn("MASQUE tunnel disconnected; reconnecting", "err", sessionErr)
		if !sleepContext(ctx, t.settings.Tunnel.ReconnectDelay.Std()) {
			return nil
		}
	}
}

func (t *Tunnel) pumpSession(
	ctx context.Context,
	bufPool *api.NetBuffer,
	pktCh <-chan readResult,
	ipConn *connectip.Conn,
) error {
	pumpCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	// Uplink: netstack TUN -> CONNECT-IP
	go func() {
		defer wg.Done()
		icmpBufs := make([][]byte, 1)
		for {
			select {
			case <-pumpCtx.Done():
				return
			case pkt := <-pktCh:
				if pkt.err != nil {
					errCh <- fmt.Errorf("read TUN packet: %w", pkt.err)
					return
				}
				icmp, err := ipConn.WritePacketBuffer(pkt.buf, connectIPMaxHead, pkt.n)
				bufPool.Put(pkt.buf)
				if err != nil {
					if errors.As(err, new(*connectip.CloseError)) {
						errCh <- fmt.Errorf("ipConn closed on write: %w", err)
						return
					}
					t.logger.Debug("dropping outbound packet", "err", err)
					continue
				}
				if len(icmp) > 0 {
					if err := writeTUNPacket(t.tunDev, icmpBufs, icmp); err != nil {
						t.logger.Debug("write ICMP to TUN failed", "err", err)
					}
				}
			}
		}
	}()

	// Downlink: CONNECT-IP -> netstack TUN
	go func() {
		defer wg.Done()
		writeBufs := make([][]byte, 1)
		for {
			// Safe without copying here: writeTUNPacket copies synchronously into gVisor before returning.
			pkt, err := ipConn.ReadPacketZeroCopy(true)
			if err != nil {
				if errors.Is(err, io.EOF) || errors.As(err, new(*connectip.CloseError)) {
					errCh <- fmt.Errorf("ipConn closed on read: %w", err)
					return
				}
				if pumpCtx.Err() != nil {
					return
				}
				t.logger.Debug("read packet from MASQUE failed", "err", err)
				continue
			}
			if err := writeTUNPacket(t.tunDev, writeBufs, pkt); err != nil {
				errCh <- fmt.Errorf("write TUN packet: %w", err)
				return
			}
		}
	}()

	var exitErr error
	select {
	case <-ctx.Done():
		exitErr = ctx.Err()
	case exitErr = <-errCh:
	}

	cancel()
	_ = ipConn.Close()
	wg.Wait()
	return exitErr
}

// WaitReady blocks until the tunnel completes its first connection or ctx is canceled.
func (t *Tunnel) WaitReady(ctx context.Context) error {
	select {
	case <-t.readyCh:
		if p := t.readyErr.Load(); p != nil {
			return *p
		}
		return nil
	case <-ctx.Done():
		if p := t.readyErr.Load(); p != nil {
			return fmt.Errorf("%w (last tunnel error: %v)", ctx.Err(), *p)
		}
		return ctx.Err()
	}
}

// DialContext dials an outbound TCP or UDP connection through the userspace netstack.
func (t *Tunnel) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	conn, err := t.tunNet.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if network == "tcp" || network == "tcp4" || network == "tcp6" {
		t.activeStreams.Add(1)
		return &trackedConn{
			Conn: conn,
			onClose: func() {
				t.activeStreams.Add(-1)
			},
		}, nil
	}
	return conn, nil
}

// Status returns a snapshot of the tunnel's operational state.
func (t *Tunnel) Status() core.TunnelStatus {
	t.mu.RLock()
	connected := t.connected
	lastErr := t.lastErr
	t.mu.RUnlock()

	var ipv4, ipv6 string
	if t.settings.Tunnel.TunnelIPv4 {
		ipv4 = t.creds.IPv4
	}
	if t.settings.Tunnel.TunnelIPv6 {
		ipv6 = t.creds.IPv6
	}

	return core.TunnelStatus{
		Connected:     connected,
		Endpoint:      t.endpoint.String(),
		IPv4:          ipv4,
		IPv6:          ipv6,
		ActiveStreams: int(t.activeStreams.Load()),
		Uptime:        time.Since(t.startedAt).Round(time.Second),
		LastError:     lastErr,
	}
}

func (t *Tunnel) signalReady() {
	t.readyOnce.Do(func() {
		close(t.readyCh)
	})
}

func (t *Tunnel) setConnected(connected bool, lastErr string) {
	t.mu.Lock()
	t.connected = connected
	t.lastErr = lastErr
	t.mu.Unlock()
}

func (t *Tunnel) recordError(err error) {
	t.mu.Lock()
	t.lastErr = err.Error()
	t.mu.Unlock()
	errCopy := err
	t.readyErr.Store(&errCopy)
}

type readResult struct {
	buf []byte
	n   int
	err error
}

func readTUNPacket(dev tun.Device, bufs [][]byte, sizes []int, buf []byte, offset int) (int, error) {
	bufs[0] = buf
	sizes[0] = 0
	defer func() {
		bufs[0] = nil
	}()
	count, err := dev.Read(bufs, sizes, offset)
	if err != nil {
		return 0, err
	}
	if count <= 0 {
		return 0, nil
	}
	return sizes[0], nil
}

func writeTUNPacket(dev tun.Device, bufs [][]byte, pkt []byte) error {
	bufs[0] = pkt
	defer func() {
		bufs[0] = nil
	}()
	_, err := dev.Write(bufs, 0)
	return err
}

type trackedConn struct {
	net.Conn
	once    sync.Once
	onClose func()
}

func (c *trackedConn) Close() error {
	c.once.Do(c.onClose)
	return c.Conn.Close()
}

// CloseWrite forwards TCP half-close when supported by the underlying gVisor conn.
func (c *trackedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func closeConnectArtifacts(udpConn *net.UDPConn, tr *http3.Transport, ipConn *connectip.Conn) {
	if ipConn != nil {
		_ = ipConn.Close()
	}
	if tr != nil {
		_ = tr.Close()
	}
	if udpConn != nil {
		_ = udpConn.Close()
	}
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func resolveSNI(creds core.Credentials, ts core.TunnelSettings) string {
	if ts.SNI != "" {
		return ts.SNI
	}
	if creds.ZeroTrust {
		return zeroTrustSNI
	}
	return consumerSNI
}

func selectUDPEndpoint(creds core.Credentials, ts core.TunnelSettings) (*net.UDPAddr, error) {
	raw := creds.EndpointV4
	if ts.EndpointIPv6 {
		raw = creds.EndpointV6
	}
	ip := net.ParseIP(raw)
	if ip == nil {
		return nil, fmt.Errorf("invalid UDP endpoint IP %q", raw)
	}
	return &net.UDPAddr{IP: ip, Port: ts.ConnectPort}, nil
}

func parseLocalAddresses(creds core.Credentials, ts core.TunnelSettings) ([]netip.Addr, error) {
	var addrs []netip.Addr
	if ts.TunnelIPv4 {
		v4, err := netip.ParseAddr(creds.IPv4)
		if err != nil {
			return nil, fmt.Errorf("parse tunnel ipv4 %q: %w", creds.IPv4, err)
		}
		addrs = append(addrs, v4)
	}
	if ts.TunnelIPv6 {
		v6, err := netip.ParseAddr(creds.IPv6)
		if err != nil {
			return nil, fmt.Errorf("parse tunnel ipv6 %q: %w", creds.IPv6, err)
		}
		addrs = append(addrs, v6)
	}
	return addrs, nil
}

func parseDNSAddrs(servers []string) ([]netip.Addr, error) {
	addrs := make([]netip.Addr, 0, len(servers))
	for _, s := range servers {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("parse dns server %q: %w", s, err)
		}
		addrs = append(addrs, a)
	}
	return addrs, nil
}

func parsePrivateKey(encoded string) (*ecdsa.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode private_key: %w", err)
	}
	priv, err := x509.ParseECPrivateKey(raw)
	if err != nil {
		return nil, fmt.Errorf("parse private_key: %w", err)
	}
	return priv, nil
}

func parseEndpointPublicKey(pemText string) (*ecdsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("decode endpoint_pub_key PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse endpoint_pub_key: %w", err)
	}
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("endpoint_pub_key is not an ECDSA key")
	}
	return ecPub, nil
}

func generateSelfSignedCert(priv *ecdsa.PrivateKey) ([][]byte, error) {
	now := time.Now()
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
	}, &x509.Certificate{}, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	return [][]byte{der}, nil
}
