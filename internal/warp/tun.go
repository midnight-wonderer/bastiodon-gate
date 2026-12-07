package warp

import (
	"context"
	"net"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
)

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
