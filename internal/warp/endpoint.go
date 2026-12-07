package warp

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/Diniboy1123/usque/models"
	"github.com/midnight-wonderer/bastiodon-gate/core"
)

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

func stripEndpointPort(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if ap, err := netip.ParseAddrPort(raw); err == nil {
		return ap.Addr().String(), nil
	}
	if addr, err := netip.ParseAddr(strings.Trim(raw, "[]")); err == nil {
		return addr.String(), nil
	}
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		return "", err
	}
	return strings.Trim(host, "[]"), nil
}

func isZeroTrustAccount(a models.AccountData) bool {
	return strings.EqualFold(a.Account.AccountType, "team") ||
		a.Account.Organization != "" ||
		a.Account.Managed != ""
}
