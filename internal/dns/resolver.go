package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/midnight-wonderer/bastiodon-gate/core"
	"golang.org/x/sync/singleflight"
)

const (
	minCacheTTL   = 5 * time.Second
	maxCacheTTL   = 1 * time.Hour
	maxCacheItems = 4096
)

type cacheEntry struct {
	ip        net.IP
	expiresAt time.Time
}

type splitRule struct {
	suffix  string
	servers []string
}

// TunnelResolver resolves hostnames inside the tunnel using miekg/dns,
// optional split-DNS suffix routing, TTL caching, and singleflight coalescing.
type TunnelResolver struct {
	dialer  core.StreamDialer
	servers []string
	split   []splitRule
	timeout time.Duration
	useCache bool
	allowV4 bool
	allowV6 bool

	sf    singleflight.Group
	mu    sync.RWMutex
	cache map[string]cacheEntry
	now   func() time.Time
}

// Config configures a TunnelResolver.
type Config struct {
	Dialer   core.StreamDialer
	Settings core.DNSSettings
	AllowV4  bool
	AllowV6  bool
}

// NewTunnelResolver constructs a TunnelResolver from Config.
func NewTunnelResolver(cfg Config) (*TunnelResolver, error) {
	if cfg.Dialer == nil {
		return nil, errors.New("dns: dialer is required")
	}
	if len(cfg.Settings.Servers) == 0 {
		return nil, errors.New("dns: at least one server is required")
	}
	timeout := cfg.Settings.Timeout.Std()
	if timeout <= 0 {
		timeout = core.DefaultDNSTimeout
	}
	allowV4, allowV6 := cfg.AllowV4, cfg.AllowV6
	if !allowV4 && !allowV6 {
		allowV4 = true
	}

	rules := make([]splitRule, 0, len(cfg.Settings.Split))
	for _, r := range cfg.Settings.Split {
		norm := normalizeSuffix(r.Suffix)
		if norm == "" || len(r.Servers) == 0 {
			continue
		}
		rules = append(rules, splitRule{
			suffix:  norm,
			servers: append([]string(nil), r.Servers...),
		})
	}

	return &TunnelResolver{
		dialer:   cfg.Dialer,
		servers:  append([]string(nil), cfg.Settings.Servers...),
		split:    rules,
		timeout:  timeout,
		useCache: cfg.Settings.Cache,
		allowV4:  allowV4,
		allowV6:  allowV6,
		cache:    make(map[string]cacheEntry),
		now:      time.Now,
	}, nil
}

// Resolve resolves host to an IP address through the tunnel dialer.
func (r *TunnelResolver) Resolve(ctx context.Context, host string) (net.IP, error) {
	trimmed := strings.Trim(strings.TrimSpace(host), "[]")
	if ip := net.ParseIP(trimmed); ip != nil {
		return ip, nil
	}
	if trimmed == "" {
		return nil, errors.New("dns: empty host")
	}

	key := normalizeHost(trimmed)
	if r.useCache {
		if ip, ok := r.getCached(key); ok {
			return ip, nil
		}
	}

	servers := r.serversForHost(key)

	// Coalesce concurrent lookups for the same hostname without tying all
	// callers to the first caller's cancellation context.
	ch := r.sf.DoChan(key, func() (any, error) {
		if r.useCache {
			if ip, ok := r.getCached(key); ok {
				return ip, nil
			}
		}

		lookupCtx, cancel := context.WithTimeout(context.Background(), r.timeout)
		defer cancel()

		ip, ttl, err := r.lookup(lookupCtx, key, servers)
		if err != nil {
			return nil, err
		}
		if r.useCache && ttl > 0 {
			r.putCached(key, ip, ttl)
		}
		return ip, nil
	})

	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-ch:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(net.IP), nil
	}
}

func (r *TunnelResolver) serversForHost(host string) []string {
	bestLen := -1
	var best []string
	for _, rule := range r.split {
		if matchesSuffix(host, rule.suffix) && len(rule.suffix) > bestLen {
			bestLen = len(rule.suffix)
			best = rule.servers
		}
	}
	if best != nil {
		return best
	}
	return r.servers
}

func (r *TunnelResolver) lookup(ctx context.Context, host string, servers []string) (net.IP, time.Duration, error) {
	fqdn := dns.Fqdn(host)

	var qtypes []uint16
	if r.allowV4 {
		qtypes = append(qtypes, dns.TypeA)
	}
	if r.allowV6 {
		qtypes = append(qtypes, dns.TypeAAAA)
	}

	type answer struct {
		qtype uint16
		ip    net.IP
		ttl   time.Duration
		err   error
	}

	results := make(chan answer, len(qtypes))
	for _, qt := range qtypes {
		go func(qtype uint16) {
			ip, ttl, err := r.queryServers(ctx, fqdn, qtype, servers)
			results <- answer{qtype: qtype, ip: ip, ttl: ttl, err: err}
		}(qt)
	}

	var (
		v4Res   *answer
		v6Res   *answer
		lastErr error
	)
	for range len(qtypes) {
		res := <-results
		if res.err != nil {
			lastErr = res.err
			continue
		}
		rCopy := res
		if res.qtype == dns.TypeA {
			v4Res = &rCopy
		} else {
			v6Res = &rCopy
		}
	}

	if v4Res != nil {
		return v4Res.ip, v4Res.ttl, nil
	}
	if v6Res != nil {
		return v6Res.ip, v6Res.ttl, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no records found for %s", host)
	}
	return nil, 0, lastErr
}

func (r *TunnelResolver) queryServers(ctx context.Context, fqdn string, qtype uint16, servers []string) (net.IP, time.Duration, error) {
	type srvResult struct {
		ip  net.IP
		ttl time.Duration
		err error
	}

	resCh := make(chan srvResult, len(servers))
	qCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	for _, srv := range servers {
		go func(server string) {
			ip, ttl, err := r.exchangeOne(qCtx, fqdn, qtype, server)
			resCh <- srvResult{ip: ip, ttl: ttl, err: err}
		}(srv)
	}

	var lastErr error
	for range len(servers) {
		res := <-resCh
		if res.err == nil && res.ip != nil {
			cancel()
			return res.ip, res.ttl, nil
		}
		if res.err != nil {
			lastErr = res.err
		}
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no %s records for %s", dns.TypeToString[qtype], fqdn)
	}
	return nil, 0, lastErr
}

func (r *TunnelResolver) exchangeOne(ctx context.Context, fqdn string, qtype uint16, server string) (net.IP, time.Duration, error) {
	addr := net.JoinHostPort(server, "53")
	req := new(dns.Msg)
	req.SetQuestion(fqdn, qtype)
	req.RecursionDesired = true

	resp, err := r.exchangeProto(ctx, "udp", addr, req)
	if err != nil {
		return nil, 0, err
	}
	if resp.Truncated {
		resp, err = r.exchangeProto(ctx, "tcp", addr, req)
		if err != nil {
			return nil, 0, err
		}
	}
	if resp.Rcode != dns.RcodeSuccess {
		return nil, 0, fmt.Errorf("dns %s via %s: %s", fqdn, server, dns.RcodeToString[resp.Rcode])
	}

	ip, ttl := extractAnswer(resp, qtype)
	if ip == nil {
		return nil, 0, fmt.Errorf("dns %s via %s: no %s answer", fqdn, server, dns.TypeToString[qtype])
	}
	return ip, clampTTL(ttl), nil
}

func (r *TunnelResolver) exchangeProto(ctx context.Context, network, addr string, req *dns.Msg) (*dns.Msg, error) {
	conn, err := r.dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(r.now().Add(r.timeout))
	}

	dconn := &dns.Conn{Conn: conn}
	if err := dconn.WriteMsg(req); err != nil {
		return nil, err
	}
	return dconn.ReadMsg()
}

func extractAnswer(resp *dns.Msg, qtype uint16) (net.IP, time.Duration) {
	var minTTL uint32
	for _, rr := range resp.Answer {
		switch rec := rr.(type) {
		case *dns.A:
			if qtype == dns.TypeA && rec.A != nil {
				minTTL = rec.Hdr.Ttl
				return rec.A, time.Duration(minTTL) * time.Second
			}
		case *dns.AAAA:
			if qtype == dns.TypeAAAA && rec.AAAA != nil {
				minTTL = rec.Hdr.Ttl
				return rec.AAAA, time.Duration(minTTL) * time.Second
			}
		}
	}
	return nil, 0
}

func clampTTL(ttl time.Duration) time.Duration {
	if ttl < minCacheTTL {
		return minCacheTTL
	}
	if ttl > maxCacheTTL {
		return maxCacheTTL
	}
	return ttl
}

func (r *TunnelResolver) getCached(key string) (net.IP, bool) {
	now := r.now()
	r.mu.RLock()
	entry, ok := r.cache[key]
	r.mu.RUnlock()
	if !ok || now.After(entry.expiresAt) {
		return nil, false
	}
	ip := make(net.IP, len(entry.ip))
	copy(ip, entry.ip)
	return ip, true
}

func (r *TunnelResolver) putCached(key string, ip net.IP, ttl time.Duration) {
	now := r.now()
	ipCopy := make(net.IP, len(ip))
	copy(ipCopy, ip)

	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.cache) >= maxCacheItems {
		for k, v := range r.cache {
			if now.After(v.expiresAt) {
				delete(r.cache, k)
			}
		}
		if len(r.cache) >= maxCacheItems {
			clear(r.cache)
		}
	}
	r.cache[key] = cacheEntry{
		ip:        ipCopy,
		expiresAt: now.Add(ttl),
	}
}

func normalizeHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

func normalizeSuffix(suffix string) string {
	s := strings.ToLower(strings.TrimSpace(suffix))
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimPrefix(s, "*")
	s = strings.TrimPrefix(s, ".")
	return s
}

func matchesSuffix(host, suffix string) bool {
	if host == suffix {
		return true
	}
	return strings.HasSuffix(host, "."+suffix)
}
