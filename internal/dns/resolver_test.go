package dns

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/midnight-wonderer/bastiodon-gate/core"
)

func TestTunnelResolverSplitCacheSingleflightAndTCPFallback(t *testing.T) {
	var (
		udpQueries atomic.Int32
		tcpQueries atomic.Int32
		mu         sync.Mutex
		seenServer []string
	)

	dialer := core.StreamDialerFunc(func(ctx context.Context, network, address string) (net.Conn, error) {
		mu.Lock()
		seenServer = append(seenServer, network+"@"+address)
		mu.Unlock()

		c1, c2 := net.Pipe()
		go func() {
			defer func() { _ = c2.Close() }()
			dc := &dns.Conn{Conn: c2}
			req, err := dc.ReadMsg()
			if err != nil {
				return
			}
			resp := new(dns.Msg)
			resp.SetReply(req)

			q := req.Question[0]
			switch {
			case address == "10.0.0.2:53" && q.Name == "git.corp.internal." && q.Qtype == dns.TypeA:
				if network == "udp" {
					udpQueries.Add(1)
					resp.Truncated = true
				} else {
					tcpQueries.Add(1)
					resp.Answer = append(resp.Answer, &dns.A{
						Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
						A:   net.ParseIP("10.20.30.40").To4(),
					})
				}
			case address == "1.1.1.1:53" && q.Name == "public.example.com." && q.Qtype == dns.TypeA:
				udpQueries.Add(1)
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("93.184.216.34").To4(),
				})
			default:
				resp.Rcode = dns.RcodeNameError
			}
			_ = dc.WriteMsg(resp)
		}()
		return c1, nil
	})

	resolver, err := NewTunnelResolver(Config{
		Dialer: dialer,
		Settings: core.DNSSettings{
			Servers: []string{"1.1.1.1"},
			Timeout: core.Duration(2 * time.Second),
			Cache:   true,
			Split: []core.SplitDNSRule{
				{Suffix: ".corp.internal", Servers: []string{"10.0.0.2"}},
			},
		},
		AllowV4: true,
		AllowV6: false,
	})
	if err != nil {
		t.Fatalf("new resolver: %v", err)
	}

	ctx := context.Background()

	// IP literal fast path does not dial.
	ipLit, err := resolver.Resolve(ctx, "192.0.2.10")
	if err != nil || !ipLit.Equal(net.ParseIP("192.0.2.10")) {
		t.Fatalf("unexpected IP literal resolve: %v %v", ipLit, err)
	}

	// Split DNS + UDP truncation -> TCP fallback.
	ip, err := resolver.Resolve(ctx, "git.corp.internal")
	if err != nil || !ip.Equal(net.ParseIP("10.20.30.40")) {
		t.Fatalf("unexpected split resolve: %v %v", ip, err)
	}
	if tcpQueries.Load() != 1 {
		t.Fatalf("expected 1 TCP fallback query, got %d", tcpQueries.Load())
	}

	// Cached lookup should not dial again.
	beforeUDP := udpQueries.Load()
	beforeTCP := tcpQueries.Load()
	ip2, err := resolver.Resolve(ctx, "git.corp.internal")
	if err != nil || !ip2.Equal(net.ParseIP("10.20.30.40")) {
		t.Fatalf("unexpected cached resolve: %v %v", ip2, err)
	}
	if udpQueries.Load() != beforeUDP || tcpQueries.Load() != beforeTCP {
		t.Fatalf("expected cache hit with zero queries")
	}

	// Concurrent singleflight lookups for public host should coalesce into one UDP query.
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := resolver.Resolve(ctx, "public.example.com")
			if err != nil || !got.Equal(net.ParseIP("93.184.216.34")) {
				t.Errorf("concurrent resolve failed: %v %v", got, err)
			}
		}()
	}
	wg.Wait()

	if got := udpQueries.Load() - beforeUDP; got != 1 {
		t.Fatalf("expected singleflight to coalesce into 1 UDP query, got %d", got)
	}
}
