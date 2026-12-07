package dns

import (
	"net"
	"sync"
	"time"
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

type dnsCache struct {
	mu      sync.RWMutex
	entries map[string]cacheEntry
	now     func() time.Time
}

func newDNSCache(now func() time.Time) *dnsCache {
	return &dnsCache{
		entries: make(map[string]cacheEntry),
		now:     now,
	}
}

func (c *dnsCache) get(key string) (net.IP, bool) {
	now := c.now()
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok || now.After(entry.expiresAt) {
		return nil, false
	}
	ip := make(net.IP, len(entry.ip))
	copy(ip, entry.ip)
	return ip, true
}

func (c *dnsCache) put(key string, ip net.IP, ttl time.Duration) {
	now := c.now()
	ipCopy := make(net.IP, len(ip))
	copy(ipCopy, ip)

	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= maxCacheItems {
		for k, v := range c.entries {
			if now.After(v.expiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxCacheItems {
			clear(c.entries)
		}
	}
	c.entries[key] = cacheEntry{
		ip:        ipCopy,
		expiresAt: now.Add(ttl),
	}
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
