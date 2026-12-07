package dns

import (
	"strings"

	"github.com/midnight-wonderer/bastiodon-gate/core"
)

type splitRule struct {
	suffix  string
	servers []string
}

func compileSplitRules(raw []core.SplitDNSRule) []splitRule {
	rules := make([]splitRule, 0, len(raw))
	for _, r := range raw {
		norm := normalizeSuffix(r.Suffix)
		if norm == "" || len(r.Servers) == 0 {
			continue
		}
		rules = append(rules, splitRule{
			suffix:  norm,
			servers: append([]string(nil), r.Servers...),
		})
	}
	return rules
}

func selectServers(rules []splitRule, fallback []string, host string) []string {
	bestLen := -1
	var best []string
	for _, rule := range rules {
		if matchesSuffix(host, rule.suffix) && len(rule.suffix) > bestLen {
			bestLen = len(rule.suffix)
			best = rule.servers
		}
	}
	if best != nil {
		return best
	}
	return fallback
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
