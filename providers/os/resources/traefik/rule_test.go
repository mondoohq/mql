// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: the rules of testdata/routers.yml and of the measured Docker
// labels, traefik:v3 (3.8.0), 2026-12-03, as Traefik's /api/http/routers
// listed them. Fails if a host-only rule is read as also testing a path or
// the other way round, or if a host is lost from an `||`.
func TestRuleAlternativesMeasured(t *testing.T) {
	tests := []struct {
		rule string
		want []Alternative
	}{
		{"Host(`shop.example.com`) || Host(`www.shop.example.com`)", []Alternative{
			{Hosts: []string{"shop.example.com"}, HostOnly: true},
			{Hosts: []string{"www.shop.example.com"}, HostOnly: true},
		}},
		{"Host(`shop.example.com`) && PathPrefix(`/api`)", []Alternative{
			{Hosts: []string{"shop.example.com"}},
		}},
		{"HostRegexp(`^[a-z]+\\.apps\\.example\\.com$`)", []Alternative{
			{Hosts: []string{"~^[a-z]+\\.apps\\.example\\.com$"}, HostOnly: true},
		}},
		{"PathPrefix(`/`)", []Alternative{{HostOnly: true}}},
		{"Host(`who4`)", []Alternative{{Hosts: []string{"who4"}, HostOnly: true}}},
	}
	for _, tt := range tests {
		got, err := RuleAlternatives(tt.rule)
		require.NoError(t, err, tt.rule)
		assert.Equal(t, tt.want, got, tt.rule)
	}
}

// Synthetic: no target showed these. A negated matcher names no host and
// decides no `/`; an `&&` keeps only the hosts both sides allow and drops a
// combination none satisfies; PathPrefix(`/`) adds no condition; host names
// are lowercased without a trailing dot, in either quoting; any other
// matcher tests something besides the host.
func TestRuleAlternativesSynthetic(t *testing.T) {
	tests := []struct {
		rule string
		want []Alternative
	}{
		{"!Host(`a.example.com`)", []Alternative{{}}},
		{"Host(`a.example.com`) && !PathPrefix(`/admin`)", []Alternative{{Hosts: []string{"a.example.com"}}}},
		{"(Host(`a`) || Host(`b`)) && (Host(`b`) || Host(`c`))", []Alternative{{Hosts: []string{"b"}, HostOnly: true}}},
		{"Host(`a`) && Host(`b`)", nil},
		{"Host(`a.example.com`) && PathPrefix(`/`)", []Alternative{{Hosts: []string{"a.example.com"}, HostOnly: true}}},
		{`HostHeader("Shop.Example.COM.")`, []Alternative{{Hosts: []string{"shop.example.com"}, HostOnly: true}}},
		{"Host(`a.example.com`, `B.example.com`, `a.example.com`)", []Alternative{{Hosts: []string{"a.example.com", "b.example.com"}, HostOnly: true}}},
		{"Method(`GET`)", []Alternative{{}}},
		{"PathPrefix(`/`) || Header(`X-Debug`, `1`)", []Alternative{{HostOnly: true}, {}}},
		{"  host(`a`)||HOST(`b`)  ", []Alternative{
			{Hosts: []string{"a"}, HostOnly: true},
			{Hosts: []string{"b"}, HostOnly: true},
		}},
	}
	for _, tt := range tests {
		got, err := RuleAlternatives(tt.rule)
		require.NoError(t, err, tt.rule)
		assert.Equal(t, tt.want, got, tt.rule)
	}
}

// Synthetic: no target showed these. A rule that cannot be read is an error,
// so the router is left out rather than read as matching every host.
func TestRuleAlternativesErrors(t *testing.T) {
	for _, rule := range []string{
		"",
		"Host(`a`",
		"Host(a)",
		"Host(`a)",
		"&& Host(`a`)",
		"Host(`a`) Host(`b`)",
		"(Host(`a`)",
		"Host(`a`))",
		"!",
		"Host(`a`) ||",
	} {
		_, err := RuleAlternatives(rule)
		assert.Error(t, err, rule)
	}
}

// Synthetic: an `&&` of two 20-way `||` groups would be 400 alternatives;
// the expansion stops at maxAlternatives.
func TestRuleAlternativesBounded(t *testing.T) {
	var hosts, paths []string
	for i := range 20 {
		hosts = append(hosts, "Host(`h"+strconv.Itoa(i)+"`)")
		paths = append(paths, "PathPrefix(`/p"+strconv.Itoa(i)+"`)")
	}
	got, err := RuleAlternatives("(" + strings.Join(hosts, " || ") + ") && (" + strings.Join(paths, " || ") + ")")
	require.NoError(t, err)
	assert.Len(t, got, maxAlternatives)
}
