// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package haproxy

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseServerLines_ServerTemplate(t *testing.T) {
	// Measured: haproxy 3.2 (Docker haproxy:3.2, 2026-12-11), `show servers
	// state web` lists web1 web2 web3 r5 r6 x1 x2 x3 for this backend.
	cfg, err := Parse("haproxy.cfg", strings.NewReader(`
backend web
    server-template web 3 127.0.0.1:80 check disabled
    server-template r 5-6 127.0.0.1:81 disabled
    server-template x 3x 127.0.0.1:82 disabled
`))
	require.NoError(t, err)
	servers := ParseServerLines(cfg.Sections[0].Directives)
	var names []string
	for _, s := range servers {
		names = append(names, s.Name)
	}
	assert.Equal(t, []string{"web1", "web2", "web3", "r5", "r6", "x1", "x2", "x3"}, names)

	first := servers[0]
	assert.Equal(t, "web", first.Template)
	assert.Equal(t, "127.0.0.1", first.Address)
	assert.Equal(t, int64(80), first.Port)
	assert.True(t, first.Check)
	assert.True(t, first.Disabled)
	assert.Equal(t, int64(81), servers[3].Port)

	// Each server has its own parameters.
	servers[0].Params["check"] = "changed"
	assert.NotEqual(t, "changed", servers[1].Params["check"])
}

func TestParseServerLines_ServerTemplateInvalid(t *testing.T) {
	// Synthetic: ranges _srv_parse_tmpl_range() rejects make no server, a
	// line without an address makes none, and an oversized range is
	// bounded; no target showed these.
	cfg, err := Parse("haproxy.cfg", strings.NewReader(`
backend web
    server-template a 0 127.0.0.1:80
    server-template b 5-2 127.0.0.1:80
    server-template c -3 127.0.0.1:80
    server-template d 3
    server-template e 1-999999999 127.0.0.1:80
    server s1 10.0.0.1:80
`))
	require.NoError(t, err)
	servers := ParseServerLines(cfg.Sections[0].Directives)
	require.Len(t, servers, 1)
	assert.Equal(t, "s1", servers[0].Name)
	assert.Empty(t, servers[0].Template)
}

func TestParseTemplateRange(t *testing.T) {
	// Synthetic: atoi() semantics of _srv_parse_tmpl_range(); the 3 and 3x
	// cases match what haproxy 3.2 made of them (see above).
	for _, tc := range []struct {
		in        string
		low, high int64
		ok        bool
	}{
		{"3", 1, 3, true},
		{"3x", 1, 3, true},
		{"5-6", 5, 6, true},
		{"abc-2", 0, 2, true},
		{"0", 0, 0, false},
		{"7-3", 0, 0, false},
		{"-3", 0, 0, false},
	} {
		low, high, ok := parseTemplateRange(tc.in)
		assert.Equal(t, tc.ok, ok, tc.in)
		if tc.ok {
			assert.Equal(t, [2]int64{tc.low, tc.high}, [2]int64{low, high}, tc.in)
		}
	}
}

func TestParseBindLines_DirAndArgs(t *testing.T) {
	// Synthetic: a bind line carries its words and its default-path
	// directory to each address it lists.
	cfg, err := Parse("/etc/haproxy/haproxy.cfg", strings.NewReader(`
global
    default-path config
frontend f
    bind :80,:81 ssl crt site.pem
`))
	require.NoError(t, err)
	binds := ParseBindLines(cfg.Sections[1].Directives)
	require.Len(t, binds, 2)
	for _, b := range binds {
		assert.Equal(t, []string{":80,:81", "ssl", "crt", "site.pem"}, b.Args)
		assert.Equal(t, "/etc/haproxy", b.Dir)
	}
}
