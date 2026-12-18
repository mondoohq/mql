// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func rng(from, to int64) map[string]any { return map[string]any{"from": from, "to": to} }

func TestParsePortRanges(t *testing.T) {
	// Synthetic: port forms per the SecurityGroupPolicy data type
	// (https://www.tencentcloud.com/document/api/215/15824): a single port,
	// a range, a comma list, or ALL.
	cases := []struct {
		in   string
		want []any
	}{
		{"22", []any{rng(22, 22)}},
		{"80-90", []any{rng(80, 90)}},
		{"22,3389", []any{rng(22, 22), rng(3389, 3389)}},
		{"22, 8000-8080", []any{rng(22, 22), rng(8000, 8080)}},
		{"ALL", []any{rng(0, 65535)}},
		{"all", []any{rng(0, 65535)}},
		{"", []any{}},
		// Synthetic: malformed parts are dropped, never widened.
		{"90-80", []any{}},
		{"70000", []any{}},
		{"ssh,22", []any{rng(22, 22)}},
		{"-1", []any{}},
	}
	for _, c := range cases {
		t.Run(c.in, func(t *testing.T) {
			assert.Equal(t, c.want, parsePortRanges(c.in))
		})
	}
}

func TestAcceptsAnyAddress(t *testing.T) {
	// Synthetic: accepting and dropping rules for IPv4 and IPv6 ranges; no target showed this.
	assert.True(t, acceptsAnyAddress("ACCEPT", "0.0.0.0/0", ""))
	assert.True(t, acceptsAnyAddress("accept", "", "::/0"))
	assert.True(t, acceptsAnyAddress("ACCEPT", "10.0.0.0/8", "::/0"), "either family open is open")
	assert.False(t, acceptsAnyAddress("DROP", "0.0.0.0/0", ""), "a drop rule for everyone protects, it does not expose")
	assert.False(t, acceptsAnyAddress("ACCEPT", "10.0.0.0/8", ""))
	assert.False(t, acceptsAnyAddress("ACCEPT", "", ""), "a rule that names a security group or template is not internet-wide")
}
