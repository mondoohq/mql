// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import "testing"

func TestIPAccessOpenToAllIps(t *testing.T) {
	src := func(sources ...string) []apiIPAccess {
		out := make([]apiIPAccess, 0, len(sources))
		for _, s := range sources {
			out = append(out, apiIPAccess{Source: s})
		}
		return out
	}
	// Synthetic: allow-list shapes the ClickHouse Cloud API accepts; no live
	// service was read for these.
	cases := []struct {
		name string
		list []apiIPAccess
		want bool
	}{
		{"any v4", src("0.0.0.0/0"), true},
		{"any v6", src("::/0"), true},
		{"v4 halves together", src("0.0.0.0/1", "128.0.0.0/1"), true},
		{"v6 halves together", src("::/1", "8000::/1"), true},
		{"one v4 half", src("0.0.0.0/1"), false},
		{"most of the internet is not every address", src("0.0.0.0/1", "128.0.0.0/2"), false},
		{"office range", src("203.0.113.0/24", "10.0.0.0/8"), false},
		{"single host", src("198.51.100.7"), false},
		{"unreadable entry", src("not-an-ip"), false},
		{"empty", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ipAccessOpenToAllIps(c.list); got != c.want {
				t.Errorf("ipAccessOpenToAllIps(%v) = %v, want %v", c.list, got, c.want)
			}
		})
	}
}
