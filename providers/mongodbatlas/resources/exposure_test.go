// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

// v4Slash8s returns first.0.0.0/8 through last.0.0.0/8, stepping by step.
func v4Slash8s(first, last, step int) []string {
	out := []string{}
	for i := first; i <= last; i += step {
		out = append(out, fmt.Sprintf("%d.0.0.0/8", i))
	}
	return out
}

// Synthetic: project IP access list contents; no live Atlas project was
// available to measure.
func TestAccessListAdmitsInternet(t *testing.T) {
	tests := []struct {
		name    string
		entries []string
		want    bool
	}{
		{"empty list admits no one", nil, false},
		{"any ipv4", []string{"0.0.0.0/0"}, true},
		{"any ipv6", []string{"::/0"}, true},
		{"ipv4 split in halves", []string{"0.0.0.0/1", "128.0.0.0/1"}, true},
		{"ipv6 global unicast", []string{"2000::/3"}, true},
		{"private ipv4", []string{"10.0.0.0/8"}, false},
		{"single host cidr", []string{"203.0.113.7/32"}, false},
		{"single host address", []string{"203.0.113.7"}, false},
		{"single ipv6 address", []string{"2001:db8::1"}, false},
		{"private ranges", []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}, false},
		{"256 /8s cover all of ipv4", v4Slash8s(0, 255, 1), true},
		{"odd /8s cover half the routable space", v4Slash8s(1, 223, 2), true},
		{"odd /8s one short of half", v4Slash8s(1, 221, 2), false},
		{"two /8s forming an aligned /7", []string{"2.0.0.0/8", "3.0.0.0/8"}, true},
		{"two /8s straddling a /7 boundary", []string{"1.0.0.0/8", "2.0.0.0/8"}, false},
		{"multicast and reserved", []string{"224.0.0.0/3"}, false},
		{"ipv6 /12s forming an aligned /11", []string{"2000::/12", "2010::/12"}, true},
		{"malformed", []string{"not-an-ip", "10.0.0.0/33", "300.1.1.1", ""}, false},
		{"malformed beside open", []string{"bogus", "0.0.0.0/0"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, accessListAdmitsInternet(tt.entries))
		})
	}
}

// Synthetic: connection string and state combinations.
func TestPublicEndpoint(t *testing.T) {
	tests := []struct {
		name       string
		srv        string
		state      string
		wantPublic bool
		wantKnown  bool
	}{
		{"running with srv", "mongodb+srv://prod-0.abcde.mongodb.net", "IDLE", true, true},
		{"running without srv", "", "IDLE", false, true},
		{"creating without srv", "", "CREATING", false, false},
		{"creating with srv", "mongodb+srv://prod-0.abcde.mongodb.net", "CREATING", true, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			public, known := publicEndpoint(tt.srv, tt.state)
			assert.Equal(t, tt.wantKnown, known)
			assert.Equal(t, tt.wantPublic, public)
		})
	}
}
