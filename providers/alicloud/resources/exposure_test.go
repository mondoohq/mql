// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// TestEcsInstancePublicNetworkAccess also checks that the deprecated
// internetExposed answers the same as publicNetworkAccess.
func TestEcsInstancePublicNetworkAccess(t *testing.T) {
	cases := []struct {
		name      string
		publicIps []any
		eip       string
		want      bool
	}{
		{"directly-assigned public IP", []any{"1.2.3.4"}, "", true},
		{"associated elastic IP", []any{}, "47.98.1.2", true},
		{"no public IP and no EIP", []any{}, "", false},
		{"whitespace-only EIP", []any{}, "  ", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			i := &mqlAlicloudEcsInstance{
				PublicIpAddresses: plugin.TValue[[]any]{Data: c.publicIps, State: plugin.StateIsSet},
				EipAddress:        plugin.TValue[string]{Data: c.eip, State: plugin.StateIsSet},
			}
			got, err := i.publicNetworkAccess()
			assert.NoError(t, err)
			assert.Equal(t, c.want, got)
			old, err := i.internetExposed()
			assert.NoError(t, err)
			assert.Equal(t, got, old, "internetExposed must match publicNetworkAccess")
		})
	}
}

// TestLoadBalancerPublicNetworkAccess covers CLB, ALB and NLB, and checks that
// the deprecated internetFacing answers the same as publicNetworkAccess.
func TestLoadBalancerPublicNetworkAccess(t *testing.T) {
	cases := map[string]bool{
		"internet": true,
		"Internet": true,
		"intranet": false,
		"":         false,
	}
	for addressType, want := range cases {
		addr := plugin.TValue[string]{Data: addressType, State: plugin.StateIsSet}

		slb := &mqlAlicloudSlbLoadBalancer{AddressType: addr}
		got, err := slb.publicNetworkAccess()
		assert.NoError(t, err)
		assert.Equalf(t, want, got, "slb addressType=%q", addressType)
		old, err := slb.internetFacing()
		assert.NoError(t, err)
		assert.Equalf(t, got, old, "slb internetFacing addressType=%q", addressType)

		alb := &mqlAlicloudAlbLoadBalancer{AddressType: addr}
		got, err = alb.publicNetworkAccess()
		assert.NoError(t, err)
		assert.Equalf(t, want, got, "alb addressType=%q", addressType)
		old, err = alb.internetFacing()
		assert.NoError(t, err)
		assert.Equalf(t, got, old, "alb internetFacing addressType=%q", addressType)

		nlb := &mqlAlicloudNlbLoadBalancer{AddressType: addr}
		got, err = nlb.publicNetworkAccess()
		assert.NoError(t, err)
		assert.Equalf(t, want, got, "nlb addressType=%q", addressType)
		old, err = nlb.internetFacing()
		assert.NoError(t, err)
		assert.Equalf(t, got, old, "nlb internetFacing addressType=%q", addressType)
	}
}

// The cases below are synthetic: listener and whitelist shapes the Alibaba
// Cloud APIs return; no live resource was read for them.

func TestClbListenerAdmitsInternet(t *testing.T) {
	on := func(aclType string, entries ...string) clbListenerAccess {
		return clbListenerAccess{status: "running", aclStatus: "on", aclType: aclType, entries: entries, entriesKnown: true}
	}
	cases := []struct {
		name        string
		listener    clbListenerAccess
		ipVersion   string
		open, known bool
	}{
		{"acl off", clbListenerAccess{status: "running", aclStatus: "off", entriesKnown: true}, "ipv4", true, true},
		{"stopped with acl off", clbListenerAccess{status: "stopped", aclStatus: "off", entriesKnown: true}, "ipv4", false, true},
		{"white list, office range", on("white", "203.0.113.0/24"), "ipv4", false, true},
		{"white list, any", on("white", "0.0.0.0/0"), "ipv4", true, true},
		{"white list, halves", on("white", "0.0.0.0/1", "128.0.0.0/1"), "ipv4", true, true},
		{"white list, empty", on("white"), "ipv4", false, true},
		{"white list, v6 any on a v4 load balancer", on("white", "::/0"), "ipv4", false, true},
		{"white list, v6 any on a v6 load balancer", on("white", "::/0"), "ipv6", true, true},
		{"black list, empty", on("black"), "ipv4", true, true},
		{"black list, office range", on("black", "203.0.113.0/24"), "ipv4", true, true},
		{"black list, any", on("black", "0.0.0.0/0"), "ipv4", false, true},
		{"black list, halves", on("black", "0.0.0.0/1", "128.0.0.0/1"), "ipv4", false, true},
		{"black list, host bits set is read strictly", on("black", "1.2.3.4/0"), "ipv4", true, true},
		{"black list, v4-mapped is not v4", on("black", "::ffff:0.0.0.0/96"), "ipv4", true, true},
		{"black list, v4 any leaves v6 on a v6 load balancer", on("black", "0.0.0.0/0"), "ipv6", true, true},
		{"entries unreadable", clbListenerAccess{status: "running", aclStatus: "on", aclType: "white"}, "ipv4", false, false},
		{"unknown acl type", on("grey", "0.0.0.0/0"), "ipv4", false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			open, known := clbListenerAdmitsInternet(c.listener, c.ipVersion)
			assert.Equal(t, c.known, known, "known")
			if c.known {
				assert.Equal(t, c.open, open)
			}
		})
	}
}

func TestClbInternetReachable(t *testing.T) {
	open := clbListenerAccess{status: "running", aclStatus: "off", entriesKnown: true}
	closed := clbListenerAccess{status: "running", aclStatus: "on", aclType: "white", entries: []string{"10.0.0.0/8"}, entriesKnown: true}
	unread := clbListenerAccess{status: "running", aclStatus: "on", aclType: "white"}

	got, known := clbInternetReachable("intranet", "ipv4", []clbListenerAccess{open})
	assert.True(t, known)
	assert.False(t, got, "an intranet load balancer is never reachable")

	got, known = clbInternetReachable("internet", "ipv4", []clbListenerAccess{closed, open})
	assert.True(t, known)
	assert.True(t, got)

	got, known = clbInternetReachable("internet", "ipv4", []clbListenerAccess{unread, open})
	assert.True(t, known, "one open listener decides despite an unreadable one")
	assert.True(t, got)

	_, known = clbInternetReachable("internet", "ipv4", []clbListenerAccess{closed, unread})
	assert.False(t, known, "no open listener and one unreadable is unknown")

	got, known = clbInternetReachable("internet", "ipv4", nil)
	assert.True(t, known)
	assert.False(t, got, "no listeners forward nothing")
}

func TestPolardbHasPublicEndpoint(t *testing.T) {
	assert.True(t, polardbHasPublicEndpoint([]any{
		map[string]any{"addressType": "Private"},
		map[string]any{"addressType": "Public"},
	}))
	assert.False(t, polardbHasPublicEndpoint([]any{map[string]any{"addressType": "Private"}}))
	assert.False(t, polardbHasPublicEndpoint(nil))
}

func TestEsInternetReachable(t *testing.T) {
	anyAddr := []string{"0.0.0.0/0"}
	denyAll := []string{"127.0.0.1"}
	assert.True(t, esInternetReachable(true, anyAddr, false, nil))
	assert.False(t, esInternetReachable(false, anyAddr, false, nil), "an open whitelist on a private endpoint")
	assert.False(t, esInternetReachable(true, nil, false, nil), "an empty public whitelist admits no client")
	assert.False(t, esInternetReachable(true, denyAll, true, denyAll))
	assert.True(t, esInternetReachable(false, nil, true, anyAddr), "a public Kibana with an open whitelist")
	assert.False(t, esInternetReachable(false, nil, true, nil), "an empty Kibana whitelist admits no client")
	assert.False(t, esInternetReachable(true, denyAll, false, anyAddr), "an open Kibana whitelist on a private console")
}

func TestStrictAddressSet(t *testing.T) {
	assert.True(t, strictAddressSet([]string{"0.0.0.0/0"}).ContainsAllAddresses())
	assert.False(t, strictAddressSet([]string{"1.2.3.4/0"}).ContainsAllAddresses())
	assert.False(t, strictAddressSet([]string{"::ffff:0.0.0.0/96"}).ContainsAllAddresses())
	assert.False(t, strictAddressSet([]string{"0.0.0.0-255.255.255.255"}).ContainsAllAddresses())
}
