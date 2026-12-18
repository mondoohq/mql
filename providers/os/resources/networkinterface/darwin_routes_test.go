// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package networkinterface

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: `netstat -rnW` on macOS 27.2 (tart VM, Apple Silicon), 2026-12-05.
// The expected destinations are the ones the routing-socket implementation
// reported for the same rows on that host, minus the cloned host routes it
// also listed (269 rows there against these 32).
func TestParseDarwinNetstatRoutes(t *testing.T) {
	data, err := os.ReadFile("./testdata/macos27_netstat_rnW.txt")
	require.NoError(t, err)

	routes := parseDarwinNetstatRoutes(string(data))

	dests := []string{}
	for _, r := range routes {
		dests = append(dests, r.Destination+" "+r.Interface)
	}
	assert.Equal(t, []string{
		"0.0.0.0/0 en0",
		"127.0.0.0/8 lo0",
		"127.0.0.1 lo0",
		"169.254.0.0/16 en0",
		"192.168.64.0/24 en0",
		"192.168.64.1/32 en0",
		"192.168.64.1 en0",
		"192.168.64.150/32 en0",
		"224.0.0.0/4 en0",
		"224.0.0.251 en0",
		"255.255.255.255/32 en0",
		"::/0 en0",
		"::/0 utun0",
		"::/0 utun1",
		"::/0 utun2",
		"::/0 utun3",
		"::1 lo0",
		"fd21:3187:d082:e052::/64 en0",
		"fd21:3187:d082:e052:1486:7bdd:97ae:aa32 lo0",
		"fe80::%lo0/64 lo0",
		"fe80::1%lo0 lo0",
		"fe80::%en0/64 en0",
		"fe80::143b:7df1:e6ce:9628%en0 lo0",
		"fe80::842f:57ff:fed2:1264%en0 en0",
		"fe80::%utun0/64 utun0",
		"fe80::4af3:43d6:a5ca:1d31%utun0 lo0",
		"fe80::%utun1/64 utun1",
		"fe80::4e77:56d9:5dbd:242b%utun1 lo0",
		"fe80::%utun2/64 utun2",
		"fe80::ce81:b1c:bd2c:69e%utun2 lo0",
		"fe80::%utun3/64 utun3",
		"fe80::b6e4:c4e6:ff52:35b0%utun3 lo0",
	}, dests)

	assert.Equal(t, Route{
		Destination: "0.0.0.0/0",
		Gateway:     "192.168.64.1",
		Flags:       []string{"GATEWAY", "GLOBAL", "PRCLONING", "STATIC", "UP"},
		Interface:   "en0",
	}, routes[0])
	assert.True(t, routes[0].IsDefaultRoute())
	assert.True(t, routes[0].IsIPv4())

	// a network route on the link
	assert.Equal(t, "link#7", routes[4].Gateway)
	assert.Equal(t, []string{"CLONING", "STATIC", "UP"}, routes[4].Flags)

	// the ARP entry of the gateway: netstat prints its MAC and expiry
	arp := routes[6]
	assert.Equal(t, "86:2f:57:d2:12:64", arp.Gateway)
	assert.Equal(t, []string{"HOST", "IFREF", "IFSCOPE", "LLINFO", "ROUTER", "UP", "WASCLONED"}, arp.Flags)

	// netstat drops the leading zeros of a link-layer address
	assert.Equal(t, "01:00:5e:00:00:fb", routes[9].Gateway)
	assert.Contains(t, routes[9].Flags, "MULTICAST")

	// IPv6 default through a link-local router keeps its zone
	v6 := routes[11]
	assert.Equal(t, "fe80::842f:57ff:fed2:1264%en0", v6.Gateway)
	assert.True(t, v6.IsDefaultRoute())
	assert.Equal(t, []string{"GATEWAY", "GLOBAL", "PRCLONING", "UP"}, v6.Flags)
}

// Measured: `netstat -rnW` on macOS 26.6.2 (tart VM, Apple Silicon), 2026-12-05.
func TestParseDarwinNetstatRoutesMacOS26(t *testing.T) {
	data, err := os.ReadFile("./testdata/macos26_netstat_rnW.txt")
	require.NoError(t, err)

	routes := parseDarwinNetstatRoutes(string(data))
	require.Len(t, routes, 32)

	assert.Equal(t, "0.0.0.0/0", routes[0].Destination)
	assert.Equal(t, "192.168.64.149/32", routes[7].Destination)
	for _, r := range routes {
		assert.NotRegexp(t, `^ff`, r.Destination, "IPv6 multicast is left out")
	}
}

func TestDarwinIPv4Destination(t *testing.T) {
	tests := []struct {
		dest string
		host bool
		want string
	}{
		// Measured: shapes printed by netstat -rnW on macOS 26 and 27.
		{"default", false, "0.0.0.0/0"},
		{"127", false, "127.0.0.0/8"},
		{"169.254", false, "169.254.0.0/16"},
		{"192.168.64", false, "192.168.64.0/24"},
		{"224.0.0/4", false, "224.0.0.0/4"},
		{"192.168.64.1/32", false, "192.168.64.1/32"},
		{"127.0.0.1", true, "127.0.0.1"},
		// Synthetic: a prefix that does not fall on an octet; no target showed this.
		{"172.16/12", false, "172.16.0.0/12"},
		{"10", false, "10.0.0.0/8"},
		// Synthetic: malformed input; no target showed this.
		{"1.2.3.4.5", false, ""},
		{"192.168.64/33", false, ""},
		{"link#7", true, ""},
	}
	for _, tc := range tests {
		t.Run(tc.dest, func(t *testing.T) {
			assert.Equal(t, tc.want, darwinIPv4Destination(tc.dest, tc.host))
		})
	}
}

func TestDarwinGateway(t *testing.T) {
	// Measured: gateway shapes printed by netstat -rnW on macOS 27.
	assert.Equal(t, "192.168.64.1", darwinGateway("192.168.64.1"))
	assert.Equal(t, "link#7", darwinGateway("link#7"))
	assert.Equal(t, "fe80::%utun0", darwinGateway("fe80::%utun0"))
	assert.Equal(t, "12:0f:f3:92:83:40", darwinGateway("12:f:f3:92:83:40"))
	// Synthetic: six groups that are not a link-layer address; no target showed this.
	assert.Equal(t, "1:2:3:4:5:xyz", darwinGateway("1:2:3:4:5:xyz"))
}

// Synthetic: a reject route and an address family other than inet/inet6; no
// target showed this. The reject route is kept, as the routing-socket
// implementation kept it; the other family is skipped.
func TestParseDarwinNetstatRoutesOtherShapes(t *testing.T) {
	out := `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
198.51.100/24      127.0.0.1          UGSRc                 lo0

AppleTalk:
Destination        Gateway            Flags               Netif Expire
65280/8            link#4             UC                    en0
`
	routes := parseDarwinNetstatRoutes(out)
	require.Len(t, routes, 1)
	assert.Equal(t, "198.51.100.0/24", routes[0].Destination)
	assert.Contains(t, routes[0].Flags, "REJECT")
}
