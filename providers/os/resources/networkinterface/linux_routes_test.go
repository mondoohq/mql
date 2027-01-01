//go:build !windows

// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package networkinterface

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func Test_parseIpRouteJSON(t *testing.T) {
	// Example JSON output from 'ip -json route show table all'
	jsonOutput := `
[
  {
    "dst": "default",
    "gateway": "192.168.178.1",
    "dev": "wlo1",
    "protocol": "dhcp",
    "prefsrc": "192.168.178.79",
    "metric": 600,
    "flags": []
  },
  {
    "dst": "172.17.0.0/16",
    "dev": "docker0",
    "protocol": "kernel",
    "scope": "link",
    "prefsrc": "172.17.0.1",
    "flags": [
      "linkdown"
    ]
  },

  {
    "dst": "192.168.178.0/24",
    "dev": "wlo1",
    "protocol": "kernel",
    "scope": "link",
    "prefsrc": "192.168.178.79",
    "metric": 600,
    "flags": []
  },
  {
    "type": "local",
    "dst": "127.0.0.0/8",
    "dev": "lo",
    "table": "local",
    "protocol": "kernel",
    "scope": "host",
    "prefsrc": "127.0.0.1",
    "flags": []
  },

  {
    "type": "local",
    "dst": "172.17.0.1",
    "dev": "docker0",
    "table": "local",
    "protocol": "kernel",
    "scope": "host",
    "prefsrc": "172.17.0.1",
    "flags": []
  },
  {
    "type": "broadcast",
    "dst": "172.17.255.255",
    "dev": "docker0",
    "table": "local",
    "protocol": "kernel",
    "scope": "link",
    "prefsrc": "172.17.0.1",
    "flags": [
      "linkdown"
    ]
  },
  
  {
    "dst": "default",
    "gateway": "fe80::b2f2:8ff:fe4c:9c41",
    "dev": "wlo1",
    "protocol": "ra",
    "metric": 600,
    "flags": [],
    "pref": "medium"
  },
  {
    "type": "local",
    "dst": "fdad:a22e:9f09:0:e096:7de1:c750:bddd",
    "dev": "wlo1",
    "table": "local",
    "protocol": "kernel",
    "metric": 0,
    "flags": [],
    "pref": "medium"
  },
  {
    "type": "local",
    "dst": "fdad:a22e:9f09:0:e155:9c13:9c44:307",
    "dev": "wlo1",
    "table": "local",
    "protocol": "kernel",
    "metric": 0,
    "flags": [],
    "pref": "medium"
  },
  {
    "type": "local",
    "dst": "fdad:a22e:9f09:0:f21d:ed26:bb49:dec6",
    "dev": "wlo1",
    "table": "local",
    "protocol": "kernel",
    "metric": 0,
    "flags": [],
    "pref": "medium"
  },
  {
    "type": "local",
    "dst": "fe80::5082:1eff:fed5:990a",
    "dev": "veth61d447b",
    "table": "local",
    "protocol": "kernel",
    "metric": 0,
    "flags": [],
    "pref": "medium"
  },
  {
    "type": "multicast",
    "dst": "ff00::/8",
    "dev": "veth61d447b",
    "table": "local",
    "protocol": "kernel",
    "metric": 256,
    "flags": [],
    "pref": "medium"
  },
  {
    "type": "multicast",
    "dst": "ff00::/8",
    "dev": "wlo1",
    "table": "local",
    "protocol": "kernel",
    "metric": 256,
    "flags": [],
    "pref": "medium"
  }
]
`

	l := &linuxRouteDetector{}
	routes, err := l.parseIpRouteJSON(jsonOutput)
	require.NoError(t, err)
	require.NotEmpty(t, routes)

	tests := []struct {
		name          string
		destination   string
		gateway       string
		interfaceName string
		expectedFlags []string
	}{
		{
			name:          "IPv4 default route",
			destination:   "0.0.0.0",
			gateway:       "192.168.178.1",
			interfaceName: "wlo1",
			expectedFlags: []string{},
		},
		{
			name:          "Docker network route with linkdown",
			destination:   "172.17.0.0/16",
			gateway:       "",
			interfaceName: "docker0",
			expectedFlags: []string{"linkdown"},
		},
		{
			name:          "Local network route",
			destination:   "192.168.178.0/24",
			gateway:       "",
			interfaceName: "wlo1",
			expectedFlags: []string{},
		},
		{
			name:          "Loopback network route",
			destination:   "127.0.0.0/8",
			gateway:       "",
			interfaceName: "lo",
			expectedFlags: []string{},
		},
		{
			name:          "Docker bridge local IP",
			destination:   "172.17.0.1",
			gateway:       "",
			interfaceName: "docker0",
			expectedFlags: []string{},
		},
		{
			name:          "Docker bridge broadcast with linkdown",
			destination:   "172.17.255.255",
			gateway:       "",
			interfaceName: "docker0",
			expectedFlags: []string{"linkdown"},
		},
		{
			name:          "IPv6 default route",
			destination:   "::",
			gateway:       "fe80::b2f2:8ff:fe4c:9c41",
			interfaceName: "wlo1",
			expectedFlags: []string{},
		},
		{
			name:          "IPv6 localhost",
			destination:   "fdad:a22e:9f09:0:e096:7de1:c750:bddd",
			gateway:       "",
			interfaceName: "wlo1",
			expectedFlags: []string{},
		},
		{
			name:          "IPv6 link-local address",
			destination:   "fe80::5082:1eff:fed5:990a",
			gateway:       "",
			interfaceName: "veth61d447b",
			expectedFlags: []string{},
		},
		{
			name:          "IPv6 multicast route on WLAN",
			destination:   "ff00::/8",
			gateway:       "",
			interfaceName: "wlo1",
			expectedFlags: []string{},
		},
	}

	routeMap := make(map[string]*Route, len(routes))
	for i := range routes {
		key := routes[i].Destination + "|" + routes[i].Gateway + "|" + routes[i].Interface
		routeMap[key] = &routes[i]
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key := tt.destination + "|" + tt.gateway + "|" + tt.interfaceName
			found, exists := routeMap[key]

			require.True(t, exists, "Route not found: %s", tt.name)
			assert.Equal(t, tt.expectedFlags, found.Flags, "Flags should match for %s", tt.name)
		})
	}
}

func Test_parseLinuxRoutesFromProc(t *testing.T) {
	// Test data from Alpine container /proc/net/route
	alpineProcOutput := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT                                                       
eth0	00000000	010011AC	0003	0	0	0	00000000	0	0	0                                                                               
eth0	000011AC	00000000	0001	0	0	0	0000FFFF	0	0	0                                                                               

`

	l := &linuxRouteDetector{}
	alpineRoutes, err := l.parseLinuxRoutesFromProc(alpineProcOutput)
	require.NoError(t, err)
	require.Len(t, alpineRoutes, 2, "Should parse 2 routes from /proc/net/route")

	// Test data from Debian machine /proc/net/route
	debianProcOutput := `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT                                                       
		wlo1	00000000	01B2A8C0	0003	0	0	600	00000000	0	0	0                                                                             
		docker0	000011AC	00000000	0001	0	0	0	0000FFFF	0	0	0                                                                            
		br-01ca4fc8136f	000012AC	00000000	0001	0	0	0	0000FFFF	0	0	0                                                                    
		br-573cc74a8612	000013AC	00000000	0001	0	0	0	0000FFFF	0	0	0                                                                    
		wlo1	00B2A8C0	00000000	0001	0	0	600	00FFFFFF	0	0	0                                                                             
		
		`
	debianRoutes, err := l.parseLinuxRoutesFromProc(debianProcOutput)
	require.NoError(t, err)
	require.Len(t, debianRoutes, 5, "Should parse 5 routes from /proc/net/route")

	// Build route map for easy lookup
	routes := append(alpineRoutes, debianRoutes...)
	routeMap := make(map[string]*Route, len(routes))
	for i := range routes {
		key := routes[i].Destination + "|" + routes[i].Gateway + "|" + routes[i].Interface
		routeMap[key] = &routes[i]
	}

	tests := []struct {
		name          string
		destination   string
		gateway       string
		interfaceName string
		expectedFlags []string
	}{
		// Alpine routes
		{
			name:          "Default route",
			destination:   "0.0.0.0/0",
			gateway:       "172.17.0.1",
			interfaceName: "eth0",
			expectedFlags: []string{"GATEWAY", "UP"},
		},
		{
			name:          "Network route",
			destination:   "172.17.0.0/16",
			gateway:       "",
			interfaceName: "eth0",
			expectedFlags: []string{"UP"},
		},
		// Debian routes
		{
			name:          "Default route",
			destination:   "0.0.0.0/0",
			gateway:       "192.168.178.1",
			interfaceName: "wlo1",
			expectedFlags: []string{"GATEWAY", "UP"},
		},
		{
			name:          "Docker network route",
			destination:   "172.17.0.0/16",
			gateway:       "",
			interfaceName: "docker0",
			expectedFlags: []string{"UP"},
		},
		{
			name:          "Bridge network route 1",
			destination:   "172.18.0.0/16",
			gateway:       "",
			interfaceName: "br-01ca4fc8136f",
			expectedFlags: []string{"UP"},
		},
		{
			name:          "Bridge network route 2",
			destination:   "172.19.0.0/16",
			gateway:       "",
			interfaceName: "br-573cc74a8612",
			expectedFlags: []string{"UP"},
		},
		{
			name:          "WLAN network route",
			destination:   "192.168.178.0/24",
			gateway:       "",
			interfaceName: "wlo1",
			expectedFlags: []string{"UP"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key := tt.destination + "|" + tt.gateway + "|" + tt.interfaceName
			found, exists := routeMap[key]

			require.True(t, exists, "Route not found: %s", key)
			assert.Equal(t, tt.destination, found.Destination, "Destination should match")
			assert.Equal(t, tt.gateway, found.Gateway, "Gateway should match")
			assert.Equal(t, tt.interfaceName, found.Interface, "Interface should match")
			assert.Equal(t, tt.expectedFlags, found.Flags, "Flags should match")
		})
	}
}

func Test_parseLinuxIPv6RoutesFromProc(t *testing.T) {
	// Test data from Alpine container /proc/net/ipv6_route (exact content from alpine-proc-test/proc_net_ipv6_route.txt)
	alpineIPv6ProcOutput := `00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001       lo
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo

`

	l := &linuxRouteDetector{}
	alpineRoutes, err := l.parseLinuxIPv6RoutesFromProc(alpineIPv6ProcOutput)
	require.NoError(t, err)
	// The test data has 3 lines. Two are the unreachable ::/0 the kernel installs
	// on a host with no IPv6 connectivity (flags 00200200 = RTF_NONEXTHOP|RTF_REJECT);
	// they discard traffic and must not be reported as default routes. Only the
	// ::1/128 localhost route is real.
	require.Len(t, alpineRoutes, 1, "the unreachable ::/0 entries must not be reported")

	// Test data from Debian machine /proc/net/ipv6_route
	debianIPv6ProcOutput := `2a02810a0983f3000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000258 00000005 00000000 00000001     wlo1
		2a02810a0983f3000000000000000000 40 00000000000000000000000000000000 00 fe80000000000000b2f208fffe4c9c41 0000025d 00000001 00000000 00000003     wlo1
		fdada22e9f0900000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000258 00000005 00000000 00000001     wlo1
		fdada22e9f0900000000000000000000 40 00000000000000000000000000000000 00 fe80000000000000b2f208fffe4c9c41 0000025d 00000001 00000000 00000003     wlo1
		fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000002 00000000 00000001 br-01ca4fc8136f
		fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001  docker0
		fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 br-573cc74a8612
		fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 veth13dad49
		fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 vethce143da
		fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 vethc4f5eec
		fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 veth303a5c2
		fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 veth61d447b
		fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000400 00000001 00000000 00000001     wlo1
		00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe80000000000000b2f208fffe4c9c41 00000258 00000005 00000000 00000003     wlo1
		00000000000000000000000000000001 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000007 00000000 80200001       lo
		2a02810a0983f3006b3fc2b8fe22ac4c 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000006 00000000 80200001     wlo1
		2a02810a0983f300718963222080e9b3 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000009 00000000 80200001     wlo1
		2a02810a0983f3007612ec991a8eb466 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001     wlo1
		2a02810a0983f3009a97890edc47d10f 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000009 00000000 80200001     wlo1
		2a02810a0983f3009fe5fb5d211b5a84 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000006 00000000 80200001     wlo1
		2a02810a0983f300ac768fd7cda1f9f7 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000006 00000000 80200001     wlo1
		2a02810a0983f300e2c6c7e7fbc89f7e 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000007 00000000 80200001     wlo1
		2a02810a0983f300ff5d3e49c4d23951 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000006 00000000 80200001     wlo1
		fdada22e9f09000001704bcd7b4cdb31 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000009 00000000 80200001     wlo1
		fdada22e9f0900000364bee02a4f76ba 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000006 00000000 80200001     wlo1
		fdada22e9f09000010b65ffa990c6461 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001     wlo1
		fdada22e9f090000814877e7326311b8 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000003 00000000 80200001     wlo1
		fdada22e9f09000093cf4ed11afabd41 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001     wlo1
		fdada22e9f090000e0249e5df638e5e5 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000007 00000000 80200001     wlo1
		fdada22e9f090000e1559c139c440307 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000006 00000000 80200001     wlo1
		fdada22e9f090000f21ded26bb49dec6 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000004 00000000 80200001     wlo1
		fe8000000000000000421ffffedac5e0 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001 br-573cc74a8612
		fe80000000000000004236fffe7d0ca5 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000009 00000000 80200001 br-01ca4fc8136f
		fe80000000000000004274fffe55e6ae 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001  docker0
		fe8000000000000020199cfffe4950a1 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001 vethc4f5eec
		fe8000000000000050821efffed5990a 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000002 00000000 80200001 veth61d447b
		fe80000000000000684381fffe739c89 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000003 00000000 80200001 veth13dad49
		fe80000000000000ac6128fffef4319a 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000003 00000000 80200001 vethce143da
		fe80000000000000d43ef5fffe24dc2c 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000003 00000000 80200001 veth303a5c2
		fe80000000000000e0e10af089716498 80 00000000000000000000000000000000 00 00000000000000000000000000000000 00000000 00000005 00000000 80200001     wlo1
		ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000005 00000000 00000001 br-01ca4fc8136f
		ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000005 00000000 00000001  docker0
		ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000005 00000000 00000001 br-573cc74a8612
		ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000005 00000000 00000001 veth13dad49
		ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000005 00000000 00000001 vethce143da
		ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000005 00000000 00000001 vethc4f5eec
		ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000005 00000000 00000001 veth303a5c2
		ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000005 00000000 00000001 veth61d447b
		ff000000000000000000000000000000 08 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000005 00000000 00000001     wlo1
		00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200       lo
		
		`

	debianRoutes, err := l.parseLinuxIPv6RoutesFromProc(debianIPv6ProcOutput)
	require.NoError(t, err)
	require.Greater(t, len(debianRoutes), 10, "Should parse many routes from /proc/net/ipv6_route (excluding multicast)")

	// This host carries both a real default route via wlo1 (flags 00000003) and
	// the unreachable one on lo (flags 00200200). Only the first is a route
	// traffic travels over, so network.routes.defaults must see exactly one.
	defaults := 0
	for _, r := range debianRoutes {
		if r.Destination == "::/0" {
			defaults++
			assert.Equal(t, "wlo1", r.Interface)
			assert.Equal(t, "fe80::b2f2:8ff:fe4c:9c41", r.Gateway)
		}
	}
	assert.Equal(t, 1, defaults, "the unreachable ::/0 on lo must not be counted as a default route")

	alpineRouteMap := make(map[string]*Route, len(alpineRoutes))
	for i := range alpineRoutes {
		key := alpineRoutes[i].Destination + "|" + alpineRoutes[i].Gateway + "|" + alpineRoutes[i].Interface
		alpineRouteMap[key] = &alpineRoutes[i]
	}

	debianRouteMap := make(map[string]*Route, len(debianRoutes))
	for i := range debianRoutes {
		key := debianRoutes[i].Destination + "|" + debianRoutes[i].Gateway + "|" + debianRoutes[i].Interface
		debianRouteMap[key] = &debianRoutes[i]
	}

	alpineTests := []struct {
		name          string
		destination   string
		gateway       string
		interfaceName string
		expectedFlags []string
	}{
		{
			name:          "IPv6 localhost route",
			destination:   "::1/128",
			gateway:       "::",
			interfaceName: "lo",
			expectedFlags: []string{"LOCAL", "NONEXTHOP", "UP"},
		},
	}

	for _, tt := range alpineTests {
		t.Run(tt.name, func(t *testing.T) {
			key := tt.destination + "|" + tt.gateway + "|" + tt.interfaceName
			found, exists := alpineRouteMap[key]

			require.True(t, exists, "Route not found: %s", key)
			assert.Equal(t, tt.destination, found.Destination, "Destination should match")
			assert.Equal(t, tt.gateway, found.Gateway, "Gateway should match")
			assert.Equal(t, tt.interfaceName, found.Interface, "Interface should match")
			assert.Equal(t, tt.expectedFlags, found.Flags, "Flags should match")
		})
	}

	debianTests := []struct {
		name          string
		destination   string
		gateway       string
		interfaceName string
		expectedFlags []string
	}{
		// lo interface
		{
			name:          "IPv6 localhost route on lo",
			destination:   "::1/128",
			gateway:       "::",
			interfaceName: "lo",
			expectedFlags: []string{"LOCAL", "NONEXTHOP", "UP"},
		},
		// wlo1 interface
		{
			name:          "IPv6 default route on wlo1",
			destination:   "::/0",
			gateway:       "fe80::b2f2:8ff:fe4c:9c41",
			interfaceName: "wlo1",
			expectedFlags: []string{"GATEWAY", "UP"},
		},
		{
			name:          "IPv6 link-local route on wlo1",
			destination:   "fe80::/64",
			gateway:       "::",
			interfaceName: "wlo1",
			expectedFlags: []string{"UP"},
		},
		{
			name:          "IPv6 network route 2a02:810a:983:f300::/64 on wlo1",
			destination:   "2a02:810a:983:f300::/64",
			gateway:       "::",
			interfaceName: "wlo1",
			expectedFlags: []string{"UP"},
		},
		{
			name:          "IPv6 ULA network route fdad:a22e:9f09::/64 on wlo1",
			destination:   "fdad:a22e:9f09::/64",
			gateway:       "::",
			interfaceName: "wlo1",
			expectedFlags: []string{"UP"},
		},
		{
			name:          "IPv6 host route on wlo1",
			destination:   "fe80::e0e1:af0:8971:6498/128",
			gateway:       "::",
			interfaceName: "wlo1",
			expectedFlags: []string{"LOCAL", "NONEXTHOP", "UP"},
		},
		// br-01ca4fc8136f interface
		{
			name:          "IPv6 link-local route on br-01ca4fc8136f",
			destination:   "fe80::/64",
			gateway:       "::",
			interfaceName: "br-01ca4fc8136f",
			expectedFlags: []string{"UP"},
		},
		{
			name:          "IPv6 host route on br-01ca4fc8136f",
			destination:   "fe80::42:36ff:fe7d:ca5/128",
			gateway:       "::",
			interfaceName: "br-01ca4fc8136f",
			expectedFlags: []string{"LOCAL", "NONEXTHOP", "UP"},
		},
		// docker0 interface
		{
			name:          "IPv6 link-local route on docker0",
			destination:   "fe80::/64",
			gateway:       "::",
			interfaceName: "docker0",
			expectedFlags: []string{"UP"},
		},
		{
			name:          "IPv6 host route on docker0",
			destination:   "fe80::42:74ff:fe55:e6ae/128",
			gateway:       "::",
			interfaceName: "docker0",
			expectedFlags: []string{"LOCAL", "NONEXTHOP", "UP"},
		},
		// br-573cc74a8612 interface
		{
			name:          "IPv6 link-local route on br-573cc74a8612",
			destination:   "fe80::/64",
			gateway:       "::",
			interfaceName: "br-573cc74a8612",
			expectedFlags: []string{"UP"},
		},
		{
			name:          "IPv6 host route on br-573cc74a8612",
			destination:   "fe80::42:1fff:feda:c5e0/128",
			gateway:       "::",
			interfaceName: "br-573cc74a8612",
			expectedFlags: []string{"LOCAL", "NONEXTHOP", "UP"},
		},
		// veth13dad49 interface
		{
			name:          "IPv6 link-local route on veth13dad49",
			destination:   "fe80::/64",
			gateway:       "::",
			interfaceName: "veth13dad49",
			expectedFlags: []string{"UP"},
		},
		{
			name:          "IPv6 host route on veth13dad49",
			destination:   "fe80::6843:81ff:fe73:9c89/128",
			gateway:       "::",
			interfaceName: "veth13dad49",
			expectedFlags: []string{"LOCAL", "NONEXTHOP", "UP"},
		},
		// vethce143da interface
		{
			name:          "IPv6 link-local route on vethce143da",
			destination:   "fe80::/64",
			gateway:       "::",
			interfaceName: "vethce143da",
			expectedFlags: []string{"UP"},
		},
		{
			name:          "IPv6 host route on vethce143da",
			destination:   "fe80::ac61:28ff:fef4:319a/128",
			gateway:       "::",
			interfaceName: "vethce143da",
			expectedFlags: []string{"LOCAL", "NONEXTHOP", "UP"},
		},
		// vethc4f5eec interface
		{
			name:          "IPv6 link-local route on vethc4f5eec",
			destination:   "fe80::/64",
			gateway:       "::",
			interfaceName: "vethc4f5eec",
			expectedFlags: []string{"UP"},
		},
		{
			name:          "IPv6 host route on vethc4f5eec",
			destination:   "fe80::2019:9cff:fe49:50a1/128",
			gateway:       "::",
			interfaceName: "vethc4f5eec",
			expectedFlags: []string{"LOCAL", "NONEXTHOP", "UP"},
		},
		// veth303a5c2 interface
		{
			name:          "IPv6 link-local route on veth303a5c2",
			destination:   "fe80::/64",
			gateway:       "::",
			interfaceName: "veth303a5c2",
			expectedFlags: []string{"UP"},
		},
		{
			name:          "IPv6 host route on veth303a5c2",
			destination:   "fe80::d43e:f5ff:fe24:dc2c/128",
			gateway:       "::",
			interfaceName: "veth303a5c2",
			expectedFlags: []string{"LOCAL", "NONEXTHOP", "UP"},
		},
		// veth61d447b interface
		{
			name:          "IPv6 link-local route on veth61d447b",
			destination:   "fe80::/64",
			gateway:       "::",
			interfaceName: "veth61d447b",
			expectedFlags: []string{"UP"},
		},
		{
			name:          "IPv6 host route on veth61d447b",
			destination:   "fe80::5082:1eff:fed5:990a/128",
			gateway:       "::",
			interfaceName: "veth61d447b",
			expectedFlags: []string{"LOCAL", "NONEXTHOP", "UP"},
		},
	}

	for _, tt := range debianTests {
		t.Run(tt.name, func(t *testing.T) {
			key := tt.destination + "|" + tt.gateway + "|" + tt.interfaceName
			found, exists := debianRouteMap[key]

			require.True(t, exists, "Route not found: %s", key)
			assert.Equal(t, tt.destination, found.Destination, "Destination should match")
			assert.Equal(t, tt.gateway, found.Gateway, "Gateway should match")
			assert.Equal(t, tt.interfaceName, found.Interface, "Interface should match")
			assert.Equal(t, tt.expectedFlags, found.Flags, "Flags should match")
		})
	}
}

func linuxRoutesFromMock(t *testing.T, path string) []Route {
	t.Helper()
	pf := &inventory.Platform{Name: "linux", Family: []string{"linux", "unix", "os"}}
	conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithPath(path))
	require.NoError(t, err)
	routes, err := (&linuxRouteDetector{conn: conn, platform: pf}).List()
	require.NoError(t, err)
	return routes
}

func findRoute(t *testing.T, routes []Route, destination, iface string, metric int64) Route {
	t.Helper()
	for _, r := range routes {
		if r.Destination == destination && r.Interface == iface && r.Metric == metric {
			return r
		}
	}
	require.Failf(t, "route not found", "%s dev %s metric %d", destination, iface, metric)
	return Route{}
}

// The routes come from the proc fs, and ip adds what the proc fs does not
// name. Every expected value below is what `ip -d -json route show table all`
// printed on the host for that route.
func TestLinuxRouteDetector_List_CentOSStream10(t *testing.T) {
	// Measured: CentOS Stream 10, iproute2 7.0.0, EC2, 2026-12-05.
	routes := linuxRoutesFromMock(t, "./testdata/linux_routes_centos-stream10.toml")
	// The proc fs list stays what it was: 2 IPv4 routes and 7 IPv6 ones once
	// the ff00::/8 and reject entries are left out.
	require.Len(t, routes, 9)

	def := findRoute(t, routes, "0.0.0.0/0", "ens5", 100)
	assert.Equal(t, "172.17.2.1", def.Gateway)
	assert.Equal(t, []string{"GATEWAY", "UP"}, def.Flags)
	assert.Equal(t, "main", def.Table)
	assert.Equal(t, "dhcp", def.Protocol)
	assert.Equal(t, "global", def.Scope)
	assert.Equal(t, "172.17.2.44", def.Source)
	assert.Equal(t, "unicast", def.Type)

	subnet := findRoute(t, routes, "172.17.2.0/24", "ens5", 100)
	assert.Equal(t, "kernel", subnet.Protocol)
	assert.Equal(t, "link", subnet.Scope)
	assert.Equal(t, "172.17.2.44", subnet.Source)
	assert.Equal(t, "unicast", subnet.Type)

	// The IPv6 proc fs names no table; ip does.
	ll := findRoute(t, routes, "fe80::/64", "ens5", 1024)
	assert.Equal(t, "::", ll.Gateway)
	assert.Equal(t, "main", ll.Table)
	assert.Equal(t, "kernel", ll.Protocol)
	assert.Equal(t, "unicast", ll.Type)
	// ip reports no preferred source for it.
	assert.Equal(t, "", ll.Source)

	lo := findRoute(t, routes, "::1/128", "lo", 0)
	assert.Equal(t, "local", lo.Table)
	assert.Equal(t, "local", lo.Type)
	assert.Equal(t, "kernel", lo.Protocol)
}

func TestLinuxRouteDetector_List_Ubuntu2610(t *testing.T) {
	// Measured: Ubuntu 26.10, iproute2 7.2.0, EC2, 2026-12-05.
	routes := linuxRoutesFromMock(t, "./testdata/linux_routes_ubuntu2610.toml")
	require.Len(t, routes, 11)

	def := findRoute(t, routes, "0.0.0.0/0", "ens5", 100)
	assert.Equal(t, "dhcp", def.Protocol)
	assert.Equal(t, "global", def.Scope)
	assert.Equal(t, "172.17.2.184", def.Source)
	assert.Equal(t, "unicast", def.Type)

	// ip names host routes by their bare address; the proc fs writes /32.
	host := findRoute(t, routes, "172.17.0.2/32", "ens5", 100)
	assert.Equal(t, "172.17.2.1", host.Gateway)
	assert.Equal(t, "dhcp", host.Protocol)
	assert.Equal(t, "global", host.Scope)

	gw := findRoute(t, routes, "172.17.2.1/32", "ens5", 100)
	assert.Equal(t, "dhcp", gw.Protocol)
	assert.Equal(t, "link", gw.Scope)

	subnet := findRoute(t, routes, "172.17.2.0/24", "ens5", 100)
	assert.Equal(t, "kernel", subnet.Protocol)
	assert.Equal(t, "link", subnet.Scope)

	local := findRoute(t, routes, "fe80::4ff:c0ff:fed5:c05d/128", "ens5", 0)
	assert.Equal(t, "local", local.Table)
	assert.Equal(t, "local", local.Type)
}

// iproute2 4.11 has no JSON output for routes, so only the proc fs answers
// and the details it cannot know stay empty, which the resource turns into
// null.
func TestLinuxRouteDetector_List_CentOS7ProcOnly(t *testing.T) {
	// Measured: CentOS Linux 7, iproute2 4.11, EC2, 2026-12-05, non-root.
	routes := linuxRoutesFromMock(t, "./testdata/linux_routes_centos7.toml")
	require.Len(t, routes, 9)

	def := findRoute(t, routes, "0.0.0.0/0", "eth0", 0)
	assert.Equal(t, "172.17.2.1", def.Gateway)
	assert.Equal(t, "main", def.Table)
	assert.Equal(t, "", def.Protocol)
	assert.Equal(t, "", def.Scope)
	assert.Equal(t, "", def.Source)
	assert.Equal(t, "", def.Type)

	ll := findRoute(t, routes, "fe80::/64", "eth0", 256)
	assert.Equal(t, "", ll.Table)
	assert.Equal(t, "", ll.Protocol)
}

func TestAddIPRouteDetails(t *testing.T) {
	t.Run("same prefix in two tables leaves the differing fields empty", func(t *testing.T) {
		// Synthetic: no target showed this; the IPv6 proc fs lists every
		// table without naming it, so one entry can match two ip routes.
		routes := []Route{{Destination: "2001:db8::/64", Gateway: "::", Interface: "eth1", Metric: 256}}
		ipRoutes := []Route{
			{Destination: "2001:db8::/64", Interface: "eth1", Metric: 256, Table: "main", Protocol: "kernel", Type: "unicast"},
			{Destination: "2001:db8::/64", Interface: "eth1", Metric: 256, Table: "1005", Protocol: "static", Type: "unicast"},
		}
		addIPRouteDetails(routes, ipRoutes)
		assert.Equal(t, "", routes[0].Table)
		assert.Equal(t, "", routes[0].Protocol)
		assert.Equal(t, "unicast", routes[0].Type)
	})

	t.Run("an IPv4 route only takes details from its own table", func(t *testing.T) {
		// Synthetic: the same prefix in main and in a VRF table.
		routes := []Route{{Destination: "0.0.0.0/0", Gateway: "192.0.2.1", Interface: "eth0", Metric: 0, Table: "main"}}
		ipRoutes := []Route{
			{Destination: "0.0.0.0", Gateway: "192.0.2.1", Interface: "eth0", Table: "1005", Protocol: "bgp"},
			{Destination: "0.0.0.0", Gateway: "192.0.2.1", Interface: "eth0", Table: "main", Protocol: "static"},
		}
		addIPRouteDetails(routes, ipRoutes)
		assert.Equal(t, "static", routes[0].Protocol)
	})

	t.Run("no matching ip route leaves the route as it is", func(t *testing.T) {
		// Synthetic: a route that appeared between the two reads.
		routes := []Route{{Destination: "10.0.0.0/8", Interface: "eth0", Table: "main"}}
		addIPRouteDetails(routes, []Route{{Destination: "10.0.0.0/8", Interface: "eth1", Table: "main", Protocol: "kernel"}})
		assert.Equal(t, "", routes[0].Protocol)
	})
}

// /proc/net/route prints the first path of a multipath route only.
func TestLinuxRouteDetector_List_Multipath(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/linux_routes_ecmp.toml"))
	require.NoError(t, err)
	l := &linuxRouteDetector{conn: conn}
	routes, err := l.List()
	require.NoError(t, err)

	defaults := []string{}
	for _, r := range routes {
		if r.IsDefaultRoute() {
			defaults = append(defaults, r.Destination+" "+r.Gateway+" "+r.Interface+" "+r.Protocol+" "+strings.Join(r.Flags, ","))
		}
	}
	assert.Equal(t, []string{
		"0.0.0.0/0 10.70.0.1 eth0 static GATEWAY,UP",
		"::/0 2001:db8:70::1 eth0 boot GATEWAY,UP",
		"::/0 2001:db8:71::1 eth1 boot GATEWAY,UP",
		"0.0.0.0/0 10.71.0.1 eth1 static GATEWAY,UP",
	}, defaults)
}

// Measured: Debian 13.8 (iproute2 6.15.0, kernel 6.12.123), 2026-12-31, a
// network namespace with `ip route add default src 10.5.0.5 via inet6 fd05::1`.
func TestIPv4RouteThroughIPv6Gateway(t *testing.T) {
	l := &linuxRouteDetector{}
	ipRoutes, err := l.parseIpRouteJSON(`[{"type":"unicast","dst":"default","via":{"family":"inet6","host":"fd05::1"},"dev":"eth0","table":"main","protocol":"boot","scope":"global","prefsrc":"10.5.0.5","flags":[]}]`)
	require.NoError(t, err)
	require.Len(t, ipRoutes, 1)
	assert.Equal(t, "fd05::1", ipRoutes[0].Gateway)

	// The proc fs has no gateway for it
	routes := []Route{{Destination: "0.0.0.0/0", Interface: "eth0", Table: "main"}}
	addIPRouteDetails(routes, ipRoutes)
	assert.Equal(t, "fd05::1", routes[0].Gateway)
	assert.Equal(t, "10.5.0.5", routes[0].Source)
}

// Measured: Debian 13.8 (kernel 6.12.123), 2026-12-31.
func TestParseLinuxRoutesFromProcDefaults(t *testing.T) {
	l := &linuxRouteDetector{}

	t.Run("the half routes of a VPN client are not default routes", func(t *testing.T) {
		routes, err := l.parseLinuxRoutesFromProc(`Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
tun0	00000000	0500080A	0003	0	0	0	00000080	0	0	0
ppp9	00000000	00000000	0001	0	0	0	00000000	0	0	0
tun0	00000080	0500080A	0003	0	0	0	00000080	0	0	0
`)
		require.NoError(t, err)
		require.Len(t, routes, 3)
		assert.Equal(t, "0.0.0.0/1", routes[0].Destination)
		assert.False(t, routes[0].IsDefaultRoute())
		assert.True(t, routes[1].IsDefaultRoute())
		assert.Equal(t, "128.0.0.0/1", routes[2].Destination)
	})

	t.Run("a host without IPv4 routes prints the header only", func(t *testing.T) {
		routes, err := l.parseLinuxRoutesFromProc("Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT\n")
		require.NoError(t, err)
		assert.Empty(t, routes)
	})
}

// iproute2 on RHEL 6 has no JSON output and leaves out usual values. A route
// says more in its text than in the proc fs, which has no multipath either.
func TestLinuxRouteDetector_List_CentOS6Text(t *testing.T) {
	routes := linuxRoutesFromMock(t, "./testdata/linux_routes_centos6.toml")

	subnet := findRoute(t, routes, "10.0.2.0/24", "eth0", 0)
	assert.Equal(t, "kernel", subnet.Protocol)
	assert.Equal(t, "link", subnet.Scope)
	assert.Equal(t, "10.0.2.15", subnet.Source)
	assert.Equal(t, "unicast", subnet.Type)

	def := findRoute(t, routes, "0.0.0.0/0", "eth0", 0)
	assert.Equal(t, "10.0.2.2", def.Gateway)
	assert.Equal(t, "global", def.Scope)
	assert.Equal(t, "", def.Source, "the source of the default route in table 100 is not this one's")

	paths := []string{}
	for _, r := range routes {
		assert.NotEqual(t, "10.98.0.0/16", r.Destination, "blackhole route")
		if r.Destination == "203.0.114.0/24" {
			paths = append(paths, r.Gateway+" "+r.Interface)
		}
	}
	assert.Equal(t, []string{"192.0.2.1 bond0", "10.0.2.2 eth0"}, paths)
}

func TestParseIPRouteText(t *testing.T) {
	l := &linuxRouteDetector{}

	// Measured: CentOS 6.10, 2026-12-31.
	routes := l.convertIPRoutes(parseIPRouteText(`fec0::/64 dev eth0  proto kernel  metric 256  expires 86325sec mtu 1500
default via 2001:db8:1::1 dev bond0  metric 900  mtu 1500
unreachable default dev lo  table unspec  proto kernel  metric -1  error -101 hoplimit 255
local 2001:db8:1::10 via :: dev lo  table local  proto none  metric 0  mtu 65536
`, true))
	assert.Equal(t, []Route{
		{Destination: "fec0::/64", Interface: "eth0", Table: "main", Protocol: "kernel", Scope: "global", Metric: 256, Type: "unicast"},
		{Destination: "::", Gateway: "2001:db8:1::1", Interface: "bond0", Table: "main", Protocol: "boot", Scope: "global", Metric: 900, Type: "unicast"},
		{Destination: "2001:db8:1::10", Gateway: "::", Interface: "lo", Table: "local", Protocol: "none", Scope: "global", Type: "local"},
	}, routes)

	// Synthetic: an IPv4 route through an IPv6 router as text; the measured
	// one was read as JSON. A cut off line must not panic.
	routes = l.convertIPRoutes(parseIPRouteText("default via inet6 fd05::1 dev eth0 src 10.5.0.5\nnexthop\nunicast\n10.0.0.0/8 dev", false))
	require.NotEmpty(t, routes)
	assert.Equal(t, "fd05::1", routes[0].Gateway)
	assert.Equal(t, "10.5.0.5", routes[0].Source)
}
