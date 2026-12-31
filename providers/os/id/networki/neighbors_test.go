// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package networki

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func TestNormalizeMAC(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"00:11:22:33:44:55", "00:11:22:33:44:55"},
		{"AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:ff"}, // windows dashes
		{"a:b:c:d:e:f", "0a:0b:0c:0d:0e:0f"},       // macOS unpadded octets
		{"(incomplete)", ""},                       // macOS incomplete entry
		{"00:00:00:00:00:00", ""},                  // all-zero
		{"2:0:0:0:0:0", "02:00:00:00:00:00"},       // macOS 27 placeholder as ndp prints it
		{"", ""},                                   // empty
	}
	for _, tt := range tests {
		require.Equal(t, tt.want, normalizeMAC(tt.in), "normalizeMAC(%q)", tt.in)
	}
}

func TestParseIPNeighJSON(t *testing.T) {
	out := `[
		{"dst":"192.168.1.1","dev":"eth0","lladdr":"00:11:22:33:44:55","state":["REACHABLE"]},
		{"dst":"192.168.1.50","dev":"eth0","lladdr":"aa:bb:cc:dd:ee:ff","state":["STALE"]},
		{"dst":"192.168.1.99","dev":"eth0","state":["FAILED"]},
		{"dst":"fe80::1","dev":"eth0","lladdr":"00:11:22:33:44:66","state":["REACHABLE"]}
	]`
	got, err := parseIPNeighJSON(out)
	require.NoError(t, err)
	require.Len(t, got, 4)

	require.Equal(t, Neighbor{IP: "192.168.1.1", MAC: "00:11:22:33:44:55", Interface: "eth0", State: "reachable"}, got[0])
	require.Equal(t, "stale", got[1].State)
	// FAILED entry has no link-layer address.
	require.Equal(t, Neighbor{IP: "192.168.1.99", MAC: "", Interface: "eth0", State: "failed"}, got[2])
	require.Equal(t, "fe80::1", got[3].IP)
}

func TestParseProcNetArp(t *testing.T) {
	content := "IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.168.1.1      0x1         0x2         00:11:22:33:44:55     *        eth0\n" +
		"192.168.1.99     0x1         0x0         00:00:00:00:00:00     *        eth0\n"
	got := parseProcNetArp(content)
	require.Len(t, got, 2)
	require.Equal(t, Neighbor{IP: "192.168.1.1", MAC: "00:11:22:33:44:55", Interface: "eth0", State: "reachable"}, got[0])
	// Flags 0x0 → incomplete, all-zero MAC normalizes to empty.
	require.Equal(t, Neighbor{IP: "192.168.1.99", MAC: "", Interface: "eth0", State: "incomplete"}, got[1])
}

func TestParseArpAn(t *testing.T) {
	out := "? (192.168.1.1) at 0:11:22:33:44:55 on en0 ifscope [ethernet]\n" +
		"? (192.168.1.5) at (incomplete) on en0 ifscope [ethernet]\n" +
		"foo.local (10.0.0.2) at a:b:c:d:e:f on en1 [ethernet]\n" +
		"? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]\n"
	got := parseArpAn(out)
	require.Len(t, got, 4)
	require.Equal(t, Neighbor{IP: "192.168.1.1", MAC: "00:11:22:33:44:55", Interface: "en0", State: "reachable"}, got[0])
	require.Equal(t, Neighbor{IP: "192.168.1.5", MAC: "", Interface: "en0", State: "incomplete"}, got[1])
	require.Equal(t, Neighbor{IP: "10.0.0.2", MAC: "0a:0b:0c:0d:0e:0f", Interface: "en1", State: "reachable"}, got[2])
	// `permanent` (static) entries must not be flattened to "reachable".
	require.Equal(t, Neighbor{IP: "224.0.0.251", MAC: "01:00:5e:00:00:fb", Interface: "en0", State: "permanent"}, got[3])
}

func TestParseNdpAn(t *testing.T) {
	out := "Neighbor                             Linklayer Address  Netif Expire    St Flgs Prbs\n" +
		"fe80::1%en0                          d4:24:dd:d0:b9:5e   en0 permanent  R  R\n" +
		"2001:db8::5                          aa:bb:cc:dd:ee:ff   en0 23h59m58s  S\n" +
		"fe80::abc%en0                        (incomplete)        en0 expired    I\n"
	got := parseNdpAn(out)
	require.Len(t, got, 3)
	// %zone stripped; permanent (Expire col) wins over the St code.
	require.Equal(t, Neighbor{IP: "fe80::1", MAC: "d4:24:dd:d0:b9:5e", Interface: "en0", State: "permanent"}, got[0])
	require.Equal(t, Neighbor{IP: "2001:db8::5", MAC: "aa:bb:cc:dd:ee:ff", Interface: "en0", State: "stale"}, got[1])
	require.Equal(t, Neighbor{IP: "fe80::abc", MAC: "", Interface: "en0", State: "incomplete"}, got[2])
}

func TestParseWindowsNeighbors(t *testing.T) {
	// Array result.
	out := `[
		{"Ip":"192.168.1.1","Mac":"00-11-22-33-44-55","Interface":"Ethernet","State":"Reachable"},
		{"Ip":"192.168.1.2","Mac":"AA-BB-CC-DD-EE-FF","Interface":"Ethernet","State":"Stale"}
	]`
	got, err := parseWindowsNeighbors(out)
	require.NoError(t, err)
	require.Len(t, got, 2)
	require.Equal(t, Neighbor{IP: "192.168.1.1", MAC: "00:11:22:33:44:55", Interface: "Ethernet", State: "reachable"}, got[0])
	require.Equal(t, Neighbor{IP: "192.168.1.2", MAC: "aa:bb:cc:dd:ee:ff", Interface: "Ethernet", State: "stale"}, got[1])

	// PowerShell emits a bare object for a single result.
	single, err := parseWindowsNeighbors(`{"Ip":"10.0.0.1","Mac":"00-11-22-33-44-55","Interface":"Ethernet 2","State":"Permanent"}`)
	require.NoError(t, err)
	require.Len(t, single, 1)
	require.Equal(t, "permanent", single[0].State)

	// Empty output.
	empty, err := parseWindowsNeighbors("")
	require.NoError(t, err)
	require.Empty(t, empty)
}

// Measured: macOS 27.2 VM, `ndp -an` run by mql as a regular user, 2026-12-05.
// `arp -an` printed nothing in the same scan; both exited 0.
const ndpRedacted = `Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs
fd21:3187:d082:e052:1486:7bdd:97ae:aa32 2:0:0:0:0:0          en0 permanent R      
fe80::1%lo0                             (incomplete)         lo0 permanent R      
fe80::143b:7df1:e6ce:9628%en0           2:0:0:0:0:0          en0 permanent R      
fe80::4af3:43d6:a5ca:1d31%utun0         (incomplete)       utun0 permanent R      
`

// Measured: the same VM as root, 2026-12-05.
const (
	arpRoot = `? (192.168.64.1) at 86:2f:57:d2:12:64 on en0 ifscope [ethernet]
? (192.168.64.255) at ff:ff:ff:ff:ff:ff on en0 ifscope [ethernet]
? (224.0.0.251) at 1:0:5e:0:0:fb on en0 ifscope permanent [ethernet]
`
	ndpRoot = `Neighbor                                Linklayer Address  Netif Expire    St Flgs Prbs
fd21:3187:d082:e052:1486:7bdd:97ae:aa32 12:f:f3:92:83:40     en0 permanent R      
fe80::1%lo0                             (incomplete)         lo0 permanent R      
fe80::842f:57ff:fed2:1264%en0           86:2f:57:d2:12:64    en0 23h59m41s S  R   
`
)

func TestDetectUnixNeighbors(t *testing.T) {
	t.Run("redacted ndp", func(t *testing.T) {
		n := darwinNeti(t, map[string]*mock.Command{
			"arp -an":  {Stdout: ""},
			"ndp -an":  {Stdout: ndpRedacted},
			"ifconfig": {Stdout: ifconfigEn0Redacted},
		})
		got, err := n.detectUnixNeighbors()
		require.ErrorIs(t, err, ErrLinkLayerRedacted)
		require.Nil(t, got)
	})

	// Synthetic: a host with no IPv6 neighbors, so only ifconfig shows the
	// placeholder; no target showed this.
	t.Run("empty tables, redacted ifconfig", func(t *testing.T) {
		n := darwinNeti(t, map[string]*mock.Command{
			"arp -an":  {Stdout: ""},
			"ndp -an":  {Stdout: "Neighbor Linklayer Address Netif Expire St Flgs Prbs\n"},
			"ifconfig": {Stdout: ifconfigEn0Redacted},
		})
		_, err := n.detectUnixNeighbors()
		require.ErrorIs(t, err, ErrLinkLayerRedacted)
	})

	// Synthetic: a disconnected host with nothing in its tables is an honest
	// empty answer; no target showed this.
	t.Run("empty tables, real ifconfig", func(t *testing.T) {
		n := darwinNeti(t, map[string]*mock.Command{
			"arp -an":  {Stdout: ""},
			"ndp -an":  {Stdout: ""},
			"ifconfig": {Stdout: ifconfigEn0Root},
		})
		got, err := n.detectUnixNeighbors()
		require.NoError(t, err)
		require.Empty(t, got)
	})

	t.Run("root", func(t *testing.T) {
		n := darwinNeti(t, map[string]*mock.Command{
			"arp -an": {Stdout: arpRoot},
			"ndp -an": {Stdout: ndpRoot},
		})
		got, err := n.detectUnixNeighbors()
		require.NoError(t, err)
		require.Len(t, got, 6)
		require.Equal(t, Neighbor{IP: "192.168.64.1", MAC: "86:2f:57:d2:12:64", Interface: "en0", State: "reachable"}, got[0])
		require.Equal(t, Neighbor{IP: "fd21:3187:d082:e052:1486:7bdd:97ae:aa32", MAC: "12:0f:f3:92:83:40", Interface: "en0", State: "permanent"}, got[3])
	})
}

func TestIfconfigHasRedactedMAC(t *testing.T) {
	require.True(t, ifconfigHasRedactedMAC(ifconfigEn0Redacted))
	require.False(t, ifconfigHasRedactedMAC(ifconfigEn0Root))
	// Synthetic: interfaces without a hardware address; no target showed this.
	require.False(t, ifconfigHasRedactedMAC("lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n"))
}

func TestParseIPNeighText(t *testing.T) {
	// Measured: Ubuntu 16.04 (iproute2 4.3), 2026-12-31.
	got := parseIPNeighText(`192.0.2.20 dev bond0  FAILED
10.0.2.3 dev ens3 lladdr 52:55:0a:00:02:03 DELAY
10.0.2.2 dev ens3 lladdr 52:55:0a:00:02:02 REACHABLE
2001:db8:1::1 dev bond0  FAILED
fe80::2 dev ens3 lladdr 52:56:00:00:00:02 router REACHABLE
`)
	assert.Equal(t, []Neighbor{
		{IP: "192.0.2.20", Interface: "bond0", State: "failed"},
		{IP: "10.0.2.3", MAC: "52:55:0a:00:02:03", Interface: "ens3", State: "delay"},
		{IP: "10.0.2.2", MAC: "52:55:0a:00:02:02", Interface: "ens3", State: "reachable"},
		{IP: "2001:db8:1::1", Interface: "bond0", State: "failed"},
		{IP: "fe80::2", MAC: "52:56:00:00:00:02", Interface: "ens3", State: "reachable"},
	}, got)

	// Synthetic: an error message instead of neighbors; no target showed this.
	assert.Empty(t, parseIPNeighText("Object \"neigh\" is unknown, try \"ip help\"."))
}

// Measured: Debian 8.11 (iproute2 3.16), 2026-12-31. It has no -j.
func TestDetectLinuxNeighborsWithoutJSON(t *testing.T) {
	n := darwinNeti(t, map[string]*mock.Command{
		"ip -j neigh show": {Stderr: "Option \"-j\" is unknown, try \"ip -help\".\n", ExitStatus: 255},
		"ip neigh show":    {Stdout: "fe80::2 dev eth0 lladdr 52:56:00:00:00:02 router DELAY\n192.0.2.20 dev bond0  FAILED\n"},
	})

	_, err := n.runLinuxIP("-j neigh show")
	assert.ErrorContains(t, err, "exit status 255")

	got, err := n.detectLinuxNeighbors()
	require.NoError(t, err)
	assert.Equal(t, []Neighbor{
		{IP: "fe80::2", MAC: "52:56:00:00:00:02", Interface: "eth0", State: "delay"},
		{IP: "192.0.2.20", Interface: "bond0", State: "failed"},
	}, got)
}
