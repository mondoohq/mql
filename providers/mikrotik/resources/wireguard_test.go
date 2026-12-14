// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestWireguardInterfaceArgs(t *testing.T) {
	// Measured: RouterOS 7.24.7 CHR, 2026-12-09; public keys match
	// `/interface wireguard print detail`.
	rows := liveRows(t, "interface-wireguard.json")
	require.Len(t, rows, 2)

	wg0 := wireguardInterfaceArgs(rows[0])
	assert.Equal(t, "mikrotik.interface.wireguard/wg0", wg0["__id"].Value)
	assert.Equal(t, "wg0", wg0["name"].Value)
	assert.Equal(t, int64(51820), wg0["listenPort"].Value)
	assert.Equal(t, "soRT9VmxlMg5D3MM0VfISJ5bYy9+Ge/d18sd4GNYpyY=", wg0["publicKey"].Value)
	assert.Equal(t, int64(1420), wg0["mtu"].Value)
	assert.Equal(t, true, wg0["running"].Value)
	assert.Equal(t, false, wg0["disabled"].Value)
	assert.Equal(t, "site-vpn", wg0["comment"].Value)

	wg1 := wireguardInterfaceArgs(rows[1])
	assert.Equal(t, true, wg1["disabled"].Value)
	assert.Equal(t, false, wg1["running"].Value)
	assert.Equal(t, "", wg1["comment"].Value)

	// The private key is in the row but never in the args.
	for _, args := range []map[string]*llx.RawData{wg0, wg1} {
		for k, v := range args {
			assert.NotEqual(t, "REDACTED", v.Value, "field %s carries the private key", k)
		}
	}
}

func TestWireguardPeerArgs(t *testing.T) {
	// Measured: RouterOS 7.24.7 CHR, 2026-12-09. peer1 has a preshared key and
	// an endpoint, peer2 neither, peer3 is disabled, and roadwarrior was added
	// with private-key=auto so the device holds its private key.
	rows := liveRows(t, "interface-wireguard-peers.json")
	require.Len(t, rows, 4)

	peer1 := wireguardPeerArgs(rows[0])
	assert.Equal(t, "mikrotik.interface.wireguard.peer/*1", peer1["__id"].Value)
	assert.Equal(t, "peer1", peer1["name"].Value)
	assert.Equal(t, "AmcTT7kf5TBmDeHpORcOBU/qozoMnlBMQ4QzGMI2p0Y=", peer1["publicKey"].Value)
	assert.Equal(t, true, peer1["hasPresharedKey"].Value)
	assert.Equal(t, false, peer1["hasPrivateKey"].Value)
	assert.Equal(t, "203.0.113.10", peer1["endpointAddress"].Value)
	assert.Equal(t, int64(51820), peer1["endpointPort"].Value)
	assert.Equal(t, []any{"10.10.0.2/32", "192.168.50.0/24"}, peer1["allowedAddress"].Value)
	assert.Equal(t, "25s", peer1["persistentKeepalive"].Value)
	assert.Equal(t, false, peer1["disabled"].Value)
	assert.Equal(t, false, peer1["dynamic"].Value)
	assert.Equal(t, "branch", peer1["comment"].Value)

	// No keepalive configured: RouterOS omits the attribute.
	peer2 := wireguardPeerArgs(rows[1])
	assert.Equal(t, false, peer2["hasPresharedKey"].Value)
	assert.Nil(t, peer2["persistentKeepalive"].Value)
	assert.Equal(t, "", peer2["endpointAddress"].Value)
	assert.Equal(t, int64(0), peer2["endpointPort"].Value)

	peer3 := wireguardPeerArgs(rows[2])
	assert.Equal(t, true, peer3["disabled"].Value)
	assert.Equal(t, []any{"0.0.0.0/0"}, peer3["allowedAddress"].Value)

	roadwarrior := wireguardPeerArgs(rows[3])
	assert.Equal(t, true, roadwarrior["hasPrivateKey"].Value)
	assert.Equal(t, false, roadwarrior["hasPresharedKey"].Value)

	for _, args := range []map[string]*llx.RawData{peer1, roadwarrior} {
		for k, v := range args {
			assert.NotEqual(t, "REDACTED", v.Value, "field %s carries a secret key", k)
		}
	}
}

func TestWireguardPeerArgsOlderRelease(t *testing.T) {
	// Synthetic: RouterOS releases before peer names and client configuration
	// generation report neither name nor private-key; no target showed this.
	args := wireguardPeerArgs(map[string]string{
		"interface":     "wg0",
		"public-key":    "AmcTT7kf5TBmDeHpORcOBU/qozoMnlBMQ4QzGMI2p0Y=",
		"preshared-key": "",
	})
	assert.Nil(t, args["name"].Value)
	assert.Nil(t, args["hasPrivateKey"].Value)
	assert.Equal(t, false, args["hasPresharedKey"].Value)
	assert.Equal(t, "mikrotik.interface.wireguard.peer/wg0/AmcTT7kf5TBmDeHpORcOBU/qozoMnlBMQ4QzGMI2p0Y=", args["__id"].Value)
}

func TestWireguardPeerRows(t *testing.T) {
	// Measured: RouterOS 7.24.7 CHR, 2026-12-09.
	rows := liveRows(t, "interface-wireguard-peers.json")
	wg0 := wireguardPeerRows(rows, "wg0")
	require.Len(t, wg0, 3)
	assert.Equal(t, "peer1", wg0[0]["name"])
	assert.Equal(t, "roadwarrior", wg0[2]["name"])
	assert.Len(t, wireguardPeerRows(rows, "wg1"), 1)
	assert.Empty(t, wireguardPeerRows(rows, "wg9"))
}
