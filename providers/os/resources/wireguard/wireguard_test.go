// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package wireguard

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Measured: Debian 13, wireguard-tools v1.0.20210914, kernel WireGuard,
// 2026-12-09. wg0 was set up from debian13Config below; this is what
// `WG_HIDE_KEYS=always wg show all` printed, except that the interface's
// public key is the one derived from the replacement private key in
// debian13Config.
const debian13Show = `interface: wg0
  public key: EyxEK+AQ+9V+cmAzKKp25x/MwVA6riGTJ9FNnJmT9HI=
  private key: (hidden)
  listening port: 51820

peer: 6IMPfnlBF4cNR23zF9UAIUrCUIwK5jGX3Qa+zCEIEFw=
  preshared key: (hidden)
  endpoint: 192.0.2.10:51820
  allowed ips: 10.9.0.2/32, fd00::2/128

peer: 6bwxvwUFDO80qiP+1SDA/6BxEBMN7X2zoF5+89/W/2U=
  allowed ips: 10.9.0.3/32, 10.10.0.0/16

peer: ZiGiqDHBIa4zwR28GtsZZ1uNvIRyUVbKDbxT1gKFFG4=
  allowed ips: 10.9.0.4/32
`

// Measured: the /etc/wireguard/wg0.conf of the same host, with the private
// key and the first preshared key replaced by repeated-byte values. The
// interface public key for that private key was derived with
// `openssl pkey -pubout`. The third peer's preshared key is 32 zero bytes,
// which wg reports as no preshared key.
const debian13Config = `[Interface]
PrivateKey = QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=
ListenPort = 51820
Address = 10.9.0.1/24  # tunnel address

[Peer]
# laptop, with a preshared key
PublicKey = 6IMPfnlBF4cNR23zF9UAIUrCUIwK5jGX3Qa+zCEIEFw=
PresharedKey = BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=
Endpoint = 192.0.2.10:51820
AllowedIPs = 10.9.0.2/32, fd00::2/128

[Peer]
PublicKey = 6bwxvwUFDO80qiP+1SDA/6BxEBMN7X2zoF5+89/W/2U=
AllowedIPs = 10.9.0.3/32
AllowedIPs = 10.10.0.0/16

[Peer]
PublicKey = ZiGiqDHBIa4zwR28GtsZZ1uNvIRyUVbKDbxT1gKFFG4=
PresharedKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
AllowedIPs = 10.9.0.4/32
`

// The running interface and its configuration file describe the same tunnel.
var debian13Want = Interface{
	Name:       "wg0",
	PublicKey:  "EyxEK+AQ+9V+cmAzKKp25x/MwVA6riGTJ9FNnJmT9HI=",
	ListenPort: 51820,
	Peers: []Peer{
		{PublicKey: "6IMPfnlBF4cNR23zF9UAIUrCUIwK5jGX3Qa+zCEIEFw=", HasPresharedKey: true, Endpoint: "192.0.2.10:51820", AllowedIPs: []string{"10.9.0.2/32", "fd00::2/128"}},
		{PublicKey: "6bwxvwUFDO80qiP+1SDA/6BxEBMN7X2zoF5+89/W/2U=", AllowedIPs: []string{"10.9.0.3/32", "10.10.0.0/16"}},
		{PublicKey: "ZiGiqDHBIa4zwR28GtsZZ1uNvIRyUVbKDbxT1gKFFG4=", AllowedIPs: []string{"10.9.0.4/32"}},
	},
}

func TestParseShow(t *testing.T) {
	ifaces, err := ParseShow(debian13Show)
	require.NoError(t, err)
	require.Len(t, ifaces, 1)
	assert.Equal(t, debian13Want, ifaces[0])

	// Measured: the same host with no WireGuard interface printed nothing.
	ifaces, err = ParseShow("")
	require.NoError(t, err)
	assert.Empty(t, ifaces)

	// Synthetic: colors as wg prints them to a terminal, an interface with
	// no listening port, an IPv6 endpoint and a peer without allowed IPs;
	// no target showed this.
	colored := "\x1b[0m\x1b[32m\x1b[1minterface\x1b[0m: \x1b[32mwg1\x1b[0m\n" +
		"  \x1b[1mpublic key\x1b[0m: abc=\n\n" +
		"\x1b[33m\x1b[1mpeer\x1b[0m: \x1b[33mdef=\x1b[0m\n" +
		"  \x1b[1mendpoint\x1b[0m: [2001:db8::1]:51820\n" +
		"  \x1b[1mallowed ips\x1b[0m: (none)\n"
	ifaces, err = ParseShow(colored)
	require.NoError(t, err)
	assert.Equal(t, []Interface{{Name: "wg1", PublicKey: "abc=", Peers: []Peer{{PublicKey: "def=", Endpoint: "[2001:db8::1]:51820", AllowedIPs: []string{}}}}}, ifaces)

	// Synthetic: output that is not wg's.
	_, err = ParseShow("peer: abc=\n")
	assert.Error(t, err)
	_, err = ParseShow("interface: wg0\n  listening port: many\n")
	assert.Error(t, err)
}

func TestParseConfig(t *testing.T) {
	iface, err := ParseConfig("wg0", debian13Config)
	require.NoError(t, err)
	assert.Equal(t, debian13Want, iface)

	// Synthetic: no PrivateKey (set by a PostUp command instead), lowercase
	// keys and section names; no target showed this.
	iface, err = ParseConfig("wg2", "[interface]\nPostUp = wg set %i private-key /etc/wireguard/key\n[peer]\npublickey = abc=\npresharedkey = not-a-key\n")
	require.NoError(t, err)
	assert.Equal(t, Interface{Name: "wg2", Peers: []Peer{{PublicKey: "abc=", AllowedIPs: []string{}}}}, iface)

	_, err = ParseConfig("wg3", "[Interface]\nListenPort = high\n")
	assert.Error(t, err)
	_, err = ParseConfig("wg4", "[Interface]\nnonsense\n")
	assert.Error(t, err)
}

// Measured: /sys/class/net/wg0/uevent on the same host.
func TestIsWireguardUevent(t *testing.T) {
	assert.True(t, IsWireguardUevent("DEVTYPE=wireguard\nINTERFACE=wg0\nIFINDEX=12\n"))
	// Synthetic: an Ethernet device has no DEVTYPE line.
	assert.False(t, IsWireguardUevent("INTERFACE=eth0\nIFINDEX=2\n"))
}
