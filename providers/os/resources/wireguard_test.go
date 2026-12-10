// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

// Measured: Debian 13, wireguard-tools v1.0.20210914, kernel WireGuard,
// 2026-12-09, `WG_HIDE_KEYS=always wg show all` as root (trimmed to one peer).
const debian13WgShow = `interface: wg0
  public key: jrwhWebxYEcBiZcoZjHtpLQ2YDkRo8sJBBMtJ8MDNkk=
  private key: (hidden)
  listening port: 51820

peer: 6bwxvwUFDO80qiP+1SDA/6BxEBMN7X2zoF5+89/W/2U=
  allowed ips: 10.9.0.3/32, 10.10.0.0/16
`

func wireguardOf(t *testing.T, commands map[string]*mock.Command, files map[string]*mock.MockFileData) *mqlWireguard {
	t.Helper()
	runtime := sshdMockRuntime(t, linuxPlatform, commands, files)
	raw, err := CreateResource(runtime, ResourceWireguard, nil)
	require.NoError(t, err)
	return raw.(*mqlWireguard)
}

func TestWireguardRunningInterfaces(t *testing.T) {
	wg := wireguardOf(t, map[string]*mock.Command{wgShowCommand: {Stdout: debian13WgShow}}, nil)
	ifaces := wg.GetInterfaces()
	require.NoError(t, ifaces.Error)
	require.Len(t, ifaces.Data, 1)
	iface := ifaces.Data[0].(*mqlWireguardInterface)
	assert.Equal(t, "wg0", iface.Name.Data)
	assert.Equal(t, int64(51820), iface.GetListenPort().Data)
	assert.Equal(t, "jrwhWebxYEcBiZcoZjHtpLQ2YDkRo8sJBBMtJ8MDNkk=", iface.GetPublicKey().Data)
	assert.True(t, iface.GetFile().IsNull(), "a running interface has no configuration file")

	peers := iface.GetPeers()
	require.NoError(t, peers.Error)
	require.Len(t, peers.Data, 1)
	peer := peers.Data[0].(*mqlWireguardPeer)
	assert.False(t, peer.HasPresharedKey.Data)
	assert.Equal(t, []any{"10.9.0.3/32", "10.10.0.0/16"}, peer.AllowedIps.Data)
	assert.True(t, peer.GetEndpoint().IsNull())
}

// Measured: Debian 13 on 2026-12-09, `wg show all` run as nobody:
// "Unable to access interface wg0: Operation not permitted", exit 1.
func TestWireguardRunningNeedsRoot(t *testing.T) {
	wg := wireguardOf(t, map[string]*mock.Command{wgShowCommand: {
		Stderr:     "Unable to access interface wg0: Operation not permitted\n",
		ExitStatus: 1,
	}}, nil)
	ifaces := wg.GetInterfaces()
	require.Error(t, ifaces.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(ifaces.Error))
}

// Synthetic: wg not installed; no target showed this. Without a WireGuard
// device the list is empty, with one it is an error.
func TestWireguardWithoutTools(t *testing.T) {
	notFound := map[string]*mock.Command{
		wgShowCommand: {Stderr: "sh: 1: wg: not found\n", ExitStatus: 127},
		"WG_HIDE_KEYS=always /usr/sbin/wg show all": {ExitStatus: 127},
		"WG_HIDE_KEYS=always /sbin/wg show all":     {ExitStatus: 127},
	}
	dir := func(p string) *mock.MockFileData {
		return &mock.MockFileData{Path: p, StatData: mock.FileInfo{Mode: os.ModeDir | 0o755, IsDir: true}}
	}
	files := map[string]*mock.MockFileData{
		"/sys/class/net":             dir("/sys/class/net"),
		"/sys/class/net/eth0":        dir("/sys/class/net/eth0"),
		"/sys/class/net/eth0/uevent": {Path: "/sys/class/net/eth0/uevent", Content: "INTERFACE=eth0\nIFINDEX=2\n"},
	}
	ifaces := wireguardOf(t, notFound, files).GetInterfaces()
	require.NoError(t, ifaces.Error)
	assert.Empty(t, ifaces.Data)

	files["/sys/class/net/wg0"] = dir("/sys/class/net/wg0")
	files["/sys/class/net/wg0/uevent"] = &mock.MockFileData{Path: "/sys/class/net/wg0/uevent", Content: "DEVTYPE=wireguard\nINTERFACE=wg0\nIFINDEX=12\n"}
	ifaces = wireguardOf(t, notFound, files).GetInterfaces()
	require.Error(t, ifaces.Error)
	assert.Contains(t, ifaces.Error.Error(), "wg0")
}

// Synthetic: an image cannot run wg.
func TestWireguardRunningWithoutCommands(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{Platform: linuxPlatform})
	require.NoError(t, err)
	wg := &mqlWireguard{MqlRuntime: &plugin.Runtime{Connection: &noCommandConnection{Connection: conn}}}
	_, err = wg.interfaces()
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE, llx.KindOf(err))
}

// Synthetic: the layout of /etc/wireguard on the Debian 13 host, with
// repeated-byte keys in place of the measured ones. The expected public key
// was derived from the private key with `openssl pkey -pubout`.
func TestWireguardConfigurations(t *testing.T) {
	files := map[string]*mock.MockFileData{
		"/etc/wireguard": {Path: "/etc/wireguard", StatData: mock.FileInfo{Mode: os.ModeDir | 0o700, IsDir: true}},
		"/etc/wireguard/wg0.conf": {Path: "/etc/wireguard/wg0.conf", Content: "[Interface]\n" +
			"PrivateKey = QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=\nListenPort = 51820\n\n" +
			"[Peer]\nPublicKey = 6IMPfnlBF4cNR23zF9UAIUrCUIwK5jGX3Qa+zCEIEFw=\n" +
			"PresharedKey = BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc=\nEndpoint = 192.0.2.10:51820\nAllowedIPs = 10.9.0.2/32\n"},
		"/etc/wireguard/notes.txt": {Path: "/etc/wireguard/notes.txt", Content: "not a configuration"},
	}
	cfgs := wireguardOf(t, nil, files).GetConfigurations()
	require.NoError(t, cfgs.Error)
	require.Len(t, cfgs.Data, 1)
	iface := cfgs.Data[0].(*mqlWireguardInterface)
	assert.Equal(t, "wg0", iface.Name.Data)
	assert.Equal(t, "EyxEK+AQ+9V+cmAzKKp25x/MwVA6riGTJ9FNnJmT9HI=", iface.GetPublicKey().Data, "derived from the PrivateKey, as openssl derives it")
	file := iface.GetFile()
	require.NoError(t, file.Error)
	assert.Equal(t, "/etc/wireguard/wg0.conf", file.Data.Path.Data)

	peers := iface.GetPeers()
	require.NoError(t, peers.Error)
	require.Len(t, peers.Data, 1)
	peer := peers.Data[0].(*mqlWireguardPeer)
	assert.True(t, peer.HasPresharedKey.Data)
	assert.Equal(t, "192.0.2.10:51820", peer.GetEndpoint().Data)

	// Synthetic: no configuration directory at all.
	cfgs = wireguardOf(t, nil, nil).GetConfigurations()
	require.NoError(t, cfgs.Error)
	assert.Empty(t, cfgs.Data)
}
