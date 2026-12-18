// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/alibabacloud-go/tea/tea"
	vpcclient "github.com/alibabacloud-go/vpc-20160428/v7/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
)

func testTunnelRuntime() *plugin.Runtime {
	return &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
}

// TestVpnTunnelFlag covers the true/false strings the per-tunnel options use
// where the connection-level fields are already booleans. Reading an absent
// switch as false would report dead peer detection as deliberately off on a
// tunnel the API said nothing about.
func TestVpnTunnelFlag(t *testing.T) {
	assert.Nil(t, vpnTunnelFlag(nil))
	assert.Nil(t, vpnTunnelFlag(new("")))
	// the connection-level vocabulary, which the tunnel options do not use
	assert.Nil(t, vpnTunnelFlag(new("enable")))
	assert.Nil(t, vpnTunnelFlag(new("yes")))

	require.NotNil(t, vpnTunnelFlag(new("true")))
	assert.True(t, *vpnTunnelFlag(new("true")))
	require.NotNil(t, vpnTunnelFlag(new("false")))
	assert.False(t, *vpnTunnelFlag(new("false")))
	require.NotNil(t, vpnTunnelFlag(new("True")))
	assert.True(t, *vpnTunnelFlag(new("True")))
}

// TestVpnTunnelLifetime covers the lifetime parse. The per-tunnel configs
// report seconds as a string, so an unparseable value read as zero would look
// like a security association that never lives.
func TestVpnTunnelLifetime(t *testing.T) {
	assert.Nil(t, vpnTunnelLifetime(nil))
	assert.Nil(t, vpnTunnelLifetime(new("")))
	assert.Nil(t, vpnTunnelLifetime(new("86400s")))
	assert.Nil(t, vpnTunnelLifetime(new("a while")))

	require.NotNil(t, vpnTunnelLifetime(new("86400")))
	assert.Equal(t, int64(86400), *vpnTunnelLifetime(new("86400")))
	require.NotNil(t, vpnTunnelLifetime(new(" 3600 ")))
	assert.Equal(t, int64(3600), *vpnTunnelLifetime(new(" 3600 ")))
}

// TestVpnTunnelKey pins the part of the cache key that separates the tunnels of
// one connection. A key that repeats makes CreateResource hand back the first
// tunnel for the second, so the standby tunnel would report the active tunnel's
// algorithms.
func TestVpnTunnelKey(t *testing.T) {
	t.Run("the tunnel id wins", func(t *testing.T) {
		tunnel := &vpnTunnelOptions{TunnelId: new("tun-bp1sm4b5f2vz2abcd"), TunnelIndex: tea.Int32(2)}
		assert.Equal(t, "tun-bp1sm4b5f2vz2abcd", vpnTunnelKey(tunnel, 1))
	})
	t.Run("the index carries a tunnel reported without an id", func(t *testing.T) {
		assert.Equal(t, "index-2", vpnTunnelKey(&vpnTunnelOptions{TunnelIndex: tea.Int32(2)}, 0))
	})
	t.Run("a blank id falls through to the index", func(t *testing.T) {
		tunnel := &vpnTunnelOptions{TunnelId: new("  "), TunnelIndex: tea.Int32(1)}
		assert.Equal(t, "index-1", vpnTunnelKey(tunnel, 0))
	})
	t.Run("the position carries a tunnel with neither", func(t *testing.T) {
		assert.Equal(t, "position-1", vpnTunnelKey(&vpnTunnelOptions{}, 1))
		assert.Equal(t, "position-0", vpnTunnelKey(nil, 0))
	})
	t.Run("two tunnels with neither id nor index stay distinct", func(t *testing.T) {
		assert.NotEqual(t, vpnTunnelKey(&vpnTunnelOptions{}, 0), vpnTunnelKey(&vpnTunnelOptions{}, 1))
	})
}

// TestNewVpnConnectionTunnelsDecode reads a two-tunnel connection the way
// DescribeVpnConnections reports one and checks that each tunnel carries its
// own negotiated algorithms. A field wired to the wrong source, or two tunnels
// sharing a cache key, both surface here as the second tunnel reporting the
// first one's values.
func TestNewVpnConnectionTunnelsDecode(t *testing.T) {
	spec := &vpnTunnelOptionsSpec{
		TunnelOptions: []*vpnTunnelOptions{
			{
				TunnelId:           new("tun-aaaaaaaaaaaaaaaaa"),
				TunnelIndex:        tea.Int32(1),
				Role:               new("master"),
				Status:             new("active"),
				State:              new("ike_sa_established"),
				InternetIp:         new("47.100.0.1"),
				CustomerGatewayId:  new("cgw-aaaaaaaaaaaaaaaaa"),
				EnableDpd:          new("true"),
				EnableNatTraversal: new("false"),
				TunnelIkeConfig: &vpcclient.DescribeVpnConnectionsResponseBodyVpnConnectionsVpnConnectionTunnelOptionsSpecificationTunnelOptionsTunnelIkeConfig{
					IkeVersion:  new("ikev2"),
					IkeMode:     new("main"),
					IkeEncAlg:   new("aes256"),
					IkeAuthAlg:  new("sha256"),
					IkePfs:      new("group14"),
					IkeLifetime: new("86400"),
					LocalId:     new("47.100.0.1"),
					RemoteId:    new("203.0.113.10"),
					// the pre-shared key must never reach a scan result
					Psk: new("super-secret-psk"),
				},
				TunnelIpsecConfig: &vpcclient.DescribeVpnConnectionsResponseBodyVpnConnectionsVpnConnectionTunnelOptionsSpecificationTunnelOptionsTunnelIpsecConfig{
					IpsecEncAlg:   new("aes256"),
					IpsecAuthAlg:  new("sha256"),
					IpsecPfs:      new("group14"),
					IpsecLifetime: new("86400"),
				},
			},
			{
				// the standby tunnel negotiated weaker algorithms, which is the
				// case the connection-level fields cannot describe
				TunnelId:    new("tun-bbbbbbbbbbbbbbbbb"),
				TunnelIndex: tea.Int32(2),
				Role:        new("slave"),
				Status:      new("active"),
				TunnelIkeConfig: &vpcclient.DescribeVpnConnectionsResponseBodyVpnConnectionsVpnConnectionTunnelOptionsSpecificationTunnelOptionsTunnelIkeConfig{
					IkeEncAlg: new("des"),
					IkePfs:    new("group2"),
				},
				TunnelIpsecConfig: &vpcclient.DescribeVpnConnectionsResponseBodyVpnConnectionsVpnConnectionTunnelOptionsSpecificationTunnelOptionsTunnelIpsecConfig{
					IpsecEncAlg: new("des"),
					IpsecPfs:    new("group2"),
				},
			},
		},
	}

	tunnels, err := newVpnConnectionTunnels(testTunnelRuntime(), "cn-hangzhou/vco-abc", spec)
	require.NoError(t, err)
	require.Len(t, tunnels, 2)

	first, ok := tunnels[0].(*mqlAlicloudVpcVpnConnectionTunnel)
	require.True(t, ok)
	second, ok := tunnels[1].(*mqlAlicloudVpcVpnConnectionTunnel)
	require.True(t, ok)

	// two entries of one connection must be two resources, not the same one
	// handed back twice
	assert.NotEqual(t, first.MqlID(), second.MqlID())
	assert.Equal(t, "cn-hangzhou/vco-abc/tun-aaaaaaaaaaaaaaaaa", first.MqlID())
	assert.Equal(t, "cn-hangzhou/vco-abc/tun-bbbbbbbbbbbbbbbbb", second.MqlID())

	assert.Equal(t, "tun-aaaaaaaaaaaaaaaaa", first.TunnelId.Data)
	assert.Equal(t, int64(1), first.TunnelIndex.Data)
	assert.Equal(t, "master", first.Role.Data)
	assert.Equal(t, "active", first.Status.Data)
	assert.Equal(t, "ike_sa_established", first.State.Data)
	assert.Equal(t, "47.100.0.1", first.InternetIp.Data)
	assert.True(t, first.EnableDpd.Data)
	assert.False(t, first.EnableNatTraversal.Data)
	assert.Equal(t, "ikev2", first.IkeVersion.Data)
	assert.Equal(t, "main", first.IkeMode.Data)
	assert.Equal(t, "aes256", first.IkeEncryptionAlgorithm.Data)
	assert.Equal(t, "sha256", first.IkeAuthenticationAlgorithm.Data)
	assert.Equal(t, "group14", first.IkePfs.Data)
	assert.Equal(t, int64(86400), first.IkeLifetime.Data)
	assert.Equal(t, "47.100.0.1", first.IkeLocalId.Data)
	assert.Equal(t, "203.0.113.10", first.IkeRemoteId.Data)
	assert.Equal(t, "aes256", first.IpsecEncryptionAlgorithm.Data)
	assert.Equal(t, "sha256", first.IpsecAuthenticationAlgorithm.Data)
	assert.Equal(t, "group14", first.IpsecPfs.Data)
	assert.Equal(t, int64(86400), first.IpsecLifetime.Data)
	assert.Equal(t, "cgw-aaaaaaaaaaaaaaaaa", first.cacheCustomerGateway)

	// the weaker tunnel reports its own algorithms rather than the first one's
	assert.Equal(t, "slave", second.Role.Data)
	assert.Equal(t, int64(2), second.TunnelIndex.Data)
	assert.Equal(t, "des", second.IkeEncryptionAlgorithm.Data)
	assert.Equal(t, "group2", second.IkePfs.Data)
	assert.Equal(t, "des", second.IpsecEncryptionAlgorithm.Data)
	assert.Equal(t, "group2", second.IpsecPfs.Data)
	assert.Equal(t, "", second.cacheCustomerGateway)
}

// TestNewVpnConnectionTunnelsAbsent covers the connections the API reports
// without per-tunnel options. An empty list passes an all() check, so building
// a blank tunnel here would fail every single-tunnel connection instead.
func TestNewVpnConnectionTunnelsAbsent(t *testing.T) {
	t.Run("no specification at all", func(t *testing.T) {
		tunnels, err := newVpnConnectionTunnels(testTunnelRuntime(), "cn-hangzhou/vco-abc", nil)
		require.NoError(t, err)
		assert.Empty(t, tunnels)
	})
	t.Run("a specification holding no tunnels", func(t *testing.T) {
		tunnels, err := newVpnConnectionTunnels(testTunnelRuntime(), "cn-hangzhou/vco-abc", &vpnTunnelOptionsSpec{})
		require.NoError(t, err)
		assert.Empty(t, tunnels)
	})
	t.Run("a nil element is skipped rather than built blank", func(t *testing.T) {
		spec := &vpnTunnelOptionsSpec{
			TunnelOptions: []*vpnTunnelOptions{nil, {TunnelId: new("tun-ccccccccccccccccc")}},
		}
		tunnels, err := newVpnConnectionTunnels(testTunnelRuntime(), "cn-hangzhou/vco-abc", spec)
		require.NoError(t, err)
		require.Len(t, tunnels, 1)
		assert.Equal(t, "tun-ccccccccccccccccc", tunnels[0].(*mqlAlicloudVpcVpnConnectionTunnel).TunnelId.Data)
	})
}

// TestNewVpnConnectionTunnelsUnkeyed builds the pair the API could report
// without tunnel ids. Both entries must still become their own resource, which
// only holds while the cache key falls back past the id.
func TestNewVpnConnectionTunnelsUnkeyed(t *testing.T) {
	spec := &vpnTunnelOptionsSpec{
		TunnelOptions: []*vpnTunnelOptions{
			{Role: new("master"), Status: new("active")},
			{Role: new("slave"), Status: new("updating")},
		},
	}

	tunnels, err := newVpnConnectionTunnels(testTunnelRuntime(), "cn-hangzhou/vco-abc", spec)
	require.NoError(t, err)
	require.Len(t, tunnels, 2)

	first := tunnels[0].(*mqlAlicloudVpcVpnConnectionTunnel)
	second := tunnels[1].(*mqlAlicloudVpcVpnConnectionTunnel)
	assert.NotEqual(t, first.MqlID(), second.MqlID())
	assert.Equal(t, "master", first.Role.Data)
	assert.Equal(t, "slave", second.Role.Data)
	assert.Equal(t, "updating", second.Status.Data)
}

// TestNewVpnConnectionTunnelsNullLifetimes checks that a tunnel reported
// without IKE or IPsec configuration leaves the algorithm and lifetime fields
// null. A zero lifetime or an empty algorithm string would read as a measured
// fact and score a check that was never able to look.
func TestNewVpnConnectionTunnelsNullLifetimes(t *testing.T) {
	spec := &vpnTunnelOptionsSpec{
		TunnelOptions: []*vpnTunnelOptions{{TunnelId: new("tun-ddddddddddddddddd")}},
	}

	tunnels, err := newVpnConnectionTunnels(testTunnelRuntime(), "cn-hangzhou/vco-abc", spec)
	require.NoError(t, err)
	require.Len(t, tunnels, 1)

	tunnel := tunnels[0].(*mqlAlicloudVpcVpnConnectionTunnel)
	assert.Equal(t, plugin.StateIsNull|plugin.StateIsSet, tunnel.IkeEncryptionAlgorithm.State)
	assert.Equal(t, plugin.StateIsNull|plugin.StateIsSet, tunnel.IkeLifetime.State)
	assert.Equal(t, plugin.StateIsNull|plugin.StateIsSet, tunnel.IpsecEncryptionAlgorithm.State)
	assert.Equal(t, plugin.StateIsNull|plugin.StateIsSet, tunnel.IpsecLifetime.State)
	assert.Equal(t, plugin.StateIsNull|plugin.StateIsSet, tunnel.EnableDpd.State)
}

// ---------------------------------------------------------------------------
// Algorithms in effect across a whole connection
// ---------------------------------------------------------------------------

// Aliases for the per-tunnel IKE and IPsec configs, so the fixtures below read
// as the settings they carry.
type (
	testTunnelIkeConfig   = vpcclient.DescribeVpnConnectionsResponseBodyVpnConnectionsVpnConnectionTunnelOptionsSpecificationTunnelOptionsTunnelIkeConfig
	testTunnelIpsecConfig = vpcclient.DescribeVpnConnectionsResponseBodyVpnConnectionsVpnConnectionTunnelOptionsSpecificationTunnelOptionsTunnelIpsecConfig
)

// testTunnelOptions describes one tunnel as DescribeVpnConnections reports it.
// A nil argument is a setting the API said nothing about, which is not the same
// as one it reported blank.
func testTunnelOptions(id string, ikeEncAlg, ikePfs, ipsecEncAlg, ipsecPfs *string) *vpnTunnelOptions {
	return &vpnTunnelOptions{
		TunnelId:          new(id),
		TunnelIkeConfig:   &testTunnelIkeConfig{IkeEncAlg: ikeEncAlg, IkePfs: ikePfs},
		TunnelIpsecConfig: &testTunnelIpsecConfig{IpsecEncAlg: ipsecEncAlg, IpsecPfs: ipsecPfs},
	}
}

// testConnectionValue mirrors how the lister sets a connection-level string: a
// value the API did not report stays null rather than becoming an empty string.
func testConnectionValue(v *string) plugin.TValue[string] {
	if v == nil {
		return plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull}
	}
	return plugin.TValue[string]{Data: *v, State: plugin.StateIsSet}
}

// testVpnConnection assembles a connection from its own settings and the
// tunnels the API reported alongside them, building the tunnel resources
// through the lister's own constructor rather than by hand.
func testVpnConnection(t *testing.T, ikeEncAlg, ikePfs, ipsecEncAlg, ipsecPfs *string, tunnels ...*vpnTunnelOptions) *mqlAlicloudVpcVpnConnection {
	t.Helper()

	var spec *vpnTunnelOptionsSpec
	if tunnels != nil {
		spec = &vpnTunnelOptionsSpec{TunnelOptions: tunnels}
	}
	built, err := newVpnConnectionTunnels(testTunnelRuntime(), "cn-hangzhou/vco-aaaaaaaaaaaaaaaaa", spec)
	require.NoError(t, err)

	conn := &mqlAlicloudVpcVpnConnection{MqlRuntime: testTunnelRuntime()}
	conn.IkeEncryptionAlgorithm = testConnectionValue(ikeEncAlg)
	conn.IkePfs = testConnectionValue(ikePfs)
	conn.IpsecEncryptionAlgorithm = testConnectionValue(ipsecEncAlg)
	conn.IpsecPfs = testConnectionValue(ipsecPfs)
	conn.Tunnels = plugin.TValue[[]any]{Data: built, State: plugin.StateIsSet}
	return conn
}

// TestVpnConnectionAlgorithmsAgreeingTunnels covers the ordinary connection
// whose tunnels negotiated what the connection-level fields already report. The
// repeated value has to collapse: a list carrying one algorithm twice reads as
// two distinct suites in a policy and makes any count-based check wrong.
func TestVpnConnectionAlgorithmsAgreeingTunnels(t *testing.T) {
	t.Run("a single tunnel repeating the connection settings", func(t *testing.T) {
		conn := testVpnConnection(t,
			new("aes256"), new("group14"), new("aes256"), new("group14"),
			testTunnelOptions("tun-aaaaaaaaaaaaaaaaa", new("aes256"), new("group14"), new("aes256"), new("group14")),
		)

		ike, err := conn.ikeEncryptionAlgorithms()
		require.NoError(t, err)
		assert.Equal(t, []any{"aes256"}, ike)

		ipsec, err := conn.ipsecEncryptionAlgorithms()
		require.NoError(t, err)
		assert.Equal(t, []any{"aes256"}, ipsec)

		ikePfs, err := conn.ikePfsGroups()
		require.NoError(t, err)
		assert.Equal(t, []any{"group14"}, ikePfs)

		ipsecPfs, err := conn.ipsecPfsGroups()
		require.NoError(t, err)
		assert.Equal(t, []any{"group14"}, ipsecPfs)
	})

	t.Run("three tunnels agreeing still yield one entry", func(t *testing.T) {
		conn := testVpnConnection(t,
			new("aes256"), new("group14"), new("aes256"), new("group14"),
			testTunnelOptions("tun-aaaaaaaaaaaaaaaaa", new("aes256"), new("group14"), new("aes256"), new("group14")),
			testTunnelOptions("tun-bbbbbbbbbbbbbbbbb", new("aes256"), new("group14"), new("aes256"), new("group14")),
			testTunnelOptions("tun-ccccccccccccccccc", new("aes256"), new("group14"), new("aes256"), new("group14")),
		)

		ike, err := conn.ikeEncryptionAlgorithms()
		require.NoError(t, err)
		assert.Equal(t, []any{"aes256"}, ike)

		ikePfs, err := conn.ikePfsGroups()
		require.NoError(t, err)
		assert.Equal(t, []any{"group14"}, ikePfs)
	})
}

// TestVpnConnectionAlgorithmsSecondTunnelDiffers is the case the
// connection-level fields cannot describe, and the reason these four fields
// exist. The standby tunnel of a dual-tunnel connection negotiated DES and
// group 2 while the connection-level fields still report AES-256 and group 14,
// so a check reading only ikeEncryptionAlgorithm passes a connection that is
// carrying traffic under a broken cipher. Each of the four lists must hold both
// values, and the four must not read each other's setting.
func TestVpnConnectionAlgorithmsSecondTunnelDiffers(t *testing.T) {
	conn := testVpnConnection(t,
		new("aes256"), new("group14"), new("aes256"), new("group14"),
		testTunnelOptions("tun-aaaaaaaaaaaaaaaaa", new("aes256"), new("group14"), new("aes256"), new("group14")),
		testTunnelOptions("tun-bbbbbbbbbbbbbbbbb", new("des"), new("group2"), new("3des"), new("group1")),
	)

	ike, err := conn.ikeEncryptionAlgorithms()
	require.NoError(t, err)
	assert.Equal(t, []any{"aes256", "des"}, ike)

	ipsec, err := conn.ipsecEncryptionAlgorithms()
	require.NoError(t, err)
	assert.Equal(t, []any{"3des", "aes256"}, ipsec)

	ikePfs, err := conn.ikePfsGroups()
	require.NoError(t, err)
	assert.Equal(t, []any{"group14", "group2"}, ikePfs)

	ipsecPfs, err := conn.ipsecPfsGroups()
	require.NoError(t, err)
	assert.Equal(t, []any{"group1", "group14"}, ipsecPfs)
}

// TestVpnConnectionAlgorithmsWithoutTunnels covers the connections the API
// reports without per-tunnel options. The connection-level setting is then the
// whole answer, and dropping it would empty the list on a single-tunnel
// connection, which the policy's != empty guard reads as nothing to assert.
func TestVpnConnectionAlgorithmsWithoutTunnels(t *testing.T) {
	conn := testVpnConnection(t,
		new("aes256"), new("group14"), new("aes"), new("group5"))

	ike, err := conn.ikeEncryptionAlgorithms()
	require.NoError(t, err)
	assert.Equal(t, []any{"aes256"}, ike)

	ipsec, err := conn.ipsecEncryptionAlgorithms()
	require.NoError(t, err)
	assert.Equal(t, []any{"aes"}, ipsec)

	ikePfs, err := conn.ikePfsGroups()
	require.NoError(t, err)
	assert.Equal(t, []any{"group14"}, ikePfs)

	ipsecPfs, err := conn.ipsecPfsGroups()
	require.NoError(t, err)
	assert.Equal(t, []any{"group5"}, ipsecPfs)
}

// TestVpnConnectionAlgorithmsSkipsUnreportedValues keeps a setting the API said
// nothing about out of the list. An empty string folded in as an entry is a
// suite nobody negotiated, and it survives a none() check while making the
// != empty guard read as if something had been measured.
func TestVpnConnectionAlgorithmsSkipsUnreportedValues(t *testing.T) {
	t.Run("an absent and a blank tunnel algorithm are both left out", func(t *testing.T) {
		conn := testVpnConnection(t,
			new("aes256"), new("group14"), new("aes256"), new("group14"),
			testTunnelOptions("tun-aaaaaaaaaaaaaaaaa", nil, nil, nil, nil),
			testTunnelOptions("tun-bbbbbbbbbbbbbbbbb", new("  "), new(""), new(""), new("  ")),
		)

		ike, err := conn.ikeEncryptionAlgorithms()
		require.NoError(t, err)
		assert.Equal(t, []any{"aes256"}, ike)
		assert.NotContains(t, ike, "")

		ipsecPfs, err := conn.ipsecPfsGroups()
		require.NoError(t, err)
		assert.Equal(t, []any{"group14"}, ipsecPfs)
		assert.NotContains(t, ipsecPfs, "")
	})

	t.Run("a connection reporting nothing still carries what its tunnels agreed to", func(t *testing.T) {
		conn := testVpnConnection(t, nil, nil, nil, nil,
			testTunnelOptions("tun-aaaaaaaaaaaaaaaaa", new("des"), new("group2"), new("des"), new("group2")),
		)

		ike, err := conn.ikeEncryptionAlgorithms()
		require.NoError(t, err)
		assert.Equal(t, []any{"des"}, ike)

		ikePfs, err := conn.ikePfsGroups()
		require.NoError(t, err)
		assert.Equal(t, []any{"group2"}, ikePfs)
	})
}

// TestVpnConnectionAlgorithmsEmptyWhenNothingReported pins the empty case. A
// connection where neither end reported an algorithm must read as an empty
// list rather than null, because the policy guards with != empty to tell "no
// algorithm was readable" apart from "a weak algorithm is in use".
func TestVpnConnectionAlgorithmsEmptyWhenNothingReported(t *testing.T) {
	conn := testVpnConnection(t, nil, nil, nil, nil,
		testTunnelOptions("tun-aaaaaaaaaaaaaaaaa", nil, nil, nil, nil),
	)

	for name, read := range map[string]func() ([]any, error){
		"ikeEncryptionAlgorithms":   conn.ikeEncryptionAlgorithms,
		"ipsecEncryptionAlgorithms": conn.ipsecEncryptionAlgorithms,
		"ikePfsGroups":              conn.ikePfsGroups,
		"ipsecPfsGroups":            conn.ipsecPfsGroups,
	} {
		t.Run(name, func(t *testing.T) {
			values, err := read()
			require.NoError(t, err)
			assert.NotNil(t, values)
			assert.Empty(t, values)
		})
	}
}

func TestNewVpnConnectionTunnelAdminAndBgpIpv6(t *testing.T) {
	// Synthetic: field names and example values from the
	// DescribeVpnConnections reference; no target showed this.
	body := `{"TunnelOptions":[{"TunnelId":"tun-1","AdminStatus":"Disabled","AutoRecoverAfter":1791540000000,"TunnelBgpConfig":{"LocalBgpIpv6":"fd04::1/126","PeerBgpIpv6":"fd04::2/126","TunnelIpv6Cidr":"fd04::/126"}},{"TunnelId":"tun-2","AdminStatus":"Enabled"}]}`
	var spec vpnTunnelOptionsSpec
	require.NoError(t, json.Unmarshal([]byte(body), &spec))

	tunnels, err := newVpnConnectionTunnels(testTunnelRuntime(), "cn-hangzhou/vco-ipv6", &spec)
	require.NoError(t, err)
	require.Len(t, tunnels, 2)
	first := tunnels[0].(*mqlAlicloudVpcVpnConnectionTunnel)
	second := tunnels[1].(*mqlAlicloudVpcVpnConnectionTunnel)

	assert.Equal(t, "Disabled", first.AdminStatus.Data)
	require.NotNil(t, first.AutoRecoverTime.Data)
	assert.Equal(t, time.UnixMilli(1791540000000).UTC(), *first.AutoRecoverTime.Data)
	assert.Equal(t, "fd04::1/126", first.LocalBgpIpv6.Data)
	assert.Equal(t, "fd04::2/126", first.PeerBgpIpv6.Data)
	assert.Equal(t, "fd04::/126", first.TunnelIpv6Cidr.Data)

	// no recovery scheduled and no BGP config: null, not a zero time
	assert.Equal(t, "Enabled", second.AdminStatus.Data)
	assert.Nil(t, second.AutoRecoverTime.Data)
	assert.True(t, second.LocalBgpIpv6.IsNull())
}
