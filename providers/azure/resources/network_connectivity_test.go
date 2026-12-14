// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	network "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v12"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
)

// TestExpressRoutePortLinksDict guards the assumption behind
// expressRoutePort.links: converting []*ExpressRouteLink through
// JsonToDictSlice preserves the link name and its nested property fields
// (admin state, interface name, patch panel, rack). If the SDK's MarshalJSON
// ever changes those keys, the links dict silently loses its shape.
func TestExpressRoutePortLinksDict(t *testing.T) {
	adminState := network.ExpressRouteLinkAdminStateEnabled
	links := []*network.ExpressRouteLink{
		{
			Name: new("link1"),
			Properties: &network.ExpressRouteLinkPropertiesFormat{
				AdminState:    &adminState,
				InterfaceName: new("HundredGigE0/0/0/0"),
				PatchPanelID:  new("PP-42"),
				RackID:        new("RACK-7"),
			},
		},
	}

	dicts, err := convert.JsonToDictSlice(links)
	require.NoError(t, err)
	require.Len(t, dicts, 1)

	link, ok := dicts[0].(map[string]any)
	require.True(t, ok, "link should serialize to an object")
	assert.Equal(t, "link1", link["name"])

	props, ok := link["properties"].(map[string]any)
	require.True(t, ok, "link should carry its properties object")
	assert.Equal(t, "Enabled", props["adminState"])
	assert.Equal(t, "HundredGigE0/0/0/0", props["interfaceName"])
	assert.Equal(t, "PP-42", props["patchPanelId"])
	assert.Equal(t, "RACK-7", props["rackId"])
}

func TestExpressRouteGatewayScaleBounds(t *testing.T) {
	i32 := func(i int32) *int32 { return &i }

	t.Run("nil config yields zero bounds", func(t *testing.T) {
		min, max := expressRouteGatewayScaleBounds(nil)
		assert.Equal(t, int64(0), min)
		assert.Equal(t, int64(0), max)
	})

	t.Run("nil bounds yields zero bounds", func(t *testing.T) {
		min, max := expressRouteGatewayScaleBounds(&network.ExpressRouteGatewayPropertiesAutoScaleConfiguration{})
		assert.Equal(t, int64(0), min)
		assert.Equal(t, int64(0), max)
	})

	t.Run("nil min or max defaults that side to zero", func(t *testing.T) {
		cfg := &network.ExpressRouteGatewayPropertiesAutoScaleConfiguration{
			Bounds: &network.ExpressRouteGatewayPropertiesAutoScaleConfigurationBounds{Max: i32(10)},
		}
		min, max := expressRouteGatewayScaleBounds(cfg)
		assert.Equal(t, int64(0), min)
		assert.Equal(t, int64(10), max)
	})

	t.Run("populated bounds", func(t *testing.T) {
		cfg := &network.ExpressRouteGatewayPropertiesAutoScaleConfiguration{
			Bounds: &network.ExpressRouteGatewayPropertiesAutoScaleConfigurationBounds{Min: i32(1), Max: i32(4)},
		}
		min, max := expressRouteGatewayScaleBounds(cfg)
		assert.Equal(t, int64(1), min)
		assert.Equal(t, int64(4), max)
	})
}

func TestVpnClientRevokedCertificateThumbprints(t *testing.T) {
	// Measured: `az network vpn-server-config show` for a configuration with one
	// revoked client certificate, eastus, 2026-12-03.
	got := vpnClientRevokedCertificateThumbprints([]*network.VPNServerConfigVPNClientRevokedCertificate{
		{Name: new("leaf"), Thumbprint: new("8187b247f4051ab0c30b56adbaef053785157991")},
		// Synthetic: entries without a name cannot be keyed and are skipped; no
		// target showed this.
		{Thumbprint: new("ffff")},
		nil,
	})
	assert.Equal(t, map[string]any{"leaf": "8187b247f4051ab0c30b56adbaef053785157991"}, got)

	// Measured: a configuration without revocations returned no list.
	assert.Empty(t, vpnClientRevokedCertificateThumbprints(nil))
}

func TestAzureVpnConnectionToMqlLinks(t *testing.T) {
	// Measured: Virtual WAN VPN gateway in eastus, 2026-12-03. The connection as
	// the VPNGateways list (api-version 2024-05-01) embeds it, with shared keys
	// removed. link2-conn carries a custom IPsec policy, IKEv1, ResponderOnly
	// and a 45 s DPD timeout; mqlv-site uses the defaults. The listing reports
	// no connectionStatus for either link, and none of dpdTimeoutSeconds,
	// usePolicyBasedTrafficSelectors or ipsecPolicies for the connection.
	data, err := os.ReadFile(filepath.Join("testdata", "vpngateway-connection-links.json"))
	require.NoError(t, err)
	var c network.VPNConnection
	require.NoError(t, json.Unmarshal(data, &c))

	runtime := cacheIDTestRuntime()
	conn, err := azureVpnConnectionToMql(runtime, &c)
	require.NoError(t, err)
	assert.True(t, conn.DpdTimeoutSeconds.IsNull())
	assert.True(t, conn.UsePolicyBasedTrafficSelectors.IsNull())
	policies, err := conn.ipsecPolicies()
	require.NoError(t, err)
	assert.Empty(t, policies)

	links, err := conn.vpnLinkConnections()
	require.NoError(t, err)
	require.Len(t, links, 2)

	def := links[0].(*mqlAzureSubscriptionNetworkServiceVpnGatewayConnectionVpnLinkConnection)
	assert.Equal(t, "mqlv-site", def.Name.Data)
	assert.Equal(t, "IKEv2", def.Protocol.Data)
	assert.Equal(t, "Default", def.ConnectionMode.Data)
	assert.Equal(t, int64(0), def.DpdTimeoutSeconds.Data)
	assert.False(t, def.DpdTimeoutSeconds.IsNull())
	assert.True(t, def.ConnectionStatus.IsNull())
	defPolicies, err := def.ipsecPolicies()
	require.NoError(t, err)
	assert.Empty(t, defPolicies)

	custom := links[1].(*mqlAzureSubscriptionNetworkServiceVpnGatewayConnectionVpnLinkConnection)
	assert.Equal(t, "link2-conn", custom.Name.Data)
	assert.Equal(t, "IKEv1", custom.Protocol.Data)
	assert.Equal(t, "ResponderOnly", custom.ConnectionMode.Data)
	assert.Equal(t, int64(45), custom.DpdTimeoutSeconds.Data)
	assert.Equal(t, int64(10), custom.BandwidthMbps.Data)
	assert.False(t, custom.UsePolicyBasedTrafficSelectors.Data)
	assert.Equal(t, "Succeeded", custom.ProvisioningState.Data)
	customPolicies, err := custom.ipsecPolicies()
	require.NoError(t, err)
	require.Len(t, customPolicies, 1)
	pol := customPolicies[0].(*mqlAzureSubscriptionNetworkServiceVirtualNetworkGatewayConnectionIpsecPolicy)
	assert.Equal(t, custom.Id.Data+"/ipsecPolicies/0", pol.Id.Data)
	assert.Equal(t, "AES128", pol.IkeEncryption.Data)
	assert.Equal(t, "SHA256", pol.IkeIntegrity.Data)
	assert.Equal(t, "AES256", pol.IpsecEncryption.Data)
	assert.Equal(t, "DHGroup14", pol.DhGroup.Data)
	assert.Equal(t, "None", pol.PfsGroup.Data)
	assert.Equal(t, int64(28800), pol.SaLifeTimeSeconds.Data)
}
