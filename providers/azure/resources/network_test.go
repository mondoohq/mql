// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	network "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v13"
	trafficmanager "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/trafficmanager/armtrafficmanager/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// TestCollectFrontendPublicIps checks that the load-balancer and application
// gateway public-IP rollup skips internal frontends and returns an address
// bound to several frontends once. Synthetic: no target showed this; the shared
// address and the nil (internal) frontend are the cases a naive rollup gets
// wrong.
func TestCollectFrontendPublicIps(t *testing.T) {
	ip := func(id string) *mqlAzureSubscriptionNetworkServiceIpAddress {
		return &mqlAzureSubscriptionNetworkServiceIpAddress{
			Id: plugin.TValue[string]{Data: id, State: plugin.StateIsSet},
		}
	}
	resolved := map[string]*mqlAzureSubscriptionNetworkServiceIpAddress{
		"feA": ip("/ip/1"),
		"feB": nil,         // internal frontend, no public IP
		"feC": ip("/ip/1"), // same public IP as feA, shared between frontends
		"feD": ip("/ip/2"),
	}
	resolve := func(fe any) (*mqlAzureSubscriptionNetworkServiceIpAddress, error) {
		return resolved[fe.(string)], nil
	}

	out, err := collectFrontendPublicIps([]any{"feA", "feB", "feC", "feD"}, resolve)
	assert.NoError(t, err)
	assert.Len(t, out, 2)
	ids := []string{
		out[0].(*mqlAzureSubscriptionNetworkServiceIpAddress).Id.Data,
		out[1].(*mqlAzureSubscriptionNetworkServiceIpAddress).Id.Data,
	}
	assert.ElementsMatch(t, []string{"/ip/1", "/ip/2"}, ids)
}

// TestCollectFrontendPublicIpsError propagates a resolve failure instead of
// returning a short list. Synthetic: covers the API-failure path.
func TestCollectFrontendPublicIpsError(t *testing.T) {
	resolve := func(fe any) (*mqlAzureSubscriptionNetworkServiceIpAddress, error) {
		return nil, errors.New("boom")
	}
	_, err := collectFrontendPublicIps([]any{"fe"}, resolve)
	assert.Error(t, err)
}

func TestFrontendIpConfigFields(t *testing.T) {
	t.Run("nil config returns empty strings", func(t *testing.T) {
		id, name, subnetId, publicIpId, privIp, alloc := frontendIpConfigFields(nil)
		assert.Empty(t, id+name+subnetId+publicIpId+privIp+alloc)
	})
	t.Run("internal (private) frontend has subnet, no public IP", func(t *testing.T) {
		id, name := "/fe/id", "privateFrontend"
		subnet := "/subnets/internal"
		priv, alloc := "10.0.0.4", network.IPAllocationMethodStatic
		fc := &network.ApplicationGatewayFrontendIPConfiguration{
			ID:   &id,
			Name: &name,
			Properties: &network.ApplicationGatewayFrontendIPConfigurationPropertiesFormat{
				Subnet:                    &network.SubResource{ID: &subnet},
				PrivateIPAddress:          &priv,
				PrivateIPAllocationMethod: &alloc,
			},
		}
		gotId, gotName, gotSubnet, gotPublic, gotPriv, gotAlloc := frontendIpConfigFields(fc)
		assert.Equal(t, "/fe/id", gotId)
		assert.Equal(t, "privateFrontend", gotName)
		assert.Equal(t, "/subnets/internal", gotSubnet)
		assert.Empty(t, gotPublic)
		assert.Equal(t, "10.0.0.4", gotPriv)
		assert.Equal(t, "Static", gotAlloc)
	})
	t.Run("internet-facing frontend has public IP, no subnet", func(t *testing.T) {
		pip := "/publicIPAddresses/pip"
		fc := &network.ApplicationGatewayFrontendIPConfiguration{
			Properties: &network.ApplicationGatewayFrontendIPConfigurationPropertiesFormat{
				PublicIPAddress: &network.SubResource{ID: &pip},
			},
		}
		_, _, gotSubnet, gotPublic, _, _ := frontendIpConfigFields(fc)
		assert.Empty(t, gotSubnet)
		assert.Equal(t, "/publicIPAddresses/pip", gotPublic)
	})
}

func TestNatGatewayNat64Enabled(t *testing.T) {
	enabled := network.Nat64StateEnabled
	disabled := network.Nat64StateDisabled
	none := network.Nat64StateNone

	tests := []struct {
		name  string
		props *network.NatGatewayPropertiesFormat
		want  bool
	}{
		{"nil properties", nil, false},
		{"unset nat64 field", &network.NatGatewayPropertiesFormat{}, false},
		{"enabled", &network.NatGatewayPropertiesFormat{Nat64: &enabled}, true},
		{"disabled", &network.NatGatewayPropertiesFormat{Nat64: &disabled}, false},
		{"none collapses to false", &network.NatGatewayPropertiesFormat{Nat64: &none}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, natGatewayNat64Enabled(tc.props))
		})
	}
}

func TestWafPolicyEnabled(t *testing.T) {
	enabled := network.WebApplicationFirewallEnabledStateEnabled
	disabled := network.WebApplicationFirewallEnabledStateDisabled

	tests := []struct {
		name     string
		settings *network.PolicySettings
		want     bool
	}{
		{"nil settings defaults to enabled", nil, true},
		{"unset state defaults to enabled", &network.PolicySettings{}, true},
		{"enabled", &network.PolicySettings{State: &enabled}, true},
		{"disabled", &network.PolicySettings{State: &disabled}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, wafPolicyEnabled(tc.settings))
		})
	}
}

func TestTrafficManagerProfileEnabled(t *testing.T) {
	enabled := trafficmanager.ProfileStatusEnabled
	disabled := trafficmanager.ProfileStatusDisabled

	tests := []struct {
		name  string
		props *trafficmanager.ProfileProperties
		want  bool
	}{
		{"nil properties", nil, false},
		{"unset status", &trafficmanager.ProfileProperties{}, false},
		{"enabled", &trafficmanager.ProfileProperties{ProfileStatus: &enabled}, true},
		{"disabled", &trafficmanager.ProfileProperties{ProfileStatus: &disabled}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, trafficManagerProfileEnabled(tc.props))
		})
	}
}

func TestTrafficManagerEndpointEnabled(t *testing.T) {
	enabled := trafficmanager.EndpointStatusEnabled
	disabled := trafficmanager.EndpointStatusDisabled

	tests := []struct {
		name  string
		props *trafficmanager.EndpointProperties
		want  bool
	}{
		{"nil properties", nil, false},
		{"unset status", &trafficmanager.EndpointProperties{}, false},
		{"enabled", &trafficmanager.EndpointProperties{EndpointStatus: &enabled}, true},
		{"disabled", &trafficmanager.EndpointProperties{EndpointStatus: &disabled}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, trafficManagerEndpointEnabled(tc.props))
		})
	}
}

func TestParseAzurePortRange(t *testing.T) {
	entry := "*,80,1024-65535"
	ranges := parseAzureSecurityRulePortRange(entry)
	assert.Equal(t, 3, len(ranges))
	assert.Equal(t, "*", ranges[0].FromPort)
	assert.Equal(t, "*", ranges[0].ToPort)
	assert.Equal(t, "80", ranges[1].FromPort)
	assert.Equal(t, "80", ranges[1].ToPort)
	assert.Equal(t, "1024", ranges[2].FromPort)
	assert.Equal(t, "65535", ranges[2].ToPort)
}

func TestVirtualNetworkIDFromSubnetID(t *testing.T) {
	base := "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/my-vnet"
	t.Run("derives the parent virtual network ID", func(t *testing.T) {
		assert.Equal(t, base, virtualNetworkIDFromSubnetID(base+"/subnets/my-subnet"))
	})
	t.Run("case-insensitive on the /subnets/ segment", func(t *testing.T) {
		assert.Equal(t, base, virtualNetworkIDFromSubnetID(base+"/Subnets/my-subnet"))
	})
	t.Run("returns empty when there is no subnets segment", func(t *testing.T) {
		assert.Equal(t, "", virtualNetworkIDFromSubnetID(base))
	})
	t.Run("returns empty for an empty ID", func(t *testing.T) {
		assert.Equal(t, "", virtualNetworkIDFromSubnetID(""))
	})
}

func TestFirewallHubFields(t *testing.T) {
	t.Run("nil properties", func(t *testing.T) {
		// Synthetic: a firewall record without properties.
		got := firewallHubFields(nil)
		assert.Equal(t, []any{}, got.publicIPs)
		assert.Nil(t, got.privateIP)
		assert.Equal(t, []any{}, got.publicIPv6s)
		assert.Nil(t, got.privateIPv6)
		assert.Empty(t, got.virtualHubID)
		assert.Empty(t, got.ipGroupIDs)
	})
	t.Run("virtual network firewall has no hub addresses", func(t *testing.T) {
		// Synthetic: a firewall in a virtual network references IP groups but
		// carries no hub addresses or virtual hub.
		got := firewallHubFields(&network.AzureFirewallPropertiesFormat{
			IPGroups: []*network.AzureFirewallIPGroups{
				{ID: ptr("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/ipGroups/g1")},
				nil,
				{ID: ptr("")},
				{ChangeNumber: ptr("3")},
			},
		})
		assert.Equal(t, []any{}, got.publicIPs)
		assert.Nil(t, got.privateIP)
		assert.Equal(t, []any{}, got.publicIPv6s)
		assert.Nil(t, got.privateIPv6)
		assert.Empty(t, got.virtualHubID)
		assert.Equal(t, []string{"/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/ipGroups/g1"}, got.ipGroupIDs)
	})
	t.Run("secured hub firewall", func(t *testing.T) {
		// Synthetic: hub addresses with a nil entry in the address list.
		hubID := "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualHubs/hub1"
		got := firewallHubFields(&network.AzureFirewallPropertiesFormat{
			VirtualHub: &network.SubResource{ID: &hubID},
			HubIPAddresses: &network.HubIPAddresses{
				PrivateIPAddress:   ptr("10.0.64.4"),
				PrivateIPv6Address: ptr("fd00::4"),
				PublicIPv6S:        &network.HubPublicIPAddresses{Addresses: []*network.AzureFirewallPublicIPAddress{nil, {Address: ptr("2001:db8::1")}}},
				PublicIPs: &network.HubPublicIPAddresses{
					Count:     ptr[int32](2),
					Addresses: []*network.AzureFirewallPublicIPAddress{{Address: ptr("20.1.2.3")}, nil, {Address: ptr("20.1.2.4")}},
				},
			},
		})
		assert.Equal(t, []any{"20.1.2.3", "20.1.2.4"}, got.publicIPs)
		assert.Equal(t, "10.0.64.4", *got.privateIP)
		assert.Equal(t, []any{"2001:db8::1"}, got.publicIPv6s)
		assert.Equal(t, "fd00::4", *got.privateIPv6)
		assert.Equal(t, hubID, got.virtualHubID)
	})
}

func TestAppGatewayBackendPoolFields(t *testing.T) {
	t.Run("nil properties", func(t *testing.T) {
		// Synthetic: a pool record without properties.
		got := appGatewayBackendPoolFields(nil)
		assert.Equal(t, []any{}, got.ipAddresses)
		assert.Equal(t, []any{}, got.fqdns)
		assert.Empty(t, got.ipConfigIDs)
		assert.Nil(t, got.provisioningState)
	})
	t.Run("addresses, FQDNs and network interface members", func(t *testing.T) {
		// Synthetic: a pool mixing every member kind, including a scale set
		// instance that is left out and empty entries.
		nicCfg := "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1/ipConfigurations/ipconfig1"
		vmssCfg := "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/virtualMachineScaleSets/ss/virtualMachines/0/networkInterfaces/nic/ipConfigurations/ipconfig1"
		got := appGatewayBackendPoolFields(&network.ApplicationGatewayBackendAddressPoolPropertiesFormat{
			ProvisioningState: ptr(network.ProvisioningStateSucceeded),
			BackendAddresses: []*network.ApplicationGatewayBackendAddress{
				{IPAddress: ptr("10.0.1.4")},
				{Fqdn: ptr("app.example.com")},
				{IPAddress: ptr("")},
				nil,
			},
			BackendIPConfigurations: []*network.InterfaceIPConfiguration{{ID: &nicCfg}, {ID: &vmssCfg}, nil, {}},
		})
		assert.Equal(t, []any{"10.0.1.4"}, got.ipAddresses)
		assert.Equal(t, []any{"app.example.com"}, got.fqdns)
		assert.Equal(t, []string{nicCfg}, got.ipConfigIDs)
		assert.Equal(t, "Succeeded", *got.provisioningState)
	})
}

func TestNicIDFromIPConfigID(t *testing.T) {
	// Synthetic: ARM ID shapes; no target showed these.
	assert.Equal(t,
		"/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1",
		nicIDFromIPConfigID("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1/ipConfigurations/ipconfig1"))
	assert.Equal(t,
		"/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1",
		nicIDFromIPConfigID("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1/IPCONFIGURATIONS/ipconfig1"))
	assert.Empty(t, nicIDFromIPConfigID("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1"))
	assert.Empty(t, nicIDFromIPConfigID(""))
}

// TestAppGatewayExposure covers how frontends and listeners decide an
// application gateway's publicNetworkAccess and internetReachable.
func TestAppGatewayExposure(t *testing.T) {
	const gw = "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/agw"
	publicFe := &network.ApplicationGatewayFrontendIPConfiguration{
		ID: ptr(gw + "/frontendIPConfigurations/appGwPublicFrontendIp"),
		Properties: &network.ApplicationGatewayFrontendIPConfigurationPropertiesFormat{
			PublicIPAddress: &network.SubResource{ID: ptr("/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Network/publicIPAddresses/agw-pip")},
		},
	}
	privateFe := &network.ApplicationGatewayFrontendIPConfiguration{
		ID: ptr(gw + "/frontendIPConfigurations/appGwPrivateFrontendIp"),
		Properties: &network.ApplicationGatewayFrontendIPConfigurationPropertiesFormat{
			Subnet:           &network.SubResource{ID: ptr("/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet/subnets/agw")},
			PrivateIPAddress: ptr("10.0.1.10"),
		},
	}
	httpOn := func(frontendID string) *network.ApplicationGatewayHTTPListener {
		return &network.ApplicationGatewayHTTPListener{Properties: &network.ApplicationGatewayHTTPListenerPropertiesFormat{
			FrontendIPConfiguration: &network.SubResource{ID: ptr(frontendID)},
		}}
	}
	tlsOn := func(frontendID string) *network.ApplicationGatewayListener {
		return &network.ApplicationGatewayListener{Properties: &network.ApplicationGatewayListenerPropertiesFormat{
			FrontendIPConfiguration: &network.SubResource{ID: ptr(frontendID)},
		}}
	}

	cases := []struct {
		name          string
		props         *network.ApplicationGatewayPropertiesFormat
		public, reach bool
	}{
		// Synthetic: frontend and listener shapes from the ARM ApplicationGateway schema.
		{"no frontends", &network.ApplicationGatewayPropertiesFormat{}, false, false},
		{"private frontend with listener", &network.ApplicationGatewayPropertiesFormat{
			FrontendIPConfigurations: []*network.ApplicationGatewayFrontendIPConfiguration{privateFe},
			HTTPListeners:            []*network.ApplicationGatewayHTTPListener{httpOn(*privateFe.ID)},
		}, false, false},
		{"public frontend without listener", &network.ApplicationGatewayPropertiesFormat{
			FrontendIPConfigurations: []*network.ApplicationGatewayFrontendIPConfiguration{publicFe, privateFe},
			HTTPListeners:            []*network.ApplicationGatewayHTTPListener{httpOn(*privateFe.ID)},
		}, true, false},
		{"http listener on public frontend", &network.ApplicationGatewayPropertiesFormat{
			FrontendIPConfigurations: []*network.ApplicationGatewayFrontendIPConfiguration{publicFe, privateFe},
			HTTPListeners:            []*network.ApplicationGatewayHTTPListener{nil, {}, httpOn(*privateFe.ID), httpOn(*publicFe.ID)},
		}, true, true},
		{"listener id differs in case", &network.ApplicationGatewayPropertiesFormat{
			FrontendIPConfigurations: []*network.ApplicationGatewayFrontendIPConfiguration{publicFe},
			HTTPListeners:            []*network.ApplicationGatewayHTTPListener{httpOn(strings.ToUpper(*publicFe.ID))},
		}, true, true},
		{"tls listener on public frontend", &network.ApplicationGatewayPropertiesFormat{
			FrontendIPConfigurations: []*network.ApplicationGatewayFrontendIPConfiguration{publicFe},
			Listeners:                []*network.ApplicationGatewayListener{tlsOn(*publicFe.ID)},
		}, true, true},
		{"public ip reference without id", &network.ApplicationGatewayPropertiesFormat{
			FrontendIPConfigurations: []*network.ApplicationGatewayFrontendIPConfiguration{{
				ID:         publicFe.ID,
				Properties: &network.ApplicationGatewayFrontendIPConfigurationPropertiesFormat{PublicIPAddress: &network.SubResource{}},
			}},
			HTTPListeners: []*network.ApplicationGatewayHTTPListener{httpOn(*publicFe.ID)},
		}, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			public, reach := appGatewayExposure(tc.props)
			assert.Equal(t, tc.public, public)
			assert.Equal(t, tc.reach, reach)
		})
	}
}

func TestIpsecPolicyResources(t *testing.T) {
	runtime := cacheIDTestRuntime()
	// Measured: values `az network vpn-server-config show` returned for a custom
	// point-to-site policy, eastus, 2026-12-03.
	enc := network.IkeEncryptionGCMAES256
	integ := network.IkeIntegritySHA384
	ipsecEnc := network.IPSecEncryptionGCMAES256
	ipsecInteg := network.IPSecIntegrityGCMAES256
	dh := network.DhGroupECP384
	pfs := network.PfsGroupECP384
	policy := &network.IPSecPolicy{
		IkeEncryption:       &enc,
		IkeIntegrity:        &integ,
		IPSecEncryption:     &ipsecEnc,
		IPSecIntegrity:      &ipsecInteg,
		DhGroup:             &dh,
		PfsGroup:            &pfs,
		SaLifeTimeSeconds:   new(int32(27000)),
		SaDataSizeKilobytes: new(int32(102400000)),
	}

	// Synthetic: a nil entry is skipped without shifting the index of the next.
	res, err := ipsecPolicyResources(runtime, "/conn-a/ipsecPolicies", []*network.IPSecPolicy{nil, policy})
	require.NoError(t, err)
	require.Len(t, res, 1)
	p := res[0].(*mqlAzureSubscriptionNetworkServiceVirtualNetworkGatewayConnectionIpsecPolicy)
	assert.Equal(t, "/conn-a/ipsecPolicies/1", p.Id.Data)
	assert.Equal(t, "GCMAES256", p.IkeEncryption.Data)
	assert.Equal(t, "SHA384", p.IkeIntegrity.Data)
	assert.Equal(t, "GCMAES256", p.IpsecEncryption.Data)
	assert.Equal(t, "GCMAES256", p.IpsecIntegrity.Data)
	assert.Equal(t, "ECP384", p.DhGroup.Data)
	assert.Equal(t, "ECP384", p.PfsGroup.Data)
	assert.Equal(t, int64(27000), p.SaLifeTimeSeconds.Data)
	assert.Equal(t, int64(102400000), p.SaDataSizeKilobytes.Data)

	// Synthetic: the same position under another parent is another resource,
	// not the cached first one.
	weak := network.IkeEncryptionDES
	other, err := ipsecPolicyResources(runtime, "/conn-b/ipsecPolicies", []*network.IPSecPolicy{nil, {IkeEncryption: &weak}})
	require.NoError(t, err)
	require.Len(t, other, 1)
	o := other[0].(*mqlAzureSubscriptionNetworkServiceVirtualNetworkGatewayConnectionIpsecPolicy)
	assert.Equal(t, "/conn-b/ipsecPolicies/1", o.Id.Data)
	assert.Equal(t, "DES", o.IkeEncryption.Data)
	assert.Equal(t, int64(0), o.SaLifeTimeSeconds.Data)
}

func TestApplyPredefinedSSLPolicy(t *testing.T) {
	// Measured: `az network application-gateway ssl-policy predefined show
	// --name AppGwSslPolicy20220101`, Azure public cloud, 2026-12-09.
	measuredCiphers := []string{
		"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
		"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
		"TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
		"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
		"TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
	}
	suites := []*network.ApplicationGatewaySSLCipherSuite{}
	want := []any{}
	for _, c := range measuredCiphers {
		cs := network.ApplicationGatewaySSLCipherSuite(c)
		suites = append(suites, &cs)
		want = append(want, c)
	}
	minProto := network.ApplicationGatewaySSLProtocol("TLSv1_2")
	name := "AppGwSslPolicy20220101"
	predefined := predefinedSSLPolicyIndex([]*network.ApplicationGatewaySSLPredefinedPolicy{
		nil,
		{Name: nil},
		{
			Name: &name,
			Properties: &network.ApplicationGatewaySSLPredefinedPolicyPropertiesFormat{
				MinProtocolVersion: &minProto,
				CipherSuites:       suites,
			},
		},
	})
	require.Len(t, predefined, 1)

	t.Run("predefined policy resolves to its values", func(t *testing.T) {
		gotProto, gotCiphers := applyPredefinedSSLPolicy("Predefined", name, "", []any{}, predefined)
		assert.Equal(t, "TLSv1_2", gotProto)
		assert.Equal(t, want, gotCiphers)
	})

	// Synthetic: policy names are matched case-insensitively; no target showed this.
	t.Run("name lookup ignores case", func(t *testing.T) {
		gotProto, _ := applyPredefinedSSLPolicy("Predefined", strings.ToLower(name), "", []any{}, predefined)
		assert.Equal(t, "TLSv1_2", gotProto)
	})

	// Synthetic: a custom policy carries its own values; no target showed this.
	t.Run("custom policy is unchanged", func(t *testing.T) {
		gotProto, gotCiphers := applyPredefinedSSLPolicy("CustomV2", name, "TLSv1_3", []any{}, predefined)
		assert.Equal(t, "TLSv1_3", gotProto)
		assert.Equal(t, []any{}, gotCiphers)
	})

	// Synthetic: an unknown predefined name stays empty; no target showed this.
	t.Run("unknown predefined policy is unchanged", func(t *testing.T) {
		gotProto, gotCiphers := applyPredefinedSSLPolicy("Predefined", "AppGwSslPolicy20990101", "", []any{}, predefined)
		assert.Empty(t, gotProto)
		assert.Equal(t, []any{}, gotCiphers)
	})
}

func TestPredefinedSSLPolicyArgs(t *testing.T) {
	const subId = "00000000-0000-0000-0000-000000000000"

	// Measured: `az network application-gateway ssl-policy predefined list`,
	// Azure public cloud, 2026-12-09 (subscription id replaced). Azure leaves
	// the resource group segment empty.
	t.Run("measured policy", func(t *testing.T) {
		id := "/subscriptions/" + subId + "/resourceGroups//providers/Microsoft.Network/ApplicationGatewayAvailableSslOptions/default/ApplicationGatewaySslPredefinedPolicy/AppGwSslPolicy20220101S"
		name := "AppGwSslPolicy20220101S"
		minProto := network.ApplicationGatewaySSLProtocol("TLSv1_2")
		measured := []string{
			"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
			"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
			"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
			"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
		}
		suites := []*network.ApplicationGatewaySSLCipherSuite{nil}
		want := []any{}
		for _, c := range measured {
			cs := network.ApplicationGatewaySSLCipherSuite(c)
			suites = append(suites, &cs)
			want = append(want, c)
		}
		args := predefinedSSLPolicyArgs(subId, &network.ApplicationGatewaySSLPredefinedPolicy{
			ID:   &id,
			Name: &name,
			Properties: &network.ApplicationGatewaySSLPredefinedPolicyPropertiesFormat{
				MinProtocolVersion: &minProto,
				CipherSuites:       suites,
			},
		})
		assert.Equal(t, id, args["__id"].Value)
		assert.Equal(t, id, args["id"].Value)
		assert.Equal(t, name, args["name"].Value)
		assert.Equal(t, "TLSv1_2", args["minProtocolVersion"].Value)
		assert.Equal(t, want, args["cipherSuites"].Value)
	})

	// Synthetic: a policy without properties reports a null minimum version and
	// no cipher suites; no target showed this.
	t.Run("absent properties", func(t *testing.T) {
		name := "AppGwSslPolicy20150501"
		args := predefinedSSLPolicyArgs(subId, &network.ApplicationGatewaySSLPredefinedPolicy{Name: &name})
		assert.Nil(t, args["minProtocolVersion"].Value)
		assert.Equal(t, []any{}, args["cipherSuites"].Value)
	})

	// Synthetic: without an id from Azure, two policies still get distinct
	// cache ids; no target showed this.
	t.Run("missing id falls back per name", func(t *testing.T) {
		a, b := "AppGwSslPolicy20170401", "AppGwSslPolicy20170401S"
		argsA := predefinedSSLPolicyArgs(subId, &network.ApplicationGatewaySSLPredefinedPolicy{Name: &a})
		argsB := predefinedSSLPolicyArgs(subId, &network.ApplicationGatewaySSLPredefinedPolicy{Name: &b})
		assert.NotEqual(t, argsA["__id"].Value, argsB["__id"].Value)
		assert.Contains(t, argsA["__id"].Value, subId)
	})
}

// Synthetic: only a Predefined policy with a name refers to a predefined
// policy; the others resolve to null without listing the policies. No target
// showed this.
func TestAppGwSslPredefinedPolicyOfNotPredefined(t *testing.T) {
	for _, tc := range []struct{ policyType, policyName string }{
		{"CustomV2", ""},
		{"Custom", "AppGwSslPolicy20220101"},
		{"Predefined", ""},
		{"", ""},
	} {
		field := plugin.TValue[*mqlAzureSubscriptionNetworkServiceApplicationGatewaySslPredefinedPolicy]{}
		got, err := appGwSslPredefinedPolicyOf(nil, &field, "/subscriptions/x/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/gw", tc.policyType, tc.policyName)
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, field.State, tc)
	}
}

func TestVnetGatewayRevokedCertificateThumbprints(t *testing.T) {
	// Synthetic: the vpnClientRevokedCertificates shape from the VNet gateway
	// REST reference; no gateway was scanned.
	var vc network.VPNClientConfiguration
	require.NoError(t, json.Unmarshal([]byte(`{
		"vpnClientRevokedCertificates": [
			{"name": "laptop-lost", "properties": {"thumbprint": "A1B2C3"}},
			{"name": "no-thumbprint", "properties": {}},
			{"properties": {"thumbprint": "FFFF"}}
		]
	}`), &vc))
	assert.Equal(t, map[string]any{"laptop-lost": "A1B2C3", "no-thumbprint": ""},
		vnetGatewayRevokedCertificateThumbprints(vc.VPNClientRevokedCertificates))
	assert.Empty(t, vnetGatewayRevokedCertificateThumbprints(nil))
}

func TestVnetGatewayConnectionAuthentication(t *testing.T) {
	t.Run("certificate authentication", func(t *testing.T) {
		// Synthetic: the connection properties from the REST reference; no
		// connection was scanned.
		var props network.VirtualNetworkGatewayConnectionPropertiesFormat
		require.NoError(t, json.Unmarshal([]byte(`{
			"authenticationType": "Certificate",
			"certificateAuthentication": {
				"inboundAuthCertificateSubjectName": "peer.example.com",
				"inboundAuthCertificateChain": ["MIIB"],
				"outboundAuthCertificate": "https://v.vault.azure.net/secrets/gw-cert"
			}
		}`), &props))
		authType, subject := vnetGatewayConnectionAuthentication(&props)
		assert.Equal(t, "Certificate", authType)
		assert.Equal(t, "peer.example.com", subject)
	})

	t.Run("pre-shared key", func(t *testing.T) {
		// Synthetic: a connection that sets no authentication type.
		authType, subject := vnetGatewayConnectionAuthentication(&network.VirtualNetworkGatewayConnectionPropertiesFormat{})
		assert.Empty(t, authType)
		assert.Empty(t, subject)
		authType, subject = vnetGatewayConnectionAuthentication(nil)
		assert.Empty(t, authType)
		assert.Empty(t, subject)
	})
}

// Synthetic: security rules in the shape the network security group API
// returns, including Azure's three default inbound rules; no live group was
// read.
func TestSecurityRuleAsRuleMapOnGroupRules(t *testing.T) {
	ptr := func(s string) *string { return &s }
	rule := func(prio int32, access network.SecurityRuleAccess, proto network.SecurityRuleProtocol, src, port string) *network.SecurityRulePropertiesFormat {
		dir := network.SecurityRuleDirectionInbound
		return &network.SecurityRulePropertiesFormat{
			Direction:                &dir,
			Access:                   &access,
			Protocol:                 &proto,
			Priority:                 &prio,
			SourceAddressPrefix:      ptr(src),
			DestinationAddressPrefix: ptr("*"),
			DestinationPortRange:     ptr(port),
		}
	}
	defaults := []*network.SecurityRulePropertiesFormat{
		rule(65000, network.SecurityRuleAccessAllow, network.SecurityRuleProtocolAsterisk, "VirtualNetwork", "*"),
		rule(65001, network.SecurityRuleAccessAllow, network.SecurityRuleProtocolAsterisk, "AzureLoadBalancer", "*"),
		rule(65500, network.SecurityRuleAccessDeny, network.SecurityRuleProtocolAsterisk, "*", "*"),
	}
	judge := func(custom ...*network.SecurityRulePropertiesFormat) (bool, int) {
		var maps []map[string]any
		for _, p := range append(custom, defaults...) {
			maps = append(maps, securityRuleAsRuleMap(p))
		}
		open, rules := nsgAllowsInternetIngress(maps)
		n := 0
		for _, r := range rules {
			if sourcesAdmitPublicAddress(ruleSourcePrefixes(r)) {
				n++
			}
		}
		return open, n
	}

	t.Run("decodes the keys the evaluator reads", func(t *testing.T) {
		m := securityRuleAsRuleMap(rule(100, network.SecurityRuleAccessAllow, network.SecurityRuleProtocolTCP, "Internet", "22"))
		assert.Equal(t, "Inbound", m["direction"])
		assert.Equal(t, "Allow", m["access"])
		assert.Equal(t, "Tcp", m["protocol"])
		assert.Equal(t, 100, m["priority"])
		assert.Equal(t, "Internet", m["sourceAddressPrefix"])
		assert.Equal(t, "22", m["destinationPortRange"])
	})
	t.Run("nil properties decode to an empty map", func(t *testing.T) {
		assert.Empty(t, securityRuleAsRuleMap(nil))
	})
	t.Run("default rules alone admit nothing", func(t *testing.T) {
		open, _ := judge()
		assert.False(t, open)
	})
	t.Run("ssh from any source opens the group", func(t *testing.T) {
		open, n := judge(rule(100, network.SecurityRuleAccessAllow, network.SecurityRuleProtocolTCP, "*", "22"))
		assert.True(t, open)
		assert.Equal(t, 1, n)
	})
	t.Run("ssh from an office range does not", func(t *testing.T) {
		open, _ := judge(rule(100, network.SecurityRuleAccessAllow, network.SecurityRuleProtocolTCP, "203.0.113.0/24", "22"))
		assert.False(t, open)
	})
	t.Run("a higher-priority deny of every source closes the port", func(t *testing.T) {
		open, _ := judge(
			rule(100, network.SecurityRuleAccessDeny, network.SecurityRuleProtocolTCP, "*", "22"),
			rule(200, network.SecurityRuleAccessAllow, network.SecurityRuleProtocolTCP, "Internet", "22"),
		)
		assert.False(t, open)
	})
	asg := func(id string) []*network.ApplicationSecurityGroup {
		return []*network.ApplicationSecurityGroup{{ID: ptr(id)}}
	}
	webASG := "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/applicationSecurityGroups/web"
	dbASG := "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/applicationSecurityGroups/db"
	t.Run("a deny to an application security group does not shadow an allow to every destination", func(t *testing.T) {
		deny := rule(100, network.SecurityRuleAccessDeny, network.SecurityRuleProtocolAsterisk, "*", "*")
		deny.DestinationAddressPrefix = nil
		deny.DestinationApplicationSecurityGroups = asg(dbASG)
		open, n := judge(deny, rule(200, network.SecurityRuleAccessAllow, network.SecurityRuleProtocolTCP, "Internet", "22"))
		assert.True(t, open)
		assert.Equal(t, 1, n)
	})
	t.Run("a deny from an application security group denies no internet source", func(t *testing.T) {
		deny := rule(100, network.SecurityRuleAccessDeny, network.SecurityRuleProtocolAsterisk, "", "*")
		deny.SourceAddressPrefix = nil
		deny.SourceApplicationSecurityGroups = asg(webASG)
		open, _ := judge(deny, rule(200, network.SecurityRuleAccessAllow, network.SecurityRuleProtocolTCP, "Internet", "22"))
		assert.True(t, open)
	})
	t.Run("a deny to the same application security group shadows the allow", func(t *testing.T) {
		deny := rule(100, network.SecurityRuleAccessDeny, network.SecurityRuleProtocolAsterisk, "*", "*")
		deny.DestinationAddressPrefix = nil
		deny.DestinationApplicationSecurityGroups = asg(webASG)
		allow := rule(200, network.SecurityRuleAccessAllow, network.SecurityRuleProtocolTCP, "Internet", "22")
		allow.DestinationAddressPrefix = nil
		allow.DestinationApplicationSecurityGroups = asg(webASG)
		open, _ := judge(deny, allow)
		assert.False(t, open)
	})
	t.Run("a deny to one group does not shadow an allow to another", func(t *testing.T) {
		deny := rule(100, network.SecurityRuleAccessDeny, network.SecurityRuleProtocolAsterisk, "*", "*")
		deny.DestinationAddressPrefix = nil
		deny.DestinationApplicationSecurityGroups = asg(dbASG)
		allow := rule(200, network.SecurityRuleAccessAllow, network.SecurityRuleProtocolTCP, "Internet", "22")
		allow.DestinationAddressPrefix = nil
		allow.DestinationApplicationSecurityGroups = asg(webASG)
		open, _ := judge(deny, allow)
		assert.True(t, open)
	})
	t.Run("list-form sources that split the internet open the group", func(t *testing.T) {
		p := rule(100, network.SecurityRuleAccessAllow, network.SecurityRuleProtocolTCP, "", "443")
		p.SourceAddressPrefix = nil
		p.SourceAddressPrefixes = []*string{ptr("0.0.0.0/1"), nil, ptr("128.0.0.0/1")}
		open, _ := judge(p)
		assert.True(t, open)
	})
}

// Synthetic: source prefixes as NSG rules carry them.
func TestSourcesAdmitPublicAddress(t *testing.T) {
	for _, src := range [][]string{{"*"}, {"Internet"}, {"203.0.113.7"}, {"0.0.0.0/1"}, {"10.0.0.0/8", "198.51.100.0/24"}, {"2001:db8::/32"}, {"8.0.0.0/5"}} {
		assert.True(t, sourcesAdmitPublicAddress(src), "%v admits a public address", src)
	}
	for _, src := range [][]string{nil, {"VirtualNetwork"}, {"AzureLoadBalancer"}, {"10.1.0.0/16"}, {"192.168.1.10"}, {"172.16.0.0/12"}, {"fd00::/8"}, {"garbage"}} {
		assert.False(t, sourcesAdmitPublicAddress(src), "%v admits no public address", src)
	}
}

// effectiveNsgPayload is a NIC's effectiveNetworkSecurityGroups response with
// an NSG on the NIC, none on the subnet, and the security admin rules a Virtual
// Network Manager applies. Shape and rules from a live response on a running
// VM; IDs replaced and the long prefix lists cut.
const effectiveNsgPayload = `{"value":[
 {"networkSecurityGroup":{"id":"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/nsg1"},
  "association":{"networkInterface":{"id":"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1"}},
  "effectiveSecurityRules":[
   {"name":"securityRules/allow-ssh-any","protocol":"Tcp","sourcePortRange":"0-65535","destinationPortRange":"22-22","sourceAddressPrefix":"Internet","sourceAddressPrefixes":["Internet"],"expandedSourceAddressPrefix":["1.0.0.0/8","2.0.0.0/7"],"destinationAddressPrefix":"0.0.0.0/0","destinationAddressPrefixes":["0.0.0.0/0","::/0"],"access":"Allow","priority":200,"direction":"Inbound"},
   {"name":"defaultSecurityRules/DenyAllInBound","protocol":"All","sourcePortRange":"0-65535","destinationPortRange":"0-65535","sourceAddressPrefix":"0.0.0.0/0","sourceAddressPrefixes":["0.0.0.0/0","::/0"],"destinationAddressPrefix":"0.0.0.0/0","destinationAddressPrefixes":["0.0.0.0/0","::/0"],"access":"Deny","priority":65500,"direction":"Inbound"}]},
 {"networkSecurityGroup":{},
  "association":{"networkManager":{"id":"/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg/providers/Microsoft.Network/adminNetworkSecurityGroups/_admin","resourceGroup":"rg"}},
  "effectiveSecurityRules":[
   {"name":"securityRules/DefaultIPv6OutboundDeny","protocol":"All","sourcePortRange":"0-65535","destinationPortRange":"0-65535","sourceAddressPrefix":"::/0","sourceAddressPrefixes":["::/0"],"destinationAddressPrefix":"2603:1000:103::1d/128","destinationAddressPrefixes":["2603:1000:103::1d/128"],"access":"Deny","priority":0,"direction":"Outbound"}]}
]}`

// TestDecodeEffectiveNsgGroups checks that the entry of Virtual Network
// Manager admin rules is marked as such and the NSG entry is not.
func TestDecodeEffectiveNsgGroups(t *testing.T) {
	groups, err := decodeEffectiveNsgGroups(strings.NewReader(effectiveNsgPayload))
	require.NoError(t, err)
	require.Len(t, groups, 2)

	assert.True(t, strings.HasSuffix(groups[0].nsgID, "/networkSecurityGroups/nsg1"))
	assert.False(t, groups[0].adminRules)
	assert.Len(t, groups[0].rules, 2)

	assert.Empty(t, groups[1].nsgID)
	assert.True(t, groups[1].adminRules)
	assert.Len(t, groups[1].rules, 1)
}

// The connection of the test runtime reaches no Azure, so an answer proves that
// the peerings came from the network's own record.
//
// Measured: the shape of a peering in the virtual network list of a
// subscription, 2026-12-25. Names and ids are replaced.
func TestVirtualNetworkPeeringsFromItsRecord(t *testing.T) {
	const vnetID = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/a"
	const remoteID = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/b"

	var vn network.VirtualNetwork
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "`+vnetID+`",
		"name": "a",
		"properties": {"virtualNetworkPeerings": [{
			"id": "`+vnetID+`/virtualNetworkPeerings/a-to-b",
			"name": "a-to-b",
			"properties": {
				"peeringState": "Connected",
				"peeringSyncLevel": "FullyInSync",
				"provisioningState": "Succeeded",
				"remoteVirtualNetwork": {"id": "`+remoteID+`"},
				"allowVirtualNetworkAccess": true,
				"allowForwardedTraffic": true,
				"allowGatewayTransit": false,
				"useRemoteGateways": false
			}
		}]}
	}`), &vn))
	mqlVn, err := azureVirtualNetworkToMql(azureTestRuntime(), vn)
	require.NoError(t, err)

	got, err := mqlVn.peerings()
	require.NoError(t, err)
	require.Len(t, got, 1)
	peering := got[0].(*mqlAzureSubscriptionNetworkServiceVirtualNetworkPeering)
	assert.Equal(t, "a-to-b", peering.Name.Data)
	assert.Equal(t, "Connected", peering.PeeringState.Data)
	assert.True(t, peering.AllowForwardedTraffic.Data)
	assert.False(t, peering.AllowGatewayTransit.Data)
	assert.Equal(t, remoteID, peering.cacheRemoteVirtualNetworkId)
}

func TestVirtualNetworkKnowsWhetherItsRecordHadPeerings(t *testing.T) {
	// Measured: a virtual network without peerings lists an empty array,
	// 2026-12-25.
	mqlVn, err := azureVirtualNetworkToMql(azureTestRuntime(), network.VirtualNetwork{
		ID:         new("/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/none"),
		Properties: &network.VirtualNetworkPropertiesFormat{VirtualNetworkPeerings: []*network.VirtualNetworkPeering{}},
	})
	require.NoError(t, err)
	got, err := mqlVn.peerings()
	require.NoError(t, err)
	assert.Empty(t, got)

	// Synthetic: a record that leaves the peerings out says nothing about them,
	// so they still have to be asked for; no target showed this.
	mqlVn, err = azureVirtualNetworkToMql(azureTestRuntime(), network.VirtualNetwork{
		ID:         new("/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/unknown"),
		Properties: &network.VirtualNetworkPropertiesFormat{},
	})
	require.NoError(t, err)
	assert.False(t, mqlVn.hasPeerings)
}

// Synthetic: two regions with a flow log each and one that refuses.
func TestCollectWatcherFlowLogs(t *testing.T) {
	const nsgA = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/A"
	str := func(s string) plugin.TValue[string] { return plugin.TValue[string]{Data: s, State: plugin.StateIsSet} }
	flowLogs := map[string]*mqlAzureSubscriptionNetworkServiceWatcherFlowlog{
		"/Watchers/East": {TargetResourceId: str(nsgA)},
		// a flow log that names no target
		"/Watchers/West": {TargetResourceId: plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull}},
	}
	list := func(w *mqlAzureSubscriptionNetworkServiceWatcher) ([]any, error) {
		if flowLog, ok := flowLogs[w.Id.Data]; ok {
			return []any{flowLog}, nil
		}
		return nil, errors.New("refused")
	}
	watcher := func(id string) any { return &mqlAzureSubscriptionNetworkServiceWatcher{Id: str(id)} }

	got := collectWatcherFlowLogs([]any{watcher("/Watchers/East"), watcher("/Watchers/West")}, list)
	require.Len(t, got, 2)
	assert.Equal(t, []any{flowLogs["/Watchers/East"]}, got["/watchers/east"].flowLogs)
	assert.Equal(t, []any{flowLogs["/Watchers/West"]}, got["/watchers/west"].flowLogs)

	index, err := indexFlowLogsByTarget(got)
	require.NoError(t, err)
	require.Len(t, index, 1)
	assert.Same(t, flowLogs["/Watchers/East"], index[strings.ToLower(nsgA)])

	got = collectWatcherFlowLogs([]any{watcher("/Watchers/East"), watcher("/Watchers/Denied")}, list)
	assert.NoError(t, got["/watchers/east"].err, "a refused watcher does not fail the others")
	assert.Error(t, got["/watchers/denied"].err)
	_, err = indexFlowLogsByTarget(got)
	assert.Error(t, err, "a missing region must not read as a target without a flow log")
}

// Synthetic: the panic reaches the caller, which recovers from it.
func TestCollectWatcherFlowLogsHandsOnAPanic(t *testing.T) {
	watchers := []any{&mqlAzureSubscriptionNetworkServiceWatcher{}}
	assert.PanicsWithValue(t, "boom", func() {
		collectWatcherFlowLogs(watchers, func(*mqlAzureSubscriptionNetworkServiceWatcher) ([]any, error) { panic("boom") })
	})
}
