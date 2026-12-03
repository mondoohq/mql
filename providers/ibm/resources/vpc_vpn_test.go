// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/IBM/go-sdk-core/v5/core"
	"github.com/IBM/vpc-go-sdk/vpcv1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testVpnGateway = "0757-b0160e15-594a-4b1c-a44d-68c6be1f6d18"

// vpnClient answers the VPC VPN listings with the answers captured from
// us-east (testdata/vpn), read through the SDK the provider uses.
//
// Measured: IBM Cloud VPC us-east, API version 2025-06-01, 2026-12-03. The
// account, resource group, gateway public addresses and pre-shared keys are
// replaced.
func vpnClient(t *testing.T) *vpcv1.VpcV1 {
	t.Helper()
	files := map[string]string{
		"/ike_policies":   "testdata/vpn/ike_policies.json",
		"/ipsec_policies": "testdata/vpn/ipsec_policies.json",
		"/vpn_gateways":   "testdata/vpn/vpn_gateways.json",
		"/vpn_gateways/" + testVpnGateway + "/connections": "testdata/vpn/connections.json",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f, ok := files[r.URL.Path]
		if !ok {
			t.Errorf("unexpected request %s", r.URL)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		b, err := os.ReadFile(f)
		require.NoError(t, err)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	c, err := vpcv1.NewVpcV1(&vpcv1.VpcV1Options{Authenticator: &core.NoAuthAuthenticator{}, URL: srv.URL})
	require.NoError(t, err)
	return c
}

func TestIkePolicyArgs(t *testing.T) {
	pager, err := vpnClient(t).NewIkePoliciesPager(&vpcv1.ListIkePoliciesOptions{})
	require.NoError(t, err)
	items, err := pager.GetAll()
	require.NoError(t, err)
	byName := map[string]vpcv1.IkePolicy{}
	for _, p := range items {
		byName[derefStr(p.Name)] = p
	}
	require.Len(t, byName, 3)

	// Measured: an IKEv2 policy with several algorithms each. The deprecated
	// singular fields read "multiple" and 65535 here; the lists keep the
	// negotiation order.
	multi := ikePolicyArgs("us-east", byName["mqlv-ike-multi"])
	assert.Equal(t, "ibm.vpc.ikePolicy/us-east/r014-c6ef26e6-ad56-4c03-9da9-3f61c1127cfc", multi["__id"].Value)
	assert.Equal(t, []any{"sha512", "sha256"}, multi["authenticationAlgorithms"].Value)
	assert.Equal(t, []any{"aes256", "aes128"}, multi["encryptionAlgorithms"].Value)
	assert.Equal(t, []any{int64(31), int64(14)}, multi["dhGroups"].Value)
	assert.Equal(t, int64(2), multi["ikeVersion"].Value)
	assert.Equal(t, int64(86400), multi["keyLifetime"].Value)
	assert.Equal(t, "main", multi["negotiationMode"].Value)
	assert.Equal(t, "us-east", multi["region"].Value)
	assert.NotNil(t, multi["createdAt"].Value)

	// Measured: an IKEv1 policy, which IBM Cloud limits to one algorithm each.
	v1 := ikePolicyArgs("us-east", byName["mqlv-ike-v1"])
	assert.Equal(t, int64(1), v1["ikeVersion"].Value)
	assert.Equal(t, []any{"sha256"}, v1["authenticationAlgorithms"].Value)
	assert.Equal(t, []any{"aes128"}, v1["encryptionAlgorithms"].Value)
	assert.Equal(t, []any{int64(14)}, v1["dhGroups"].Value)
	assert.Equal(t, int64(3600), v1["keyLifetime"].Value)

	strong := ikePolicyArgs("us-east", byName["mqlv-ike-strong"])
	assert.Equal(t, []any{"sha384"}, strong["authenticationAlgorithms"].Value)
	assert.Equal(t, []any{int64(20)}, strong["dhGroups"].Value)
}

func TestIpsecPolicyArgs(t *testing.T) {
	pager, err := vpnClient(t).NewIpsecPoliciesPager(&vpcv1.ListIpsecPoliciesOptions{})
	require.NoError(t, err)
	items, err := pager.GetAll()
	require.NoError(t, err)
	byName := map[string]vpcv1.IPsecPolicy{}
	for _, p := range items {
		byName[derefStr(p.Name)] = p
	}
	require.Len(t, byName, 2)

	// Measured: AES-GCM, so authentication is disabled; PFS with group 20.
	gcm := ipsecPolicyArgs("us-east", byName["mqlv-ipsec-gcm"])
	assert.Equal(t, "ibm.vpc.ipsecPolicy/us-east/r014-ddef75c0-f1d8-4568-9b35-a0766b3d9a59", gcm["__id"].Value)
	assert.Equal(t, []any{"disabled"}, gcm["authenticationAlgorithms"].Value)
	assert.Equal(t, []any{"aes256gcm16"}, gcm["encryptionAlgorithms"].Value)
	assert.Equal(t, []any{"group_20"}, gcm["pfsGroups"].Value)
	assert.Equal(t, int64(3600), gcm["keyLifetime"].Value)
	assert.Equal(t, "tunnel", gcm["encapsulationMode"].Value)
	assert.Equal(t, "esp", gcm["transformProtocol"].Value)

	// Measured: PFS turned off.
	nopfs := ipsecPolicyArgs("us-east", byName["mqlv-ipsec-nopfs"])
	assert.Equal(t, []any{"disabled"}, nopfs["pfsGroups"].Value)
	assert.Equal(t, []any{"sha256"}, nopfs["authenticationAlgorithms"].Value)
	assert.Equal(t, []any{"aes128"}, nopfs["encryptionAlgorithms"].Value)
	assert.Equal(t, int64(7200), nopfs["keyLifetime"].Value)
}

func TestVpnGatewayArgs(t *testing.T) {
	pager, err := vpnClient(t).NewVPNGatewaysPager(&vpcv1.ListVPNGatewaysOptions{})
	require.NoError(t, err)
	items, err := pager.GetAll()
	require.NoError(t, err)
	require.Len(t, items, 1)

	// Measured: a route-based gateway with two members.
	var g vpnGateway
	require.NoError(t, asJSON(items[0], &g))
	args := vpnGatewayArgs("us-east", g)
	assert.Equal(t, "ibm.vpc.vpnGateway/crn:v1:bluemix:public:is:us-east:a/acc::vpn:"+testVpnGateway, args["__id"].Value)
	assert.Equal(t, testVpnGateway, args["id"].Value)
	assert.Equal(t, "mqlv-vpn", args["name"].Value)
	assert.Equal(t, "route", args["mode"].Value)
	assert.Equal(t, "ok", args["healthState"].Value)
	assert.Equal(t, "stable", args["lifecycleState"].Value)
	assert.ElementsMatch(t, []any{"192.0.2.1", "192.0.2.2"}, args["publicIps"].Value)
	assert.NotNil(t, args["createdAt"].Value)
	assert.Equal(t, "rg-default", g.ResourceGroup.id())
	assert.Equal(t, "0757-1fb0db1f-de15-41cc-a23a-a51d6f6607b8", g.Subnet.id())
	assert.Equal(t, "r014-929ab543-8232-476f-baeb-8be14662b9e3", g.VPC.id())
}

func TestVpnConnectionArgs(t *testing.T) {
	id := testVpnGateway
	pager, err := vpnClient(t).NewVPNGatewayConnectionsPager(&vpcv1.ListVPNGatewayConnectionsOptions{VPNGatewayID: &id})
	require.NoError(t, err)
	items, err := pager.GetAll()
	require.NoError(t, err)
	byName := map[string]vpnConnection{}
	for _, it := range items {
		var c vpnConnection
		require.NoError(t, asJSON(it, &c))
		byName[c.Name] = c
	}
	require.Len(t, byName, 2)

	// Measured: a connection with its own IKE and IPsec policies, answering
	// only the peer, with dead peer detection set to hold.
	pol := byName["mqlv-conn-policies"]
	args := vpnConnectionArgs("gw-crn", pol)
	assert.Equal(t, "ibm.vpc.vpnGateway.connection/gw-crn/0757-2fd2c6ea-4714-4718-a47e-8e91bdd5ab3d", args["__id"].Value)
	assert.Equal(t, "route", args["mode"].Value)
	assert.Equal(t, "down", args["status"].Value)
	assert.Equal(t, true, args["adminStateUp"].Value)
	assert.Equal(t, "psk", args["authenticationMode"].Value)
	assert.Equal(t, "peer_only", args["establishMode"].Value)
	assert.Equal(t, "203.0.113.10", args["peerAddress"].Value)
	assert.Equal(t, "", args["peerFqdn"].Value)
	assert.Equal(t, "hold", args["deadPeerDetectionAction"].Value)
	assert.NotNil(t, args["createdAt"].Value)
	assert.Equal(t, "r014-73ecaa5c-0b60-430c-9924-a5ba3c350888", pol.IkePolicy.id())
	assert.Equal(t, "r014-ddef75c0-f1d8-4568-9b35-a0766b3d9a59", pol.IpsecPolicy.id())

	// Measured: a connection without policies negotiates automatically, and is
	// administratively down.
	auto := byName["mqlv-conn-auto"]
	args = vpnConnectionArgs("gw-crn", auto)
	assert.Equal(t, false, args["adminStateUp"].Value)
	assert.Equal(t, "bidirectional", args["establishMode"].Value)
	assert.Equal(t, "198.51.100.20", args["peerAddress"].Value)
	assert.Equal(t, "restart", args["deadPeerDetectionAction"].Value)
	assert.Equal(t, "", auto.IkePolicy.id())
	assert.Equal(t, "", auto.IpsecPolicy.id())

	for _, v := range args {
		if s, ok := v.Value.(string); ok {
			assert.False(t, strings.Contains(s, "secret"), "the pre-shared key is never read")
		}
	}
}

func TestVpnConnectionArgsPeerByFqdn(t *testing.T) {
	// Synthetic: a peer set by FQDN and no dead peer detection block; no
	// target showed this.
	var c vpnConnection
	require.NoError(t, asJSON(map[string]any{
		"id": "c1", "name": "fqdn", "mode": "policy", "status": "up",
		"peer": map[string]any{"type": "fqdn", "fqdn": "vpn.example.com"},
	}, &c))
	args := vpnConnectionArgs("gw", c)
	assert.Equal(t, "", args["peerAddress"].Value)
	assert.Equal(t, "vpn.example.com", args["peerFqdn"].Value)
	assert.Nil(t, args["deadPeerDetectionAction"].Value)
	assert.Nil(t, args["adminStateUp"].Value, "an absent flag is null, not false")
	assert.Nil(t, args["createdAt"].Value)
}

func TestIdRef(t *testing.T) {
	var r *idRef
	assert.Equal(t, "", r.id())
	assert.Equal(t, "x", (&idRef{ID: "x"}).id())
}
