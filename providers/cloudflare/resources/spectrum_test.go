// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a TCP application with a fixed origin and static edge IPs, and a
// Worker-origin application with a port range on an origin hostname; no
// target showed this. Field names follow cloudflare-go's AppListResponse tags.
const spectrumAppsBody = `{"success":true,"errors":[],"messages":[],"result":[
	{"id":"app-ssh","dns":{"name":"ssh.example.com","type":"CNAME"},"protocol":"tcp/22","tls":"off",
	 "ip_firewall":false,"proxy_protocol":"v2","traffic_type":"direct","argo_smart_routing":true,
	 "edge_ips":{"type":"static","ips":["192.0.2.1","2001:db8::1"]},
	 "origin_direct":["tcp://198.51.100.10:22"],"virtual_network_id":"vnet-1",
	 "created_on":"2026-01-02T03:04:05Z","modified_on":"2026-02-03T04:05:06Z"},
	{"id":"app-worker","dns":{"name":"game.example.com","type":"ADDRESS"},"protocol":"tcp/1000-1001",
	 "tls":"flexible","traffic_type":"worker","origin_worker_id":"tag-abc",
	 "edge_ips":{"type":"dynamic","connectivity":"ipv4"},
	 "origin_dns":{"name":"origin.example.com"},"origin_port":"2000-2001","edge_alpn_protocols":["h2"],
	 "created_on":"2026-01-02T03:04:05Z","modified_on":"2026-01-02T03:04:05Z"}
]}`

func TestSpectrumApps(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)
	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/spectrum/apps", testZoneID), firstPageOnly(spectrumAppsBody))
	env.Mux.HandleFunc("/accounts/"+testAccountID+"/workers/scripts", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, `{"success":true,"errors":[],"messages":[],"result":[
			{"id":"other-script","tag":"tag-other"},{"id":"game-script","tag":"tag-abc"}]}`)
	})

	result, err := zone.spectrumApps()
	require.NoError(t, err)
	require.Len(t, result, 2)

	ssh := result[0].(*mqlCloudflareZoneSpectrumApp)
	assert.Equal(t, "ssh.example.com", ssh.DnsName.Data)
	assert.Equal(t, "CNAME", ssh.DnsType.Data)
	assert.Equal(t, "tcp/22", ssh.Protocol.Data)
	assert.Equal(t, "off", ssh.TlsMode.Data)
	assert.False(t, ssh.IpFirewall.IsNull())
	assert.False(t, ssh.IpFirewall.Data)
	assert.Equal(t, "v2", ssh.ProxyProtocol.Data)
	assert.Equal(t, "direct", ssh.TrafficType.Data)
	assert.True(t, ssh.ArgoSmartRouting.Data)
	assert.Equal(t, []any{"192.0.2.1", "2001:db8::1"}, ssh.EdgeIps.Data)
	assert.Equal(t, "static", ssh.EdgeIpType.Data)
	assert.True(t, ssh.EdgeIpConnectivity.IsNull())
	assert.Equal(t, []any{"tcp://198.51.100.10:22"}, ssh.OriginDirect.Data)
	assert.True(t, ssh.OriginDnsName.IsNull())
	assert.True(t, ssh.OriginPort.IsNull())
	assert.True(t, ssh.EdgeAlpnProtocols.IsNull())
	assert.Equal(t, 2, int(ssh.ModifiedOn.Data.Month()))
	w, err := ssh.originWorker()
	require.NoError(t, err)
	assert.Nil(t, w)

	game := result[1].(*mqlCloudflareZoneSpectrumApp)
	assert.Equal(t, "flexible", game.TlsMode.Data)
	assert.True(t, game.IpFirewall.IsNull())
	assert.True(t, game.EdgeIps.IsNull())
	assert.Equal(t, "ipv4", game.EdgeIpConnectivity.Data)
	assert.Equal(t, "origin.example.com", game.OriginDnsName.Data)
	assert.Equal(t, "2000-2001", game.OriginPort.Data)
	assert.Equal(t, []any{"h2"}, game.EdgeAlpnProtocols.Data)
	assert.True(t, game.OriginDirect.IsNull())

	// The origin names the script by tag, not by its name.
	w, err = game.originWorker()
	require.NoError(t, err)
	require.NotNil(t, w)
	assert.Equal(t, "game-script", w.Id.Data)
}

func TestSpectrumAppOriginPort(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want any
	}{
		{name: "number", raw: `{"origin_port":22}`, want: "22"},
		{name: "range", raw: `{"origin_port":"1000-2000"}`, want: "1000-2000"},
		{name: "null", raw: `{"origin_port":null}`, want: nil},
		{name: "absent", raw: `{}`, want: nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Synthetic: the two shapes the SDK's OriginPortUnion documents, plus
			// null and absent.
			rec, err := decodeSpectrumApp(tc.raw)
			require.NoError(t, err)
			assert.Equal(t, tc.want, rec.originPort().Value)
		})
	}
}

func TestSpectrumAppsWithoutSpectrumIsEmpty(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)
	// Synthetic: a zone whose plan lacks Spectrum answers 403 with the generic code.
	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/spectrum/apps", testZoneID), func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		jsonResponse(w, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`)
	})

	result, err := zone.spectrumApps()
	require.NoError(t, err)
	assert.Empty(t, result)
}

// Synthetic: the virtual network resolves through the owning account's
// listed tunnel virtual networks; an id the account does not list reads null.
func TestSpectrumAppVirtualNetwork(t *testing.T) {
	env := setupTestEnv(t)
	zone := createTestZone(t, env)
	env.Mux.HandleFunc(fmt.Sprintf("/zones/%s/spectrum/apps", testZoneID), firstPageOnly(spectrumAppsBody))
	env.Mux.HandleFunc("/accounts", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, loadFixture("accounts"))
	})
	env.Mux.HandleFunc(fmt.Sprintf("/accounts/%s/teamnet/virtual_networks", testAccountID), firstPageOnly(
		`{"success":true,"errors":[],"messages":[],"result":[{"id":"vnet-0","name":"other"},{"id":"vnet-1","name":"origin"}]}`))

	result, err := zone.spectrumApps()
	require.NoError(t, err)
	require.Len(t, result, 2)

	vnet, err := result[0].(*mqlCloudflareZoneSpectrumApp).virtualNetwork()
	require.NoError(t, err)
	require.NotNil(t, vnet)
	assert.Equal(t, "origin", vnet.Name.Data)

	game := result[1].(*mqlCloudflareZoneSpectrumApp)
	vnet, err = game.virtualNetwork()
	require.NoError(t, err)
	assert.Nil(t, vnet)
	assert.True(t, game.VirtualNetwork.IsNull())
}
