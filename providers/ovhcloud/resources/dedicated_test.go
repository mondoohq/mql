// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dedicatedRoutes answers two servers: one booting into rescue mode, one
// without a boot id.
// Synthetic: from https://eu.api.ovh.com/1.0/dedicated/server.json
// (dedicated.server.DedicatedWithIAM, dedicated.server.Netboot); no target
// showed this.
func dedicatedRoutes() map[string]apiRoute {
	return map[string]apiRoute{
		"/dedicated/server": ok(`["ns1.ip-1-2-3.eu","ns2.ip-1-2-4.eu"]`),
		"/dedicated/server/ns1.ip-1-2-3.eu": ok(`{"name":"ns1.ip-1-2-3.eu","serverId":12345,"ip":"192.0.2.10",
			"reverse":"ns1.ip-1-2-3.eu","os":"debian12_64","state":"ok","powerState":"poweron","monitoring":false,
			"noIntervention":false,"professionalUse":false,"supportLevel":"pro","datacenter":"gra3","region":"eu-west-gra",
			"availabilityZone":"eu-west-gra-a","commercialRange":"advance","rack":"G123","linkSpeed":1000,
			"rescueMail":null,"rescueSshKey":"ssh-ed25519 AAAA rescue","bootId":1122,"bootScript":null,
			"iam":{"id":"s1","urn":"urn:v1:eu:resource:dedicatedServer:ns1.ip-1-2-3.eu","displayName":"web-bm-1","tags":{"env":"prod"}}}`),
		"/dedicated/server/ns1.ip-1-2-3.eu/boot/1122": ok(`{"bootId":1122,"bootType":"rescue","description":"Rescue","kernel":"rescue64-pro"}`),
		"/dedicated/server/ns2.ip-1-2-4.eu": ok(`{"name":"ns2.ip-1-2-4.eu","serverId":12346,"ip":"192.0.2.11",
			"reverse":null,"os":"none_64","state":"hacked","powerState":"poweroff","monitoring":true,"bootId":null,"linkSpeed":null}`),
	}
}

func TestDedicatedServers(t *testing.T) {
	runtime, _ := newTestRuntime(t, dedicatedRoutes())
	servers := newRoot(t, runtime).GetDedicatedServers()
	require.NoError(t, servers.Error)
	require.Len(t, servers.Data, 2)

	s1 := servers.Data[0].(*mqlOvhcloudDedicatedServer)
	assert.Equal(t, "web-bm-1", s1.DisplayName.Data)
	assert.Equal(t, int64(12345), s1.ServerId.Data)
	assert.Equal(t, "debian12_64", s1.Os.Data)
	assert.False(t, s1.MonitoringEnabled.Data)
	assert.Equal(t, int64(1000), s1.LinkSpeed.Data)
	boot := s1.GetBootType()
	require.NoError(t, boot.Error)
	assert.Equal(t, "rescue", boot.Data)
	rescue := s1.GetIsInRescueMode()
	require.NoError(t, rescue.Error)
	assert.True(t, rescue.Data)

	s2 := servers.Data[1].(*mqlOvhcloudDedicatedServer)
	assert.Equal(t, "hacked", s2.State.Data)
	assert.True(t, s2.LinkSpeed.IsNull())
	boot = s2.GetBootType()
	require.NoError(t, boot.Error)
	assert.True(t, s2.BootType.IsNull())
}

func TestDedicatedServerIPsAndInterfaces(t *testing.T) {
	// Synthetic: from https://eu.api.ovh.com/1.0/dedicated/server.json
	// (ipBlock[], dedicated.networkInterfaceController.NetworkInterfaceController);
	// no target showed this.
	routes := dedicatedRoutes()
	s := "/dedicated/server/ns1.ip-1-2-3.eu"
	routes[s+"/ips"] = ok(`["192.0.2.10/32","2001:db8:1::/64"]`)
	// The third controller was removed between the list and the detail read
	// and answers 404.
	routes[s+"/networkInterfaceController"] = ok(`["aa:bb:cc:00:00:01","aa:bb:cc:00:00:02","aa:bb:cc:00:00:03"]`)
	routes[s+"/networkInterfaceController/aa:bb:cc:00:00:01"] = ok(`{"mac":"aa:bb:cc:00:00:01","linkType":"public","virtualNetworkInterface":null}`)
	routes[s+"/networkInterfaceController/aa:bb:cc:00:00:02"] = ok(`{"mac":"aa:bb:cc:00:00:02","linkType":"private","virtualNetworkInterface":"5b1c0e2a-0000-4000-8000-000000000002"}`)
	runtime, _ := newTestRuntime(t, routes)
	servers := newRoot(t, runtime).GetDedicatedServers()
	require.NoError(t, servers.Error)
	srv := servers.Data[0].(*mqlOvhcloudDedicatedServer)

	ips := srv.GetIps()
	require.NoError(t, ips.Error)
	assert.Equal(t, []any{"192.0.2.10/32", "2001:db8:1::/64"}, ips.Data)

	ifaces := srv.GetNetworkInterfaces()
	require.NoError(t, ifaces.Error)
	require.Len(t, ifaces.Data, 2)
	assert.Equal(t, map[string]any{"mac": "aa:bb:cc:00:00:01", "linkType": "public", "virtualNetworkInterface": nil}, ifaces.Data[0])
	assert.Equal(t, "private", ifaces.Data[1].(map[string]any)["linkType"])
}
