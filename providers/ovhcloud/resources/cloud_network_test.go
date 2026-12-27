// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// networkRoutes adds load balancers, listeners and gateways to cloudRoutes.
// GRA11 has a public load balancer with a plain HTTP listener open to anyone
// and a terminatedHTTPS listener restricted to a range, and a private one;
// SBG5 does not offer load balancing (400); GRA fails with 500, which is a
// partial result. The gateway edge has two interfaces on the same private
// network, one named by its regional OpenStack id and one by its vRack id.
// Synthetic: from https://eu.api.ovh.com/1.0/cloud.json
// (cloud.loadbalancing.LoadBalancer, cloud.loadbalancing.Listener,
// cloud.network.Gateway); no target showed this.
func networkRoutes() map[string]apiRoute {
	r := cloudRoutes()
	p := "/cloud/project/" + testProject
	r[p+"/region/GRA11/loadbalancing/loadbalancer"] = ok(`[
		{"id":"lb-pub","name":"web","region":"GRA11","operatingStatus":"online","provisioningStatus":"active",
		 "vipAddress":"10.0.0.20","vipNetworkId":"net-os-gra11","vipSubnetId":"sub-1","flavorId":"fl-s",
		 "floatingIp":{"id":"fip-1","ip":"51.0.0.99"},"createdAt":"2024-01-01T00:00:00Z","updatedAt":"2024-01-02T00:00:00Z"},
		{"id":"lb-priv","name":"internal","region":"GRA11","operatingStatus":"online","provisioningStatus":"active",
		 "vipAddress":"10.0.0.21","vipNetworkId":"net-unknown","vipSubnetId":"sub-1","flavorId":"fl-s",
		 "floatingIp":null,"createdAt":"2024-01-01T00:00:00Z","updatedAt":"2024-01-01T00:00:00Z"}]`)
	r[p+"/region/SBG5/loadbalancing/loadbalancer"] = status(400, `{"class":"Client::BadRequest","message":"Load balancing is not available in region SBG5"}`)
	r[p+"/region/GRA/loadbalancing/loadbalancer"] = status(500, `{"class":"Server::InternalServerError","message":"Internal server error"}`)
	r[p+"/region/GRA11/loadbalancing/listener"] = ok(`[
		{"id":"ls-http","name":"http","description":null,"protocol":"http","port":80,"allowedCidrs":null,"tlsVersions":null,
		 "certificateId":null,"loadBalancerIds":["lb-pub"],"operatingStatus":"online","provisioningStatus":"active"},
		{"id":"ls-tls","name":"tls","description":"web","protocol":"terminatedHTTPS","port":443,"allowedCidrs":["203.0.113.0/24"],
		 "tlsVersions":["TLSv1.2","TLSv1.3"],"certificateId":"cert-1","loadBalancerIds":["lb-pub"],"operatingStatus":"online","provisioningStatus":"active"},
		{"id":"ls-int","name":"tcp","protocol":"tcp","port":5432,"allowedCidrs":["10.0.0.0/16"],"loadBalancerIds":["lb-priv"]}]`)
	r[p+"/region/GRA11/gateway"] = ok(`[
		{"id":"gw-1","name":"edge","region":"GRA11","model":"s","status":"active","type":"standard",
		 "externalInformation":{"ips":[{"ip":"51.0.0.50","subnetId":"ext-sub"}],"networkId":"ext-net","snatEnabled":true},
		 "interfaces":[{"id":"if-1","ip":"10.0.0.1","networkId":"net-os-gra11","subnetId":"sub-1"},
		               {"id":"if-2","ip":"10.1.0.1","networkId":"net-unknown","subnetId":"sub-2"},
		               {"id":"if-3","ip":"10.0.1.1","networkId":"pn-123456_10","subnetId":"sub-3"}]}]`)
	r[p+"/region/SBG5/gateway"] = ok(`[
		{"id":"gw-2","name":"isolated","region":"SBG5","model":"m","status":"down","externalInformation":null,"interfaces":[]}]`)
	r[p+"/region/GRA/gateway"] = status(404, `{"class":"Client::NotFound","message":"Not found"}`)
	return r
}

func TestLoadBalancers(t *testing.T) {
	runtime, api := newTestRuntime(t, networkRoutes())
	lbs := newProject(t, runtime).GetLoadBalancers()
	require.NoError(t, lbs.Error, "a region without load balancing and a failing region are skipped, not fatal")
	require.Len(t, lbs.Data, 2)

	pub := lbs.Data[0].(*mqlOvhcloudCloudProjectLoadBalancer)
	assert.True(t, pub.IsPublic.Data)
	assert.Equal(t, "51.0.0.99", pub.FloatingIp.Data)
	net := pub.GetPrivateNetwork()
	require.NoError(t, net.Error)
	require.NotNil(t, net.Data)
	assert.Equal(t, "backend", net.Data.Name.Data)

	listeners := pub.GetListeners()
	require.NoError(t, listeners.Error)
	require.Len(t, listeners.Data, 2)
	http := listeners.Data[0].(*mqlOvhcloudCloudProjectLoadBalancerListener)
	assert.True(t, http.IsPlainHttp.Data)
	assert.Empty(t, http.AllowedCidrs.Data)
	assert.False(t, http.HasCertificate.Data)
	tls := listeners.Data[1].(*mqlOvhcloudCloudProjectLoadBalancerListener)
	assert.False(t, tls.IsPlainHttp.Data)
	assert.True(t, tls.HasCertificate.Data)
	assert.Equal(t, []any{"TLSv1.2", "TLSv1.3"}, tls.TlsVersions.Data)
	assert.Equal(t, int64(443), tls.Port.Data)

	priv := lbs.Data[1].(*mqlOvhcloudCloudProjectLoadBalancer)
	assert.False(t, priv.IsPublic.Data)
	assert.Equal(t, "", priv.FloatingIp.Data)
	net = priv.GetPrivateNetwork()
	require.NoError(t, net.Error)
	assert.True(t, priv.PrivateNetwork.IsNull())
	listeners = priv.GetListeners()
	require.NoError(t, listeners.Error)
	require.Len(t, listeners.Data, 1)
	assert.Equal(t, "tcp", listeners.Data[0].(*mqlOvhcloudCloudProjectLoadBalancerListener).Protocol.Data)

	// Both load balancers' listeners came from one read of the region.
	assert.Equal(t, 1, api.hitCount("/cloud/project/"+testProject+"/region/GRA11/loadbalancing/listener"))
}

func TestIsPlainHTTPListener(t *testing.T) {
	// Synthetic: cloud.loadbalancing.ListenerProtocolEnum values (cloud.json); no target showed this.
	assert.True(t, isPlainHTTPListener("http"))
	for _, p := range []string{"https", "terminatedHTTPS", "tcp", "udp", "sctp", "prometheus", ""} {
		assert.False(t, isPlainHTTPListener(p), p)
	}
}

func TestListenersFor(t *testing.T) {
	// Synthetic: a listener can serve several load balancers; no target showed this.
	recs := []listenerRecord{
		{ID: "a", LoadBalancerIDs: []string{"lb-1"}},
		{ID: "b", LoadBalancerIDs: []string{"lb-2", "lb-1"}},
		{ID: "c", LoadBalancerIDs: nil},
	}
	got := listenersFor(recs, "lb-1")
	require.Len(t, got, 2)
	assert.Equal(t, "a", got[0].ID)
	assert.Equal(t, "b", got[1].ID)
	assert.Empty(t, listenersFor(recs, "lb-3"))
}

func TestGateways(t *testing.T) {
	runtime, _ := newTestRuntime(t, networkRoutes())
	gws := newProject(t, runtime).GetGateways()
	require.NoError(t, gws.Error)
	require.Len(t, gws.Data, 2)

	edge := gws.Data[0].(*mqlOvhcloudCloudProjectGateway)
	assert.Equal(t, []any{"51.0.0.50"}, edge.ExternalIps.Data)
	assert.True(t, edge.SnatEnabled.Data)
	require.Len(t, edge.Interfaces.Data, 3)
	nets := edge.GetPrivateNetworks()
	require.NoError(t, nets.Error)
	// if-1 (regional OpenStack id) and if-3 (vRack id) are on the same
	// network, which is listed once; if-2 is on an unknown network.
	require.Len(t, nets.Data, 1)
	assert.Equal(t, "backend", nets.Data[0].(*mqlOvhcloudCloudProjectPrivateNetwork).Name.Data)

	isolated := gws.Data[1].(*mqlOvhcloudCloudProjectGateway)
	assert.Empty(t, isolated.ExternalIps.Data)
	assert.False(t, isolated.SnatEnabled.Data)
	nets = isolated.GetPrivateNetworks()
	require.NoError(t, nets.Error)
	assert.Empty(t, nets.Data)
}

func TestGatewaysPages(t *testing.T) {
	// Synthetic: 52 gateways in one region, over two pages. The second page
	// starts with a gateway of the first, which must not be listed twice. No
	// target showed this.
	page := func(from, to int) string {
		recs := make([]string, 0, to-from)
		for i := from; i < to; i++ {
			recs = append(recs, fmt.Sprintf(`{"id":"gw-%d","name":"n%d","region":"GRA11"}`, i, i))
		}
		return "[" + strings.Join(recs, ",") + "]"
	}
	routes := networkRoutes()
	path := "/cloud/project/" + testProject + "/region/GRA11/gateway"
	routes[path] = ok(page(0, 50))
	routes[path+"?marker=gw-49"] = ok(page(49, 52))
	routes["/cloud/project/"+testProject+"/region/SBG5/gateway"] = ok(`[]`)
	runtime, api := newTestRuntime(t, routes)
	gws := newProject(t, runtime).GetGateways()
	require.NoError(t, gws.Error)
	require.Len(t, gws.Data, 52)
	assert.Equal(t, "gw-51", gws.Data[51].(*mqlOvhcloudCloudProjectGateway).Id.Data)
	assert.Equal(t, 1, api.hitCount(path+"?marker=gw-51"), "the walk ends at the first page without a new gateway")
}

func TestGatewaysIgnoredMarker(t *testing.T) {
	// Synthetic: an API that answers every marker with the first page. The walk
	// must end, and list each gateway once. No target showed this.
	routes := networkRoutes()
	path := "/cloud/project/" + testProject + "/region/SBG5/gateway"
	routes[path+"?marker=gw-2"] = routes[path]
	runtime, _ := newTestRuntime(t, routes)
	gws := newProject(t, runtime).GetGateways()
	require.NoError(t, gws.Error)
	assert.Len(t, gws.Data, 2)
}
