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

// floatingIPRoutes adds floating IPs to networkRoutes. GRA11 has one on the
// public load balancer (the load balancer names it; the entity id is a port
// id), one on the instance i-db named by its id, one on the instance i-web
// named only by the address of its port, and one attached to nothing, whose
// region the API leaves out. SBG5 has no network service (400) and GRA fails
// with 500, which is a partial result.
// Synthetic: from the cloud.json API schema (cloud.project.FloatingIp,
// cloud.project.floatingIp.AssociatedEntity); no target showed this.
func floatingIPRoutes() map[string]apiRoute {
	r := networkRoutes()
	p := "/cloud/project/" + testProject
	r[p+"/region/GRA11/floatingip"] = ok(`[
		{"id":"fip-1","ip":"51.0.0.99","networkId":"ext-net","region":"GRA11","status":"active",
		 "associatedEntity":{"id":"port-lb","ip":"10.0.0.20","type":"loadbalancer","gatewayId":"gw-1"}},
		{"id":"fip-2","ip":"51.0.0.100","networkId":"ext-net","region":"GRA11","status":"active",
		 "associatedEntity":{"id":"i-db","ip":"10.0.0.6","type":"instance","gatewayId":"gw-1"}},
		{"id":"fip-3","ip":"51.0.0.101","networkId":"ext-net","region":"GRA11","status":"error",
		 "associatedEntity":{"id":"port-9","ip":"10.0.0.5","type":"instance","gatewayId":"gw-gone"}},
		{"id":"fip-4","ip":"51.0.0.102","networkId":"ext-net","region":null,"status":"down","associatedEntity":null}]`)
	r[p+"/region/SBG5/floatingip"] = status(400, `{"class":"Client::BadRequest","message":"Network is not available in region SBG5"}`)
	r[p+"/region/GRA/floatingip"] = status(500, `{"class":"Server::InternalServerError","message":"Internal server error"}`)
	return r
}

func TestFloatingIPs(t *testing.T) {
	runtime, api := newTestRuntime(t, floatingIPRoutes())
	p := newProject(t, runtime)
	fips := p.GetFloatingIps()
	require.NoError(t, fips.Error, "a region without the network service and a failing region are skipped, not fatal")
	require.Len(t, fips.Data, 4)

	onLB := fips.Data[0].(*mqlOvhcloudCloudProjectFloatingIp)
	assert.Equal(t, "fip-1", onLB.Id.Data)
	assert.Equal(t, "51.0.0.99", onLB.Ip.Data)
	assert.Equal(t, "GRA11", onLB.Region.Data)
	assert.Equal(t, "active", onLB.Status.Data)
	assert.True(t, onLB.Associated.Data)
	assert.Equal(t, "loadbalancer", onLB.AssociatedType.Data)
	assert.Equal(t, "10.0.0.20", onLB.AssociatedIp.Data)
	lb := onLB.GetLoadBalancer()
	require.NoError(t, lb.Error)
	require.NotNil(t, lb.Data)
	assert.Equal(t, "lb-pub", lb.Data.Id.Data)
	inst := onLB.GetInstance()
	require.NoError(t, inst.Error)
	assert.True(t, inst.IsNull(), "a floating IP on a load balancer is on no instance")
	gw := onLB.GetGateway()
	require.NoError(t, gw.Error)
	require.NotNil(t, gw.Data)
	assert.Equal(t, "edge", gw.Data.Name.Data)

	byID := fips.Data[1].(*mqlOvhcloudCloudProjectFloatingIp)
	inst = byID.GetInstance()
	require.NoError(t, inst.Error)
	require.NotNil(t, inst.Data)
	assert.Equal(t, "db-1", inst.Data.Name.Data)
	lb = byID.GetLoadBalancer()
	require.NoError(t, lb.Error)
	assert.True(t, lb.IsNull())

	byAddr := fips.Data[2].(*mqlOvhcloudCloudProjectFloatingIp)
	assert.Equal(t, "error", byAddr.Status.Data)
	inst = byAddr.GetInstance()
	require.NoError(t, inst.Error)
	require.NotNil(t, inst.Data)
	assert.Equal(t, "web-1", inst.Data.Name.Data)
	gw = byAddr.GetGateway()
	require.NoError(t, gw.Error)
	assert.True(t, gw.IsNull(), "a gateway id that names no listed gateway is null")

	free := fips.Data[3].(*mqlOvhcloudCloudProjectFloatingIp)
	assert.Equal(t, "GRA11", free.Region.Data, "a record without a region takes the region it was listed in")
	assert.Equal(t, "down", free.Status.Data)
	assert.False(t, free.Associated.Data)
	assert.True(t, free.AssociatedType.IsNull())
	assert.True(t, free.AssociatedIp.IsNull())
	inst = free.GetInstance()
	require.NoError(t, inst.Error)
	assert.True(t, inst.IsNull())
	lb = free.GetLoadBalancer()
	require.NoError(t, lb.Error)
	assert.True(t, lb.IsNull())
	gw = free.GetGateway()
	require.NoError(t, gw.Error)
	assert.True(t, gw.IsNull())

	// The reverse edge reads the same lists: no second call per instance.
	instances := p.GetInstances()
	require.NoError(t, instances.Error)
	web := instances.Data[0].(*mqlOvhcloudCloudProjectInstance).GetFloatingIps()
	require.NoError(t, web.Error)
	require.Len(t, web.Data, 1)
	assert.Same(t, byAddr, web.Data[0])
	db := instances.Data[1].(*mqlOvhcloudCloudProjectInstance).GetFloatingIps()
	require.NoError(t, db.Error)
	require.Len(t, db.Data, 1)
	assert.Same(t, byID, db.Data[0])
	assert.Equal(t, 1, api.hitCount("/cloud/project/"+testProject+"/region/GRA11/floatingip"))
	assert.Equal(t, 1, api.hitCount("/cloud/project/"+testProject+"/instance"))
}

func TestInstanceWithoutFloatingIP(t *testing.T) {
	// Synthetic: a project whose only floating IP is attached to nothing; no
	// target showed this.
	routes := floatingIPRoutes()
	routes["/cloud/project/"+testProject+"/region/GRA11/floatingip"] = ok(`[{"id":"fip-4","ip":"51.0.0.102","region":"GRA11","status":"down","associatedEntity":null}]`)
	runtime, _ := newTestRuntime(t, routes)
	instances := newProject(t, runtime).GetInstances()
	require.NoError(t, instances.Error)
	fips := instances.Data[0].(*mqlOvhcloudCloudProjectInstance).GetFloatingIps()
	require.NoError(t, fips.Error)
	assert.Empty(t, fips.Data)
}

func TestFloatingIPInstanceIDs(t *testing.T) {
	// Synthetic: the two readings of associatedEntity.id (instance id in
	// OVHcloud's CLI, port id in the API model) and their edge cases; no
	// target showed this.
	instances := []instanceAddrs{
		{id: "i-1", region: "GRA11", ips: []string{"10.0.0.5", "51.0.0.10"}},
		{id: "i-2", region: "GRA11", ips: []string{"10.0.0.6", "10.9.0.1"}},
		{id: "i-3", region: "GRA11", ips: []string{"10.9.0.1", ""}},
		{id: "i-4", region: "SBG5", ips: []string{"10.0.0.5"}},
	}
	entity := func(id, ip, kind string) *floatingIPEntity {
		return &floatingIPEntity{ID: id, IP: ip, Type: kind}
	}
	fips := []floatingIPRecord{
		{ID: "by-id", Region: "GRA11", AssociatedEntity: entity("i-2", "10.0.0.5", "instance")},
		{ID: "by-addr", Region: "GRA11", AssociatedEntity: entity("port-1", "10.0.0.5", "instance")},
		{ID: "other-region", Region: "SBG5", AssociatedEntity: entity("port-2", "10.0.0.5", "instance")},
		{ID: "ambiguous", Region: "GRA11", AssociatedEntity: entity("port-3", "10.9.0.1", "instance")},
		{ID: "no-match", Region: "GRA11", AssociatedEntity: entity("port-4", "10.0.0.99", "instance")},
		{ID: "wrong-region", Region: "BHS5", AssociatedEntity: entity("port-5", "10.0.0.5", "instance")},
		{ID: "no-addr", Region: "GRA11", AssociatedEntity: entity("port-6", "", "instance")},
		{ID: "lb", Region: "GRA11", AssociatedEntity: entity("i-1", "10.0.0.5", "loadbalancer")},
		{ID: "free", Region: "GRA11"},
	}
	assert.Equal(t, map[string]string{
		"GRA11/by-id":       "i-2", // the id wins over the address, which is i-1's
		"GRA11/by-addr":     "i-1",
		"SBG5/other-region": "i-4",
	}, floatingIPInstanceIDs(fips, instances))
}

func TestFloatingIPLoadBalancer(t *testing.T) {
	// Synthetic: the load balancer names the floating IP
	// (cloud.loadbalancing.LoadBalancer floatingIp.id), or the floating IP
	// names the load balancer; no target showed this.
	onLB := &floatingIPEntity{ID: "lb-1", Type: "loadbalancer"}
	onPort := &floatingIPEntity{ID: "port-1", Type: "loadbalancer"}
	onInstance := &floatingIPEntity{ID: "lb-1", Type: "instance"}
	assert.True(t, floatingIPLoadBalancer("fip-1", onPort, "lb-1", "fip-1"))
	assert.True(t, floatingIPLoadBalancer("fip-1", onLB, "lb-1", ""))
	assert.False(t, floatingIPLoadBalancer("fip-1", onPort, "lb-1", "fip-2"))
	assert.False(t, floatingIPLoadBalancer("fip-1", onInstance, "lb-1", ""))
	assert.False(t, floatingIPLoadBalancer("", onPort, "lb-1", ""), "a load balancer without a floating IP matches no floating IP")
	assert.False(t, floatingIPLoadBalancer("fip-1", &floatingIPEntity{Type: "loadbalancer"}, "", ""))
}
