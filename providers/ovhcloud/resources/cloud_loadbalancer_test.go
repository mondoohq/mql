// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// loadBalancingRoutes adds pools, members, health monitors and layer 7
// policies to networkRoutes. The public load balancer lb-pub has an HTTP pool
// with a monitor and two members and an HTTPS pool without a monitor; its
// plain HTTP listener has a redirect to HTTPS and a redirect to the HTTPS
// pool. The private load balancer lb-priv has a TCP pool that names a
// listener the region does not list.
// Synthetic: from the cloud.json API schema (cloud.loadbalancing.Pool,
// cloud.loadbalancing.pool.Member, cloud.loadbalancing.HealthMonitor,
// cloud.loadbalancing.L7Policy, cloud.loadbalancing.L7Rule,
// cloud.loadbalancing.Listener); no target showed this.
func loadBalancingRoutes() map[string]apiRoute {
	r := networkRoutes()
	lb := "/cloud/project/" + testProject + "/region/GRA11/loadbalancing"
	r[lb+"/listener"] = ok(`[
		{"id":"ls-http","name":"http","description":null,"protocol":"http","port":80,"allowedCidrs":null,"tlsVersions":null,
		 "certificateId":null,"defaultPoolId":"pool-web","loadBalancerIds":["lb-pub"],"operatingStatus":"online","provisioningStatus":"active"},
		{"id":"ls-tls","name":"tls","description":"web","protocol":"terminatedHTTPS","port":443,"allowedCidrs":["203.0.113.0/24"],
		 "tlsVersions":["TLSv1.2","TLSv1.3"],"certificateId":"cert-1","defaultPoolId":null,"loadBalancerIds":["lb-pub"],
		 "operatingStatus":"online","provisioningStatus":"active"},
		{"id":"ls-int","name":"tcp","protocol":"tcp","port":5432,"allowedCidrs":["10.0.0.0/16"],"defaultPoolId":"pool-gone","loadBalancerIds":["lb-priv"]}]`)
	r[lb+"/pool"] = ok(`[
		{"id":"pool-web","name":"web","protocol":"http","algorithm":"roundRobin","loadbalancerId":"lb-pub","listenerId":"ls-http",
		 "operatingStatus":"degraded","provisioningStatus":"active","sessionPersistence":{"type":"appCookie","cookieName":"sid"}},
		{"id":"pool-api","name":"api","protocol":"https","algorithm":"leastConnections","loadbalancerId":"lb-pub","listenerId":null,
		 "operatingStatus":"noMonitor","provisioningStatus":"active","sessionPersistence":null},
		{"id":"pool-int","name":"db","protocol":"tcp","algorithm":"sourceIP","loadbalancerId":"lb-priv","listenerId":"ls-gone",
		 "operatingStatus":"online","provisioningStatus":"active","sessionPersistence":{"type":"sourceIP"}}]`)
	r[lb+"/pool/pool-web/member"] = ok(`[
		{"id":"m-1","name":"web-1","address":"10.0.0.5","protocolPort":8080,"weight":2,"operatingStatus":"online","provisioningStatus":"active"},
		{"id":"m-2","name":"web-2","address":"10.0.0.6","protocolPort":8081,"weight":null,"operatingStatus":"error","provisioningStatus":"active"}]`)
	r[lb+"/pool/pool-api/member"] = ok(`[]`)
	r[lb+"/healthMonitor"] = ok(`[
		{"id":"hm-web","name":"web-check","monitorType":"http","poolId":"pool-web","delay":5,"timeout":3,"maxRetries":4,"maxRetriesDown":2,
		 "httpConfiguration":{"httpMethod":"GET","httpVersion":"1.1","urlPath":"/healthz","expectedCodes":"200-204","domainName":"web.example.com"},
		 "operatingStatus":"online","provisioningStatus":"active"},
		{"id":"hm-int","name":"db-check","monitorType":"tcp","poolId":"pool-int","delay":10,"timeout":7,"maxRetries":3,"maxRetriesDown":null,
		 "httpConfiguration":null,"operatingStatus":"online","provisioningStatus":"active"}]`)
	r[lb+"/l7Policy"] = ok(`[
		{"id":"pol-https","name":"to-https","description":"force TLS","action":"redirectToURL","position":1,"listenerId":"ls-http",
		 "redirectUrl":"https://www.example.com/","redirectPrefix":null,"redirectHttpCode":301,"redirectPoolId":null,
		 "operatingStatus":"online","provisioningStatus":"active"},
		{"id":"pol-api","name":"api","description":"","action":"redirectToPool","position":2,"listenerId":"ls-http",
		 "redirectUrl":null,"redirectPrefix":null,"redirectHttpCode":null,"redirectPoolId":"pool-api",
		 "operatingStatus":"online","provisioningStatus":"active"},
		{"id":"pol-deny","name":"deny","action":"reject","position":1,"listenerId":"ls-tls"}]`)
	r[lb+"/l7Policy/pol-https/l7Rule"] = ok(`[
		{"id":"rule-1","ruleType":"path","compareType":"startsWith","key":"","value":"/","invert":false,
		 "operatingStatus":"online","provisioningStatus":"active"},
		{"id":"rule-2","ruleType":"header","compareType":"equalTo","key":"X-Internal","value":"1","invert":true,
		 "operatingStatus":"online","provisioningStatus":"active"}]`)
	return r
}

const lbBase = "/cloud/project/" + testProject + "/region/GRA11/loadbalancing"

func testLoadBalancer(t *testing.T, routes map[string]apiRoute, id string) (*mqlOvhcloudCloudProjectLoadBalancer, *fakeAPI) {
	t.Helper()
	runtime, api := newTestRuntime(t, routes)
	lbs := newProject(t, runtime).GetLoadBalancers()
	require.NoError(t, lbs.Error)
	for _, x := range lbs.Data {
		if lb := x.(*mqlOvhcloudCloudProjectLoadBalancer); lb.Id.Data == id {
			return lb, api
		}
	}
	require.Fail(t, "no load balancer "+id)
	return nil, nil
}

func poolsOf(t *testing.T, lb *mqlOvhcloudCloudProjectLoadBalancer) []*mqlOvhcloudCloudProjectLoadBalancerPool {
	t.Helper()
	pools := lb.GetPools()
	require.NoError(t, pools.Error)
	res := make([]*mqlOvhcloudCloudProjectLoadBalancerPool, 0, len(pools.Data))
	for _, x := range pools.Data {
		res = append(res, x.(*mqlOvhcloudCloudProjectLoadBalancerPool))
	}
	return res
}

func TestLoadBalancerPools(t *testing.T) {
	lb, api := testLoadBalancer(t, loadBalancingRoutes(), "lb-pub")
	pools := poolsOf(t, lb)
	require.Len(t, pools, 2, "the pool of the other load balancer of the region is left out")

	web := pools[0]
	assert.Equal(t, "pool-web", web.Id.Data)
	assert.Equal(t, "web", web.Name.Data)
	assert.Equal(t, "GRA11", web.Region.Data)
	assert.Equal(t, "http", web.Protocol.Data)
	assert.Equal(t, "roundRobin", web.Algorithm.Data)
	assert.Equal(t, "appCookie", web.SessionPersistenceType.Data)
	assert.Equal(t, "sid", web.SessionPersistenceCookieName.Data)
	assert.Equal(t, "degraded", web.OperatingStatus.Data)
	assert.Equal(t, "active", web.ProvisioningStatus.Data)

	owner := web.GetLoadBalancer()
	require.NoError(t, owner.Error)
	assert.Same(t, lb, owner.Data)
	listener := web.GetListener()
	require.NoError(t, listener.Error)
	require.NotNil(t, listener.Data)
	assert.Equal(t, "ls-http", listener.Data.Id.Data)

	// Synthetic: sessionPersistence and listenerId are nullable in
	// cloud.loadbalancing.Pool: null, not an empty string.
	api2 := pools[1]
	assert.Equal(t, "https", api2.Protocol.Data)
	assert.True(t, api2.SessionPersistenceType.IsNull())
	assert.True(t, api2.SessionPersistenceCookieName.IsNull())
	listener = api2.GetListener()
	require.NoError(t, listener.Error)
	assert.True(t, api2.Listener.IsNull())

	// Synthetic: a pool that names a listener the region does not list, and a
	// session persistence without a cookie name.
	priv, _ := testLoadBalancer(t, loadBalancingRoutes(), "lb-priv")
	privPools := poolsOf(t, priv)
	require.Len(t, privPools, 1)
	assert.Equal(t, "sourceIP", privPools[0].SessionPersistenceType.Data)
	assert.True(t, privPools[0].SessionPersistenceCookieName.IsNull())
	listener = privPools[0].GetListener()
	require.NoError(t, listener.Error)
	assert.True(t, privPools[0].Listener.IsNull())

	assert.Equal(t, 1, api.hitCount(lbBase+"/pool"), "the pools of a region are read once")
}

func TestLoadBalancerPoolMembers(t *testing.T) {
	lb, _ := testLoadBalancer(t, loadBalancingRoutes(), "lb-pub")
	pools := poolsOf(t, lb)
	members := pools[0].GetMembers()
	require.NoError(t, members.Error)
	require.Len(t, members.Data, 2)

	m1 := members.Data[0].(*mqlOvhcloudCloudProjectLoadBalancerPoolMember)
	assert.Equal(t, "m-1", m1.Id.Data)
	assert.Equal(t, "web-1", m1.Name.Data)
	assert.Equal(t, "10.0.0.5", m1.Address.Data)
	assert.Equal(t, int64(8080), m1.ProtocolPort.Data)
	assert.Equal(t, int64(2), m1.Weight.Data)
	assert.Equal(t, "online", m1.OperatingStatus.Data)
	assert.Equal(t, "active", m1.ProvisioningStatus.Data)

	// Synthetic: weight is nullable in cloud.loadbalancing.pool.Member.
	m2 := members.Data[1].(*mqlOvhcloudCloudProjectLoadBalancerPoolMember)
	assert.True(t, m2.Weight.IsNull())
	assert.Equal(t, "error", m2.OperatingStatus.Data)

	empty := pools[1].GetMembers()
	require.NoError(t, empty.Error)
	assert.Empty(t, empty.Data)
}

func TestLoadBalancerPoolRefusals(t *testing.T) {
	// Synthetic: a consumer key without the pool or the member route answers
	// 403 (me.json error model); the field must fail, not read as empty.
	denied := status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
	routes := loadBalancingRoutes()
	routes[lbBase+"/pool/pool-web/member"] = denied
	routes[lbBase+"/healthMonitor"] = denied
	lb, _ := testLoadBalancer(t, routes, "lb-pub")
	web := poolsOf(t, lb)[0]
	members := web.GetMembers()
	require.Error(t, members.Error)
	assert.True(t, errors.Is(members.Error, llx.ErrForbidden))
	hm := web.GetHealthMonitor()
	require.Error(t, hm.Error, "a refused monitor list must not read as a pool without a monitor")
	assert.True(t, errors.Is(hm.Error, llx.ErrForbidden))

	routes = loadBalancingRoutes()
	routes[lbBase+"/pool"] = denied
	lb, _ = testLoadBalancer(t, routes, "lb-pub")
	pools := lb.GetPools()
	require.Error(t, pools.Error)
	assert.True(t, errors.Is(pools.Error, llx.ErrForbidden))
}

func TestLoadBalancerHealthMonitors(t *testing.T) {
	lb, api := testLoadBalancer(t, loadBalancingRoutes(), "lb-pub")
	pools := poolsOf(t, lb)

	hm := pools[0].GetHealthMonitor()
	require.NoError(t, hm.Error)
	require.NotNil(t, hm.Data)
	assert.Equal(t, "hm-web", hm.Data.Id.Data)
	assert.Equal(t, "web-check", hm.Data.Name.Data)
	assert.Equal(t, "GRA11", hm.Data.Region.Data)
	assert.Equal(t, "http", hm.Data.Type.Data)
	assert.Equal(t, int64(5), hm.Data.DelaySeconds.Data)
	assert.Equal(t, int64(3), hm.Data.TimeoutSeconds.Data)
	assert.Equal(t, int64(4), hm.Data.MaxRetries.Data)
	assert.Equal(t, int64(2), hm.Data.MaxRetriesDown.Data)
	assert.Equal(t, "GET", hm.Data.HttpMethod.Data)
	assert.Equal(t, "1.1", hm.Data.HttpVersion.Data)
	assert.Equal(t, "/healthz", hm.Data.HttpUrlPath.Data)
	assert.Equal(t, "200-204", hm.Data.HttpExpectedCodes.Data)
	assert.Equal(t, "web.example.com", hm.Data.HttpDomainName.Data)
	assert.Equal(t, "online", hm.Data.OperatingStatus.Data)
	assert.Equal(t, "active", hm.Data.ProvisioningStatus.Data)
	pool := hm.Data.GetPool()
	require.NoError(t, pool.Error)
	assert.Same(t, pools[0], pool.Data)

	// Synthetic: a pool no monitor names has none.
	none := pools[1].GetHealthMonitor()
	require.NoError(t, none.Error)
	assert.True(t, pools[1].HealthMonitor.IsNull())
	assert.Equal(t, 1, api.hitCount(lbBase+"/healthMonitor"), "the monitors of a region are read once")

	// Synthetic: httpConfiguration and maxRetriesDown are nullable in
	// cloud.loadbalancing.HealthMonitor: null, not "" or 0.
	priv, _ := testLoadBalancer(t, loadBalancingRoutes(), "lb-priv")
	tcp := poolsOf(t, priv)[0].GetHealthMonitor()
	require.NoError(t, tcp.Error)
	require.NotNil(t, tcp.Data)
	assert.Equal(t, "tcp", tcp.Data.Type.Data)
	assert.Equal(t, int64(7), tcp.Data.TimeoutSeconds.Data)
	assert.True(t, tcp.Data.MaxRetriesDown.IsNull())
	assert.True(t, tcp.Data.HttpMethod.IsNull())
	assert.True(t, tcp.Data.HttpUrlPath.IsNull())
	assert.True(t, tcp.Data.HttpExpectedCodes.IsNull())
}

func TestHealthMonitorOf(t *testing.T) {
	// Synthetic: a monitor without a pool id must not match a pool without an id.
	recs := []healthMonitorRecord{{ID: "a", PoolID: ""}, {ID: "b", PoolID: "p-1"}}
	require.NotNil(t, healthMonitorOf(recs, "p-1"))
	assert.Equal(t, "b", healthMonitorOf(recs, "p-1").ID)
	assert.Nil(t, healthMonitorOf(recs, "p-2"))
	assert.Nil(t, healthMonitorOf(recs, ""))
}

func listenersByID(t *testing.T, lb *mqlOvhcloudCloudProjectLoadBalancer) map[string]*mqlOvhcloudCloudProjectLoadBalancerListener {
	t.Helper()
	listeners := lb.GetListeners()
	require.NoError(t, listeners.Error)
	res := map[string]*mqlOvhcloudCloudProjectLoadBalancerListener{}
	for _, x := range listeners.Data {
		l := x.(*mqlOvhcloudCloudProjectLoadBalancerListener)
		res[l.Id.Data] = l
	}
	return res
}

func TestListenerDefaultPoolAndCertificate(t *testing.T) {
	lb, _ := testLoadBalancer(t, loadBalancingRoutes(), "lb-pub")
	listeners := listenersByID(t, lb)

	http := listeners["ls-http"]
	pool := http.GetDefaultPool()
	require.NoError(t, pool.Error)
	require.NotNil(t, pool.Data)
	assert.Equal(t, "pool-web", pool.Data.Id.Data)
	assert.Same(t, poolsOf(t, lb)[0], pool.Data, "the listener and the load balancer name the same pool resource")
	assert.True(t, http.CertificateId.IsNull())

	// Synthetic: defaultPoolId is nullable in cloud.loadbalancing.Listener.
	tls := listeners["ls-tls"]
	assert.Equal(t, "cert-1", tls.CertificateId.Data)
	none := tls.GetDefaultPool()
	require.NoError(t, none.Error)
	assert.True(t, tls.DefaultPool.IsNull())

	// Synthetic: a default pool the region does not list reads as null.
	priv, _ := testLoadBalancer(t, loadBalancingRoutes(), "lb-priv")
	gone := listenersByID(t, priv)["ls-int"]
	res := gone.GetDefaultPool()
	require.NoError(t, res.Error)
	assert.True(t, gone.DefaultPool.IsNull())
}

func TestListenerL7Policies(t *testing.T) {
	lb, api := testLoadBalancer(t, loadBalancingRoutes(), "lb-pub")
	listeners := listenersByID(t, lb)

	policies := listeners["ls-http"].GetL7Policies()
	require.NoError(t, policies.Error)
	require.Len(t, policies.Data, 2, "the policy of the other listener is left out")

	redirect := policies.Data[0].(*mqlOvhcloudCloudProjectLoadBalancerL7Policy)
	assert.Equal(t, "pol-https", redirect.Id.Data)
	assert.Equal(t, "to-https", redirect.Name.Data)
	assert.Equal(t, "force TLS", redirect.Description.Data)
	assert.Equal(t, "GRA11", redirect.Region.Data)
	assert.Equal(t, "redirectToURL", redirect.Action.Data)
	assert.Equal(t, int64(1), redirect.Position.Data)
	assert.Equal(t, "https://www.example.com/", redirect.RedirectUrl.Data)
	assert.True(t, redirect.RedirectPrefix.IsNull())
	assert.Equal(t, int64(301), redirect.RedirectHttpCode.Data)
	assert.True(t, redirect.RedirectsToHttps.Data)
	assert.Equal(t, "online", redirect.OperatingStatus.Data)
	assert.Equal(t, "active", redirect.ProvisioningStatus.Data)
	owner := redirect.GetListener()
	require.NoError(t, owner.Error)
	assert.Same(t, listeners["ls-http"], owner.Data)
	noPool := redirect.GetRedirectPool()
	require.NoError(t, noPool.Error)
	assert.True(t, redirect.RedirectPool.IsNull())

	rules := redirect.GetRules()
	require.NoError(t, rules.Error)
	require.Len(t, rules.Data, 2)
	assert.Equal(t, map[string]any{
		"id": "rule-2", "ruleType": "header", "compareType": "equalTo", "key": "X-Internal", "value": "1", "invert": true,
		"operatingStatus": "online", "provisioningStatus": "active",
	}, rules.Data[1])

	toPool := policies.Data[1].(*mqlOvhcloudCloudProjectLoadBalancerL7Policy)
	assert.Equal(t, int64(2), toPool.Position.Data)
	assert.True(t, toPool.RedirectUrl.IsNull())
	assert.True(t, toPool.RedirectHttpCode.IsNull())
	assert.False(t, toPool.RedirectsToHttps.Data)
	assert.False(t, toPool.RedirectsToHttps.IsNull(), "a redirect to a pool is known not to redirect to HTTPS")
	pool := toPool.GetRedirectPool()
	require.NoError(t, pool.Error)
	require.NotNil(t, pool.Data)
	assert.Equal(t, "pool-api", pool.Data.Id.Data)

	tlsPolicies := listeners["ls-tls"].GetL7Policies()
	require.NoError(t, tlsPolicies.Error)
	require.Len(t, tlsPolicies.Data, 1)
	assert.Equal(t, "reject", tlsPolicies.Data[0].(*mqlOvhcloudCloudProjectLoadBalancerL7Policy).Action.Data)
	assert.Equal(t, 1, api.hitCount(lbBase+"/l7Policy"), "the policies of a region are read once")

	// Synthetic: a refused rule list is an error, not a policy without rules.
	routes := loadBalancingRoutes()
	routes[lbBase+"/l7Policy/pol-https/l7Rule"] = status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
	lb, _ = testLoadBalancer(t, routes, "lb-pub")
	policies = listenersByID(t, lb)["ls-http"].GetL7Policies()
	require.NoError(t, policies.Error)
	rules = policies.Data[0].(*mqlOvhcloudCloudProjectLoadBalancerL7Policy).GetRules()
	require.Error(t, rules.Error)
	assert.True(t, errors.Is(rules.Error, llx.ErrForbidden))
}

func TestRedirectsToHTTPS(t *testing.T) {
	str := func(s string) *string { return &s }
	yes, no := true, false
	// Synthetic: actions from cloud.loadbalancing.L7PolicyActionEnum; no target showed this.
	cases := []struct {
		name        string
		action      string
		url, prefix *string
		want        *bool
	}{
		{"redirect to an https URL", "redirectToURL", str("https://example.com/"), nil, &yes},
		{"scheme in upper case", "redirectToURL", str(" HTTPS://example.com"), nil, &yes},
		{"redirect to an http URL", "redirectToURL", str("http://example.com/"), nil, &no},
		{"https only inside the path", "redirectToURL", str("http://example.com/https://"), nil, &no},
		{"https prefix", "redirectPrefix", nil, str("https://example.com"), &yes},
		{"http prefix", "redirectPrefix", nil, str("http://example.com"), &no},
		{"prefix action ignores a stale URL", "redirectPrefix", str("https://example.com"), str("http://example.com"), &no},
		{"URL action ignores a stale prefix", "redirectToURL", str("http://example.com"), str("https://example.com"), &no},
		{"redirect to a pool", "redirectToPool", str("https://example.com"), nil, &no},
		{"reject", "reject", nil, nil, &no},
		{"redirect without a target", "redirectToURL", nil, nil, nil},
		{"redirect with an empty target", "redirectPrefix", nil, str(" "), nil},
		{"unknown action", "redirectSomewhere", str("https://example.com"), nil, nil},
		{"no action", "", nil, nil, nil},
	}
	for _, c := range cases {
		got := redirectsToHTTPS(c.action, c.url, c.prefix)
		if c.want == nil {
			assert.Nil(t, got, c.name)
			continue
		}
		if assert.NotNil(t, got, c.name) {
			assert.Equal(t, *c.want, *got, c.name)
		}
	}
}

func TestL7PoliciesFor(t *testing.T) {
	// Synthetic: policies of two listeners in one regional list.
	recs := []l7PolicyRecord{{ID: "a", ListenerID: "l-1"}, {ID: "b", ListenerID: "l-2"}, {ID: "c", ListenerID: "l-1"}}
	got := l7PoliciesFor(recs, "l-1")
	require.Len(t, got, 2)
	assert.Equal(t, "a", got[0].ID)
	assert.Equal(t, "c", got[1].ID)
	assert.Empty(t, l7PoliciesFor(recs, "l-3"))
}

func TestLoadBalancingDecodeIDs(t *testing.T) {
	// Synthetic: the reference ids of each record, which no MQL field shows.
	// The pool spells its load balancer `loadbalancerId` (cloud.loadbalancing.Pool).
	var pool poolRecord
	require.NoError(t, json.Unmarshal([]byte(`{"loadbalancerId":"lb-1","listenerId":"ls-1"}`), &pool))
	assert.Equal(t, "lb-1", pool.LoadBalancerID)
	assert.Equal(t, "ls-1", pool.ListenerID)
	var policy l7PolicyRecord
	require.NoError(t, json.Unmarshal([]byte(`{"listenerId":"ls-1","redirectPoolId":"p-1"}`), &policy))
	assert.Equal(t, "ls-1", policy.ListenerID)
	assert.Equal(t, "p-1", policy.RedirectPoolID)
}

func TestLoadBalancingIDsAcrossRegions(t *testing.T) {
	// Synthetic: the same pool id in two regions must stay two pools.
	routes := loadBalancingRoutes()
	sbg := "/cloud/project/" + testProject + "/region/SBG5/loadbalancing"
	routes[sbg+"/loadbalancer"] = ok(`[{"id":"lb-pub","name":"web-sbg","region":"SBG5"}]`)
	routes[sbg+"/pool"] = ok(`[{"id":"pool-web","name":"web-sbg","protocol":"https","loadbalancerId":"lb-pub"}]`)
	runtime, _ := newTestRuntime(t, routes)
	lbs := newProject(t, runtime).GetLoadBalancers()
	require.NoError(t, lbs.Error)
	require.Len(t, lbs.Data, 3)
	names := []string{}
	for _, x := range lbs.Data {
		for _, pool := range poolsOf(t, x.(*mqlOvhcloudCloudProjectLoadBalancer)) {
			names = append(names, pool.Region.Data+"/"+pool.Name.Data)
		}
	}
	assert.Equal(t, []string{"GRA11/web", "GRA11/api", "GRA11/db", "SBG5/web-sbg"}, names)
}

func TestRegionLists(t *testing.T) {
	// Synthetic: a failed read is not kept, a successful one is.
	var c regionLists[string]
	calls := 0
	fetch := func() ([]string, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("boom")
		}
		return []string{"a"}, nil
	}
	_, err := c.get("GRA11", fetch)
	require.Error(t, err)
	got, err := c.get("GRA11", fetch)
	require.NoError(t, err)
	assert.Equal(t, []string{"a"}, got)
	_, err = c.get("GRA11", fetch)
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
	_, err = c.get("SBG5", fetch)
	require.NoError(t, err)
	assert.Equal(t, 3, calls, "each region is read on its own")
}
