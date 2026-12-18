// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	lb "github.com/scaleway/scaleway-sdk-go/api/lb/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestLBArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/load-balancer/zoned-api/ (List Load Balancers)
	var resp lb.ListLBsResponse
	require.NoError(t, json.Unmarshal([]byte(`{"lbs":[{
		"id": "lb-1",
		"name": "web",
		"description": "",
		"status": "ready",
		"organization_id": "org",
		"project_id": "proj",
		"ip": [{"id": "ip-1", "ip_address": "51.159.0.10", "zone": "fr-par-1"}],
		"tags": [],
		"frontend_count": 2,
		"backend_count": 1,
		"type": "LB-S",
		"ssl_compatibility_level": "ssl_compatibility_level_old",
		"created_at": "2024-02-01T10:00:00Z",
		"updated_at": "2024-02-01T10:00:00Z",
		"zone": "fr-par-1"
	}],"total_count":1}`), &resp))
	require.Len(t, resp.LBs, 1)

	args := lbArgs(resp.LBs[0])
	assert.Equal(t, "scaleway.lb/fr-par-1/lb-1", args["__id"].Value)
	assert.Equal(t, []any{"51.159.0.10"}, args["ipAddresses"].Value)
	assert.Equal(t, "ssl_compatibility_level_old", args["sslCompatibilityLevel"].Value)
	assert.Equal(t, "LB-S", args["type"].Value)
	assert.Equal(t, "", sslLevel(lb.SSLCompatibilityLevelSslCompatibilityLevelUnknown))
}

func TestFrontendArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/load-balancer/zoned-api/ (List frontends).
	// timeout_client is integer milliseconds on the wire, as the SDK's
	// marshaler.Duration decodes it.
	var resp lb.ListFrontendsResponse
	require.NoError(t, json.Unmarshal([]byte(`{"frontends":[
		{"id":"f-https","name":"https","inbound_port":443,"backend":{"id":"b-1"},"timeout_client":30000,
		 "certificate_ids":["cert-1"],"enable_http3":true,"connection_rate_limit":100,"enable_access_logs":false,"zone":"fr-par-1"},
		{"id":"f-http","name":"http","inbound_port":80,"backend":{"id":"b-1"},"timeout_client":null,
		 "certificate_ids":[],"enable_http3":false,"connection_rate_limit":null,"enable_access_logs":true,"zone":"fr-par-1"}
	],"total_count":2}`), &resp))
	require.Len(t, resp.Frontends, 2)

	https := frontendArgs(resp.Frontends[0])
	assert.Equal(t, int64(443), https["inboundPort"].Value)
	assert.Equal(t, true, https["tlsEnabled"].Value)
	assert.Equal(t, int64(30), https["clientTimeoutSeconds"].Value)
	assert.Equal(t, int64(100), https["connectionRateLimit"].Value)

	http := frontendArgs(resp.Frontends[1])
	assert.Equal(t, false, http["tlsEnabled"].Value, "a frontend without certificates does not terminate TLS")
	assert.Equal(t, llx.NilData, http["clientTimeoutSeconds"])
	assert.Equal(t, llx.NilData, http["connectionRateLimit"], "no limit is null, not 0")
	assert.Equal(t, true, http["accessLogsEnabled"].Value)
}

func TestFrontendACLRulesWithoutZone(t *testing.T) {
	// Synthetic: a frontend that was not created through its load balancer's
	// frontends list carries no zone; no target showed this. Listing its ACLs
	// would fall back to the client's default zone, so it is an error rather
	// than an empty (and misleading) list, and no API call is made.
	f := &mqlScalewayLbFrontend{}
	f.Id = plugin.TValue[string]{Data: "f-1", State: plugin.StateIsSet}
	rules, err := f.aclRules()
	require.Error(t, err)
	assert.Nil(t, rules)
}

func TestBackendArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/load-balancer/zoned-api/ (List the backends of a given Load Balancer)
	var resp lb.ListBackendsResponse
	require.NoError(t, json.Unmarshal([]byte(`{"backends":[{
		"id":"b-1","name":"app","forward_protocol":"http","forward_port":8443,
		"proxy_protocol":"proxy_protocol_none","pool":["172.16.4.7","172.16.4.8"],
		"ssl_bridging":true,"ignore_ssl_server_verify":true,"zone":"fr-par-1"
	}],"total_count":1}`), &resp))
	args := backendArgs(resp.Backends[0])
	assert.Equal(t, "http", args["forwardProtocol"].Value)
	assert.Equal(t, int64(8443), args["forwardPort"].Value)
	assert.Equal(t, true, args["sslBridging"].Value)
	assert.Equal(t, true, args["ignoreSslServerVerify"].Value)
	assert.Equal(t, []any{"172.16.4.7", "172.16.4.8"}, args["serverIps"].Value)

	// Synthetic: absent TLS flags; no target showed this.
	resp.Backends[0].SslBridging = nil
	resp.Backends[0].IgnoreSslServerVerify = nil
	args = backendArgs(resp.Backends[0])
	assert.Equal(t, false, args["sslBridging"].Value)
	assert.Equal(t, false, args["ignoreSslServerVerify"].Value)
}

func TestCertificateArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/load-balancer/zoned-api/ (List all SSL/TLS certificates on a given Load Balancer)
	var resp lb.ListCertificatesResponse
	require.NoError(t, json.Unmarshal([]byte(`{"certificates":[{
		"type":"letsencryt","id":"cert-1","common_name":"www.example.com",
		"subject_alternative_name":["example.com"],"fingerprint":"AB:CD",
		"not_valid_before":"2024-05-01T00:00:00Z","not_valid_after":"2024-07-30T00:00:00Z",
		"status":"ready","name":"www","zone":"fr-par-1"
	}],"total_count":1}`), &resp))
	args := certificateArgs(resp.Certificates[0])
	assert.Equal(t, "www.example.com", args["commonName"].Value)
	assert.Equal(t, []any{"example.com"}, args["subjectAlternativeNames"].Value)
	assert.Equal(t, time.Date(2024, 7, 30, 0, 0, 0, 0, time.UTC), *args["notAfter"].Value.(*time.Time))
	assert.Equal(t, "ready", args["status"].Value)
}

func TestACLsToDicts(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/load-balancer/zoned-api/ (List ACLs for a given frontend)
	var resp lb.ListACLResponse
	// The API answers in creation order; the office rule was created last
	// but is evaluated first.
	require.NoError(t, json.Unmarshal([]byte(`{"acls":[
		{"id":"a2","name":"deny-rest","index":2,
		 "match":{"ip_subnet":["0.0.0.0/0"],"http_filter":"path_begin","http_filter_value":["/admin"],"invert":false},
		 "action":{"type":"deny"}},
		{"id":"a1","name":"office","index":1,
		 "match":{"ip_subnet":["203.0.113.0/24"],"http_filter":"acl_http_filter_none","http_filter_value":[],"invert":false},
		 "action":{"type":"allow"}}
	],"total_count":2}`), &resp))
	dicts := aclsToDicts(resp.ACLs)
	require.Len(t, dicts, 2)
	first := dicts[0].(map[string]any)
	assert.Equal(t, "allow", first["action"])
	assert.Equal(t, []any{"203.0.113.0/24"}, first["ipSubnets"])
	assert.Equal(t, int64(1), first["index"])
	second := dicts[1].(map[string]any)
	assert.Equal(t, "deny", second["action"])
	assert.Equal(t, "path_begin", second["httpFilter"])
	assert.Equal(t, []any{"/admin"}, second["httpFilterValues"])

	// Synthetic: a rule without a match block applies to all traffic, so it
	// carries no match keys; no target showed this.
	noMatch := aclsToDicts([]*lb.ACL{{Name: "catch-all", Index: 9, Action: &lb.ACLAction{Type: lb.ACLActionTypeDeny}}})
	require.Len(t, noMatch, 1)
	rule := noMatch[0].(map[string]any)
	assert.Equal(t, map[string]any{"name": "catch-all", "index": int64(9), "action": "deny"}, rule)
}

func TestLBPrivateNetworkIDs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/load-balancer/zoned-api/ (List Private Networks attached to a Load Balancer)
	var resp lb.ListLBPrivateNetworksResponse
	require.NoError(t, json.Unmarshal([]byte(`{"private_network":[
		{"private_network_id": "pn-2", "status": "ready", "ipam_ids": ["ip-1"]},
		{"private_network_id": "pn-1", "status": "ready"}
	],"total_count":2}`), &resp))
	assert.Equal(t, []string{"pn-2", "pn-1"}, lbPrivateNetworkIDs(resp.PrivateNetwork))
	assert.Empty(t, lbPrivateNetworkIDs(nil))
}

func TestPrivateNetworkLoadBalancers(t *testing.T) {
	// Synthetic: three load balancers, one on pn-1, one on pn-2, one on none.
	runtime := testRuntime()
	rt, err := root(runtime)
	require.NoError(t, err)
	pns := []any{}
	for _, id := range []string{"pn-1", "pn-2"} {
		pn, err := CreateResource(runtime, "scaleway.vpc.privateNetwork", map[string]*llx.RawData{
			"__id": llx.StringData("scaleway.vpc.privateNetwork/fr-par/" + id),
			"id":   llx.StringData(id),
		})
		require.NoError(t, err)
		pns = append(pns, pn)
	}
	lbs := []any{}
	for i, attached := range [][]any{{pns[0]}, {pns[1]}, nil} {
		res, err := CreateResource(runtime, "scaleway.lb", map[string]*llx.RawData{
			"__id": llx.StringData("scaleway.lb/fr-par-1/lb-" + string(rune('a'+i))),
			"id":   llx.StringData("lb-" + string(rune('a'+i))),
			"zone": llx.StringData("fr-par-1"),
		})
		require.NoError(t, err)
		l := res.(*mqlScalewayLb)
		if attached != nil {
			l.cachePrivateNetworkCount = int32(len(attached))
			l.PrivateNetworks = plugin.TValue[[]any]{Data: attached, State: plugin.StateIsSet}
		}
		lbs = append(lbs, res)
	}
	rt.LoadBalancers = plugin.TValue[[]any]{Data: lbs, State: plugin.StateIsSet}

	got, err := pns[0].(*mqlScalewayVpcPrivateNetwork).loadBalancers()
	require.NoError(t, err)
	assert.Equal(t, []any{lbs[0]}, got)

	// A load balancer the listing counts no attachments for needs no request:
	// the runtime has no connection, so a request would panic.
	none, err := lbs[2].(*mqlScalewayLb).privateNetworks()
	require.NoError(t, err)
	assert.Empty(t, none)
}
