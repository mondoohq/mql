// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// securityGroupRoutes adds the v2 security group route to cloudRoutes.
// "web" admits SSH from anywhere and HTTPS from the "lb" group; "pending"
// exists only as a target specification and its rules have no id yet.
// Synthetic: from https://eu.api.ovh.com/v2/publicCloud.json
// (publicCloud.securityGroup.SecurityGroup); no target showed this.
func securityGroupRoutes() map[string]apiRoute {
	r := cloudRoutes()
	r["/v2/publicCloud/project/"+testProject+"/securityGroup"] = ok(`[
	{"id":"sg-web","checksum":"x","resourceStatus":"READY","createdAt":"2024-01-01T00:00:00Z","updatedAt":"2024-01-02T00:00:00Z",
	 "currentState":{"name":"web","description":"web tier","location":{"region":"GRA11","availabilityZone":null},
	  "rules":[
	   {"id":"r-ssh","direction":"INGRESS","ethernetType":"IPV4","protocol":"TCP","portRangeMin":22,"portRangeMax":22,"remoteIpPrefix":"0.0.0.0/0","remoteGroup":null,"description":"ssh"},
	   {"id":"r-https","direction":"INGRESS","ethernetType":"IPV4","protocol":"TCP","portRangeMin":443,"portRangeMax":443,"remoteIpPrefix":null,"remoteGroup":{"id":"sg-lb"}},
	   {"id":"r-any6","direction":"INGRESS","ethernetType":"IPV6","protocol":null,"portRangeMin":null,"portRangeMax":null,"remoteIpPrefix":null,"remoteGroup":null}],
	  "defaultRules":[{"id":"d-1","direction":"EGRESS","ethernetType":"IPV4","protocol":null,"remoteIpPrefix":null}]},
	 "targetSpec":{"name":"web","location":{"region":"GRA11"},"rules":[]}},
	{"id":"sg-lb","resourceStatus":"READY","createdAt":"2024-01-01T00:00:00Z","updatedAt":"2024-01-01T00:00:00Z",
	 "currentState":{"name":"lb","location":{"region":"GRA11"},"rules":[
	   {"id":"r-out","direction":"EGRESS","ethernetType":"IPV4","protocol":"TCP","portRangeMin":443,"portRangeMax":443,"remoteIpPrefix":"0.0.0.0/0"}]},
	 "targetSpec":{"name":"lb","location":{"region":"GRA11"}}},
	{"id":"sg-pending","resourceStatus":"CREATING","createdAt":"2024-03-01T00:00:00Z","updatedAt":"2024-03-01T00:00:00Z",
	 "currentState":null,
	 "targetSpec":{"name":"pending","location":{"region":"SBG5"},"rules":[
	   {"direction":"INGRESS","ethernetType":"IPV4","protocol":"TCP","portRangeMin":80,"portRangeMax":80,"remoteIpPrefix":"10.0.0.0/8"},
	   {"direction":"INGRESS","ethernetType":"IPV4","protocol":"TCP","portRangeMin":81,"portRangeMax":81,"remoteIpPrefix":"10.0.0.0/8"}]}}]`)
	return r
}

func TestSecurityGroups(t *testing.T) {
	runtime, _ := newTestRuntime(t, securityGroupRoutes())
	groups := newProject(t, runtime).GetSecurityGroups()
	require.NoError(t, groups.Error)
	require.Len(t, groups.Data, 3)

	web := groups.Data[0].(*mqlOvhcloudCloudProjectSecurityGroup)
	assert.Equal(t, "web", web.Name.Data)
	assert.Equal(t, "GRA11", web.Region.Data)
	assert.Len(t, web.DefaultRules.Data, 1)

	rules := web.GetRules()
	require.NoError(t, rules.Error)
	require.Len(t, rules.Data, 3, "the current state is read, not the empty target specification")

	ssh := rules.Data[0].(*mqlOvhcloudCloudProjectSecurityGroupRule)
	assert.Equal(t, int64(22), ssh.PortRangeMin.Data)
	open := ssh.GetIsOpenToInternet()
	require.NoError(t, open.Error)
	assert.True(t, open.Data)
	remote := ssh.GetRemoteGroup()
	require.NoError(t, remote.Error)
	assert.Nil(t, remote.Data)
	assert.True(t, ssh.RemoteGroup.IsNull())

	https := rules.Data[1].(*mqlOvhcloudCloudProjectSecurityGroupRule)
	open = https.GetIsOpenToInternet()
	require.NoError(t, open.Error)
	assert.False(t, open.Data)
	remote = https.GetRemoteGroup()
	require.NoError(t, remote.Error)
	require.NotNil(t, remote.Data)
	assert.Equal(t, "lb", remote.Data.Name.Data)

	any6 := rules.Data[2].(*mqlOvhcloudCloudProjectSecurityGroupRule)
	assert.True(t, any6.PortRangeMin.IsNull(), "an absent port range is null, not 0")
	open = any6.GetIsOpenToInternet()
	require.NoError(t, open.Error)
	assert.True(t, open.Data)

	lb := groups.Data[1].(*mqlOvhcloudCloudProjectSecurityGroup)
	lbRules := lb.GetRules()
	require.NoError(t, lbRules.Error)
	out := lbRules.Data[0].(*mqlOvhcloudCloudProjectSecurityGroupRule)
	open = out.GetIsOpenToInternet()
	require.NoError(t, open.Error)
	assert.False(t, open.Data, "egress rules are never open to the internet")
}

func TestSecurityGroupPendingRulesHaveDistinctIDs(t *testing.T) {
	runtime, _ := newTestRuntime(t, securityGroupRoutes())
	groups := newProject(t, runtime).GetSecurityGroups()
	require.NoError(t, groups.Error)
	pending := groups.Data[2].(*mqlOvhcloudCloudProjectSecurityGroup)
	assert.Equal(t, "SBG5", pending.Region.Data)

	rules := pending.GetRules()
	require.NoError(t, rules.Error)
	require.Len(t, rules.Data, 2)
	a := rules.Data[0].(*mqlOvhcloudCloudProjectSecurityGroupRule)
	b := rules.Data[1].(*mqlOvhcloudCloudProjectSecurityGroupRule)
	assert.NotEqual(t, a.MqlID(), b.MqlID())
	assert.Equal(t, int64(80), a.PortRangeMin.Data)
	assert.Equal(t, int64(81), b.PortRangeMin.Data)
}

func TestIsOpenToInternet(t *testing.T) {
	// Synthetic: publicCloud.securityGroup.SecurityGroupStateRule values; no target showed this.
	assert.True(t, isOpenToInternet("INGRESS", "0.0.0.0/0", ""))
	assert.True(t, isOpenToInternet("INGRESS", "::/0", ""))
	assert.True(t, isOpenToInternet("INGRESS", "", ""))
	assert.False(t, isOpenToInternet("INGRESS", "", "sg-lb"))
	assert.False(t, isOpenToInternet("INGRESS", "192.0.2.0/24", ""))
	assert.False(t, isOpenToInternet("EGRESS", "0.0.0.0/0", ""))
}

const v2InstancePath = "/v2/publicCloud/project/" + testProject + "/compute/instance"

// bindingRoutes adds the v2 instance list to securityGroupRoutes. The v1 list
// of cloudRoutes has "i-web" with a public address and "i-db" with a private
// one only.
// Synthetic: from https://eu.api.ovh.com/v2/publicCloud.json
// (publicCloud.instance.Instance, InstanceCurrentState, InstanceNetwork,
// InstanceNetworkAddress, securityGroup.SecurityGroupRef), as shipped in
// ovhcloud-cli v0.17.2; no target showed this.
func bindingRoutes(instances string) map[string]apiRoute {
	r := securityGroupRoutes()
	r[v2InstancePath] = ok(instances)
	return r
}

// The public interface is the entry without a network id.
const (
	v2PublicNetwork  = `{"id":null,"subnetId":null,"gatewayId":null,"addresses":[{"ip":"51.0.0.10","mac":"fa:16:3e:00:00:01","type":"FIXED","version":4}]}`
	v2PrivateNetwork = `{"id":"net-os-gra11","subnetId":"sub-1","gatewayId":null,"addresses":[{"ip":"10.0.0.6","mac":"fa:16:3e:00:00:02","type":"FIXED","version":4}]}`
)

func v2Instance(id, groups, networks string) string {
	return `{"id":"` + id + `","resourceStatus":"READY","currentState":{"name":"x","securityGroups":` + groups + `,"networks":` + networks + `},"targetSpec":{"name":"x","securityGroups":[]}}`
}

func testInstances(t *testing.T, routes map[string]apiRoute) (web, db *mqlOvhcloudCloudProjectInstance, api *fakeAPI) {
	t.Helper()
	runtime, api := newTestRuntime(t, routes)
	insts := newProject(t, runtime).GetInstances()
	require.NoError(t, insts.Error)
	require.Len(t, insts.Data, 2)
	return insts.Data[0].(*mqlOvhcloudCloudProjectInstance), insts.Data[1].(*mqlOvhcloudCloudProjectInstance), api
}

func groupNames(t *testing.T, list []any) []string {
	t.Helper()
	names := []string{}
	for _, x := range list {
		names = append(names, x.(*mqlOvhcloudCloudProjectSecurityGroup).Name.Data)
	}
	return names
}

func ruleIDs(t *testing.T, list []any) []string {
	t.Helper()
	ids := []string{}
	for _, x := range list {
		ids = append(ids, x.(*mqlOvhcloudCloudProjectSecurityGroupRule).Id.Data)
	}
	return ids
}

func TestInstanceSecurityGroups(t *testing.T) {
	// Synthetic: "i-web" is public behind "web" (SSH and any IPv6 open) and
	// "lb"; "i-db" is private behind "web"; no target showed this.
	web, db, api := testInstances(t, bindingRoutes(`[`+
		v2Instance("i-web", `[{"id":"sg-web"},{"id":"sg-lb"},{"id":"sg-web"},{"id":"sg-deleted"}]`, `[`+v2PublicNetwork+`,`+v2PrivateNetwork+`]`)+`,`+
		v2Instance("i-db", `[{"id":"sg-web"}]`, `[`+v2PrivateNetwork+`]`)+`]`))

	groups := web.GetSecurityGroups()
	require.NoError(t, groups.Error)
	assert.Equal(t, []string{"web", "lb"}, groupNames(t, groups.Data), "each group once, and a group the project no longer lists is left out")

	rules := web.GetInternetIngressRules()
	require.NoError(t, rules.Error)
	assert.Equal(t, []string{"r-ssh", "r-any6"}, ruleIDs(t, rules.Data), "the rule from a remote group and the egress rule of lb are not open ingress")

	reachable := web.GetInternetReachable()
	require.NoError(t, reachable.Error)
	assert.True(t, reachable.Data)

	rules = db.GetInternetIngressRules()
	require.NoError(t, rules.Error)
	assert.Len(t, rules.Data, 2)
	reachable = db.GetInternetReachable()
	require.NoError(t, reachable.Error)
	assert.False(t, reachable.Data, "open rules without a public address reach nobody")

	assert.Equal(t, 1, api.hitCount(v2InstancePath), "both instances resolve through one read of the list")
}

func TestInstanceInternetReachable(t *testing.T) {
	cases := []struct {
		name      string
		instances string
		web, db   bool
	}{
		// Synthetic: a public address behind a group with no open ingress rule; no target showed this.
		{"public without an open rule", `[` +
			v2Instance("i-web", `[{"id":"sg-lb"}]`, `[`+v2PublicNetwork+`]`) + `,` +
			v2Instance("i-db", `[]`, `[`+v2PrivateNetwork+`]`) + `]`, false, false},
		// Synthetic: securityGroups is nullable in InstanceCurrentState; no target showed this.
		{"no group attached", `[` +
			v2Instance("i-web", `null`, `[`+v2PublicNetwork+`]`) + `,` +
			v2Instance("i-db", `null`, `null`) + `]`, false, false},
		// Synthetic: a floating IP on a private interface, which the v1
		// ipAddresses of "i-db" does not name; no target showed this.
		{"floating ip", `[` +
			v2Instance("i-web", `[{"id":"sg-web"}]`, `[`+v2PublicNetwork+`]`) + `,` +
			v2Instance("i-db", `[{"id":"sg-web"}]`, `[{"id":"net-os-gra11","addresses":[{"ip":"10.0.0.6","type":"FIXED","version":4},{"ip":"57.0.0.9","type":"FLOATING","version":4}]}]`) + `]`, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			web, db, _ := testInstances(t, bindingRoutes(tc.instances))
			got := web.GetInternetReachable()
			require.NoError(t, got.Error)
			assert.Equal(t, tc.web, got.Data)
			got = db.GetInternetReachable()
			require.NoError(t, got.Error)
			assert.Equal(t, tc.db, got.Data)
		})
	}
}

func TestInstanceMissingFromBindingList(t *testing.T) {
	// Synthetic: the v2 list does not name "i-db"; its groups are unknown,
	// which must not read as "no groups". No target showed this.
	web, db, _ := testInstances(t, bindingRoutes(`[`+v2Instance("i-web", `[{"id":"sg-web"}]`, `[`+v2PublicNetwork+`]`)+`]`))

	groups := web.GetSecurityGroups()
	require.NoError(t, groups.Error)
	assert.Len(t, groups.Data, 1)

	groups = db.GetSecurityGroups()
	assert.ErrorIs(t, groups.Error, llx.ErrNotFound)
	reachable := db.GetInternetReachable()
	assert.ErrorIs(t, reachable.Error, llx.ErrNotFound)
}

func TestInstanceBindingRefused(t *testing.T) {
	// Synthetic: the 403 body of the v2 API without IAM details; no target showed this.
	routes := securityGroupRoutes()
	routes[v2InstancePath] = status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
	web, _, _ := testInstances(t, routes)
	groups := web.GetSecurityGroups()
	assert.ErrorIs(t, groups.Error, llx.ErrForbidden, "an empty list would claim the instance has no groups")
}

func TestSecurityGroupInstances(t *testing.T) {
	// Synthetic: "web" is attached to both instances, "lb" to one, "pending" to none; no target showed this.
	runtime, _ := newTestRuntime(t, bindingRoutes(`[`+
		v2Instance("i-db", `[{"id":"sg-web"}]`, `[`+v2PrivateNetwork+`]`)+`,`+
		v2Instance("i-web", `[{"id":"sg-web"},{"id":"sg-lb"},{"id":"sg-web"}]`, `[`+v2PublicNetwork+`]`)+`]`))
	groups := newProject(t, runtime).GetSecurityGroups()
	require.NoError(t, groups.Error)

	names := func(g any) []string {
		insts := g.(*mqlOvhcloudCloudProjectSecurityGroup).GetInstances()
		require.NoError(t, insts.Error)
		res := []string{}
		for _, x := range insts.Data {
			res = append(res, x.(*mqlOvhcloudCloudProjectInstance).Name.Data)
		}
		return res
	}
	assert.Equal(t, []string{"web-1", "db-1"}, names(groups.Data[0]), "in the order of the instance list, each instance once")
	assert.Equal(t, []string{"web-1"}, names(groups.Data[1]))
	assert.Empty(t, names(groups.Data[2]))
}

func TestInstanceBindingDecode(t *testing.T) {
	decode := func(body string) instanceBinding {
		var rec instanceBindingRecord
		require.NoError(t, json.Unmarshal([]byte(body), &rec))
		return rec.binding()
	}

	// Synthetic: the observed state wins over the requested one; no target showed this.
	b := decode(`{"id":"i-1","currentState":{"securityGroups":[{"id":"sg-a"},{"id":"sg-b"}],"networks":[` + v2PublicNetwork + `]},
		"targetSpec":{"securityGroups":[{"id":"sg-c"}]}}`)
	assert.Equal(t, []string{"sg-a", "sg-b"}, b.securityGroupIDs)
	assert.True(t, b.hasPublicAddress)

	// Synthetic: an instance being created has no observed state yet, and
	// its requested networks carry no address; no target showed this.
	b = decode(`{"id":"i-2","currentState":null,"targetSpec":{"securityGroups":[{"id":"sg-c"}],"networks":[{"autoAssignPublicIp":true}]}}`)
	assert.Equal(t, []string{"sg-c"}, b.securityGroupIDs)
	assert.False(t, b.hasPublicAddress)

	// Synthetic: an observed state without groups is not replaced by the
	// requested groups; no target showed this.
	b = decode(`{"id":"i-3","currentState":{"securityGroups":null,"networks":null},"targetSpec":{"securityGroups":[{"id":"sg-c"}]}}`)
	assert.Empty(t, b.securityGroupIDs)
	assert.False(t, b.hasPublicAddress)
}

func TestHasPublicAddress(t *testing.T) {
	net := func(body string) []instanceNetwork {
		var n []instanceNetwork
		require.NoError(t, json.Unmarshal([]byte(body), &n))
		return n
	}
	// Synthetic: InstanceNetwork and InstanceNetworkAddressTypeEnum values; no target showed this.
	assert.True(t, hasPublicAddress(net(`[`+v2PublicNetwork+`]`)), "the interface without a network id is the public one")
	assert.False(t, hasPublicAddress(net(`[`+v2PrivateNetwork+`]`)))
	assert.True(t, hasPublicAddress(net(`[{"id":"n1","addresses":[{"ip":"10.0.0.6","type":"FIXED"},{"ip":"57.0.0.9","type":"FLOATING"}]}]`)))
	assert.True(t, hasPublicAddress(net(`[{"id":"n1","addresses":[{"ip":"57.0.0.10","type":"ADDITIONAL"}]}]`)))
	assert.False(t, hasPublicAddress(net(`[{"id":null,"addresses":null}]`)), "a public interface without an address yet")
	assert.False(t, hasPublicAddress(nil))
}
