// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
