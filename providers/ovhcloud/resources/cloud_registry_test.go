// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// registryRoutes adds two registries to cloudRoutes: "locked" restricts both
// APIs and uses OIDC, "open" has no restriction and no OIDC (404), "ui"
// restricts the registry API but leaves the management UI open.
// Synthetic: from https://eu.api.ovh.com/1.0/cloud.json
// (cloud.containerRegistry.Registry, cloud.containerRegistry.IPRestrictions,
// cloud.containerRegistry.OIDCConfiguration); no target showed this.
func registryRoutes() map[string]apiRoute {
	r := cloudRoutes()
	cr := "/cloud/project/" + testProject + "/containerRegistry"
	r[cr] = ok(`[
		{"id":"reg-locked","name":"prod","region":"GRA","status":"READY","url":"https://abc.gra7.container-registry.ovh.net",
		 "version":"2.12.2","size":1048576,"iamEnabled":true,"projectID":"` + testProject + `","createdAt":"2024-01-01T00:00:00Z","updatedAt":"2024-06-01T00:00:00Z"},
		{"id":"reg-open","name":"dev","region":"GRA","status":"READY","url":"https://def.gra7.container-registry.ovh.net",
		 "version":"2.10.0","size":0,"iamEnabled":false,"createdAt":"2024-01-01T00:00:00Z","updatedAt":"2024-01-01T00:00:00Z"},
		{"id":"reg-ui","name":"ui","region":"GRA","status":"READY","url":"https://ghi.gra7.container-registry.ovh.net",
		 "version":"2.12.2","size":0,"iamEnabled":true,"createdAt":"2024-01-01T00:00:00Z","updatedAt":"2024-01-01T00:00:00Z"}]`)
	r[cr+"/reg-locked/ipRestrictions/registry"] = ok(`[{"ipBlock":"203.0.113.0/24","description":"ci","createdAt":"2024-01-01T00:00:00Z","updatedAt":null}]`)
	r[cr+"/reg-locked/ipRestrictions/management"] = ok(`[{"ipBlock":"198.51.100.7/32","description":"office"}]`)
	r[cr+"/reg-locked/openIdConnect"] = ok(`{"id":"oidc-1","name":"corp","endpoint":"https://idp.example.com","clientId":"harbor",
		"clientSecret":"OIDC-SECRET-SHOULD-NOT-LEAK","scope":"openid,profile","groupsClaim":"groups","adminGroup":"harbor-admins",
		"autoOnboard":true,"verifyCert":true,"status":"READY","createdAt":"2024-01-01T00:00:00Z"}`)
	r[cr+"/reg-open/ipRestrictions/registry"] = ok(`[]`)
	r[cr+"/reg-ui/ipRestrictions/registry"] = ok(`[{"ipBlock":"203.0.113.0/24","description":"ci"}]`)
	r[cr+"/reg-ui/ipRestrictions/management"] = ok(`[]`)
	r[cr+"/reg-open/ipRestrictions/management"] = ok(`[{"ipBlock":"0.0.0.0/0","description":"anyone"}]`)
	return r
}

func TestContainerRegistries(t *testing.T) {
	runtime, _ := newTestRuntime(t, registryRoutes())
	regs := newProject(t, runtime).GetContainerRegistries()
	require.NoError(t, regs.Error)
	require.Len(t, regs.Data, 3)

	locked := regs.Data[0].(*mqlOvhcloudCloudProjectContainerRegistry)
	assert.True(t, locked.IamEnabled.Data)
	assert.Equal(t, int64(1048576), locked.SizeBytes.Data)
	reg := locked.GetRegistryIpRestrictions()
	require.NoError(t, reg.Error)
	assert.Equal(t, []any{"203.0.113.0/24"}, reg.Data)
	pub := locked.GetIsPublic()
	require.NoError(t, pub.Error)
	assert.False(t, pub.Data)
	oidc := locked.GetOpenIdConnect()
	require.NoError(t, oidc.Error)
	d := oidc.Data.(map[string]any)
	assert.Equal(t, "https://idp.example.com", d["endpoint"])
	assert.Equal(t, "harbor-admins", d["adminGroup"])
	assert.Contains(t, d, "groupFilter")
	assert.Nil(t, d["groupFilter"], "a setting the API leaves out is null, not an empty string")
	assert.NotContains(t, d, "clientSecret", "the client secret is never read")
	for _, v := range d {
		assert.NotEqual(t, "OIDC-SECRET-SHOULD-NOT-LEAK", v)
	}

	open := regs.Data[1].(*mqlOvhcloudCloudProjectContainerRegistry)
	reg = open.GetRegistryIpRestrictions()
	require.NoError(t, reg.Error)
	assert.Empty(t, reg.Data)
	pub = open.GetIsPublic()
	require.NoError(t, pub.Error)
	assert.True(t, pub.Data)
	oidc = open.GetOpenIdConnect()
	require.NoError(t, oidc.Error)
	assert.True(t, open.OpenIdConnect.IsNull())

	ui := regs.Data[2].(*mqlOvhcloudCloudProjectContainerRegistry)
	pub = ui.GetIsPublic()
	require.NoError(t, pub.Error)
	assert.True(t, pub.Data, "an open management API makes the registry public")
}

func TestRegistryRestrictionRefusalNamesThePermission(t *testing.T) {
	// Synthetic: the IAM actions of the two ipRestrictions routes, from
	// https://eu.api.ovh.com/1.0/cloud.json; no target showed this.
	routes := registryRoutes()
	cr := "/cloud/project/" + testProject + "/containerRegistry/reg-locked/ipRestrictions/"
	denied := status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
	routes[cr+"registry"], routes[cr+"management"] = denied, denied
	runtime, _ := newTestRuntime(t, routes)
	regs := newProject(t, runtime).GetContainerRegistries()
	require.NoError(t, regs.Error)
	locked := regs.Data[0].(*mqlOvhcloudCloudProjectContainerRegistry)

	for want, err := range map[string]error{
		"publicCloudProject:apiovh:containerRegistry/ipRestrictions/registry/get":   locked.GetRegistryIpRestrictions().Error,
		"publicCloudProject:apiovh:containerRegistry/ipRestrictions/management/get": locked.GetManagementIpRestrictions().Error,
	} {
		var lerr *llx.Error
		require.ErrorAs(t, err, &lerr)
		assert.Equal(t, []string{want}, lerr.Permissions)
	}
}

func TestAdmitsAnyAddress(t *testing.T) {
	// Synthetic: allow lists as the registry and load balancer APIs return them; no target showed this.
	assert.True(t, admitsAnyAddress(nil), "no restriction is no filter")
	assert.True(t, admitsAnyAddress([]string{"10.0.0.0/8", "0.0.0.0/0"}))
	assert.True(t, admitsAnyAddress([]string{"::/0"}))
	assert.False(t, admitsAnyAddress([]string{"203.0.113.0/24"}))
}
