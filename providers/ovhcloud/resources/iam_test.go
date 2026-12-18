// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// iamRoutes answers the IAM v2 routes. The policy list spans two pages.
// Synthetic: from https://eu.api.ovh.com/v2/iam.json (iam.policy.Response,
// iam.group.Response, iam.PermissionsGroup); no target showed this.
func iamRoutes() map[string]apiRoute {
	return map[string]apiRoute{
		"/v2/iam/policy": {status: 200, next: "cursor-2", body: `[{
			"id":"0b0c7a4e-1111-4a51-9b6f-2a2d1f3c0001","name":"admins-all","description":"full access",
			"owner":"xx1111-ovh","readOnly":false,
			"identities":["urn:v1:eu:identity:group:xx1111-ovh/ADMIN","urn:v1:eu:identity:account:xx1111-ovh",` + jsonStr(scannerIdentity) + `],
			"resources":[{"urn":"urn:v1:eu:resource:account:xx1111-ovh"}],
			"permissions":{"allow":[{"action":"*"}],"except":[],"deny":null},
			"permissionsGroups":[],
			"createdAt":"2024-01-01T00:00:00Z","updatedAt":null,"expiredAt":null}]`},
		"/v2/iam/policy#cursor-2": ok(`[{
			"id":"0b0c7a4e-1111-4a51-9b6f-2a2d1f3c0002","name":"ci-cloud","description":null,
			"owner":"xx1111-ovh","readOnly":false,
			"identities":["urn:v1:eu:identity:user:xx1111-ovh/ci-bot"],
			"resources":[{"urn":"urn:v1:eu:resource:publicCloudProject:5f1e"},{"urn":"urn:v1:eu:resourceGroup:aa-bb"}],
			"permissions":{"allow":[{"action":"publicCloudProject:apiovh:get"},{"action":"publicCloudProject:apiovh:kube/*"}],
				"except":[{"action":"publicCloudProject:apiovh:kube/delete"}],"deny":[{"action":"publicCloudProject:apiovh:user/s3Credentials/get"}]},
			"permissionsGroups":[{"urn":"urn:v1:eu:permissionsGroup:ovh:readOnly"}],
			"conditions":{"operator":"MATCH","values":{"resource.Tag(env)":"prod"}},
			"createdAt":"2024-02-01T00:00:00Z","updatedAt":"2024-03-01T00:00:00Z","expiredAt":"2026-01-01T00:00:00Z"}]`),
		"/v2/iam/permissionsGroup": ok(`[{"id":"pg-1","name":"readOnly","description":"Read only on everything",
			"owner":"ovh","urn":"urn:v1:eu:permissionsGroup:ovh:readOnly",
			"permissions":{"allow":[{"action":"*:apiovh:get"}],"except":null,"deny":null},
			"createdAt":"2023-01-01T00:00:00Z","updatedAt":null}]`),
		"/v2/iam/resourceGroup": ok(`[{"id":"aa-bb","name":"prod","owner":"xx1111-ovh","readOnly":false,
			"urn":"urn:v1:eu:resourceGroup:aa-bb",
			"resources":[{"id":"r1","urn":"urn:v1:eu:resource:publicCloudProject:5f1e"},{"id":"r2","urn":"urn:v1:eu:resource:domain:example.com"}],
			"createdAt":"2024-01-01T00:00:00Z","updatedAt":"2024-01-02T00:00:00Z"}]`),
	}
}

func newIam(t *testing.T, runtime *plugin.Runtime) *mqlOvhcloudIam {
	t.Helper()
	res, err := NewResource(runtime, ResourceOvhcloudIam, map[string]*llx.RawData{})
	require.NoError(t, err)
	return res.(*mqlOvhcloudIam)
}

func TestIamPoliciesWalkPagesAndDecode(t *testing.T) {
	runtime, api := newTestRuntime(t, iamRoutes())
	iam := newIam(t, runtime)

	policies := iam.GetPolicies()
	require.NoError(t, policies.Error)
	require.Len(t, policies.Data, 2, "the second page must be read")
	assert.Equal(t, 1, api.hitCount("/v2/iam/policy#cursor-2"))

	admins := policies.Data[0].(*mqlOvhcloudIamPolicy)
	assert.Equal(t, "admins-all", admins.Name.Data)
	assert.Equal(t, []any{"*"}, admins.Allow.Data)
	assert.Empty(t, admins.Deny.Data)
	assert.Nil(t, admins.Conditions.Data)
	assert.Nil(t, admins.ExpiresAt.Data)
	all := admins.GetAllowsAllActions()
	require.NoError(t, all.Error)
	assert.True(t, all.Data)

	ci := policies.Data[1].(*mqlOvhcloudIamPolicy)
	assert.Equal(t, []any{"urn:v1:eu:identity:user:xx1111-ovh/ci-bot"}, ci.Identities.Data)
	assert.Equal(t, []any{"urn:v1:eu:resource:publicCloudProject:5f1e", "urn:v1:eu:resourceGroup:aa-bb"}, ci.Resources.Data)
	assert.Equal(t, []any{"publicCloudProject:apiovh:get", "publicCloudProject:apiovh:kube/*"}, ci.Allow.Data)
	assert.Equal(t, []any{"publicCloudProject:apiovh:kube/delete"}, ci.Except.Data)
	assert.Equal(t, []any{"publicCloudProject:apiovh:user/s3Credentials/get"}, ci.Deny.Data)
	assert.Equal(t, map[string]any{"operator": "MATCH", "values": map[string]any{"resource.Tag(env)": "prod"}}, ci.Conditions.Data)
	require.NotNil(t, ci.ExpiresAt.Data)
	all = ci.GetAllowsAllActions()
	require.NoError(t, all.Error)
	assert.False(t, all.Data)

	groups := ci.GetPermissionsGroups()
	require.NoError(t, groups.Error)
	require.Len(t, groups.Data, 1)
	pg := groups.Data[0].(*mqlOvhcloudIamPermissionsGroup)
	assert.Equal(t, "readOnly", pg.Name.Data)
	assert.Equal(t, []any{"*:apiovh:get"}, pg.Allow.Data)
}

func TestIamResourceGroups(t *testing.T) {
	runtime, _ := newTestRuntime(t, iamRoutes())
	groups := newIam(t, runtime).GetResourceGroups()
	require.NoError(t, groups.Error)
	require.Len(t, groups.Data, 1)
	g := groups.Data[0].(*mqlOvhcloudIamResourceGroup)
	assert.Equal(t, "urn:v1:eu:resourceGroup:aa-bb", g.Urn.Data)
	assert.Equal(t, []any{"urn:v1:eu:resource:publicCloudProject:5f1e", "urn:v1:eu:resource:domain:example.com"}, g.Resources.Data)
}

func TestIamPolicyRefusalIsForbiddenWithAction(t *testing.T) {
	// Synthetic: an IAM refusal names the missing action in details
	// (go-ovh APIError, unauthorizedActionsByIAM); no target showed this.
	runtime, _ := newTestRuntime(t, map[string]apiRoute{
		"/v2/iam/policy": status(403, `{"class":"Client::Forbidden","message":"Missing IAM permissions",
			"details":{"unauthorizedActionsByIAM":"account:apiovh:iam/policy/get"}}`),
	})
	policies := newIam(t, runtime).GetPolicies()
	require.Error(t, policies.Error)
	var lerr *llx.Error
	require.ErrorAs(t, policies.Error, &lerr)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, lerr.Kind)
	assert.Equal(t, []string{"account:apiovh:iam/policy/get"}, lerr.Permissions)
}

func TestAllowsAllActions(t *testing.T) {
	// Synthetic: iam.policy.Action values; no target showed this.
	assert.True(t, allowsAllActions([]string{"publicCloudProject:apiovh:get", "*"}))
	assert.False(t, allowsAllActions([]string{"*:apiovh:get"}))
	assert.False(t, allowsAllActions(nil))
}

// The policy's identity and resource URNs resolve to the account's identity
// users, identity groups, OAuth2 clients and resource groups, through the
// cached lists.
func TestIamPolicyTypedReferences(t *testing.T) {
	routes := iamRoutes()
	for k, v := range meRoutes() {
		routes[k] = v
	}
	runtime, api := newTestRuntime(t, routes)
	policies := newIam(t, runtime).GetPolicies()
	require.NoError(t, policies.Error)
	admins := policies.Data[0].(*mqlOvhcloudIamPolicy)
	ci := policies.Data[1].(*mqlOvhcloudIamPolicy)

	names := func(list []any, name func(any) string) []string {
		res := []string{}
		for _, x := range list {
			res = append(res, name(x))
		}
		return res
	}
	userLogin := func(x any) string { return x.(*mqlOvhcloudMeIdentityUser).Login.Data }
	groupName := func(x any) string { return x.(*mqlOvhcloudMeIdentityGroup).Name.Data }

	groups := admins.GetIdentityGroups()
	require.NoError(t, groups.Error)
	assert.Equal(t, []string{"ADMIN"}, names(groups.Data, groupName))
	clients := admins.GetOauth2Clients()
	require.NoError(t, clients.Error)
	require.Len(t, clients.Data, 1)
	assert.Equal(t, testOAuthClient, clients.Data[0].(*mqlOvhcloudMeApiOauth2Client).ClientId.Data)
	// The account URN names no identity user; it stays in the raw identities only.
	users := admins.GetIdentityUsers()
	require.NoError(t, users.Error)
	assert.Empty(t, users.Data)
	assert.Len(t, admins.Identities.Data, 3)
	rgs := admins.GetResourceGroups()
	require.NoError(t, rgs.Error)
	assert.Empty(t, rgs.Data)

	users = ci.GetIdentityUsers()
	require.NoError(t, users.Error)
	assert.Equal(t, []string{"ci-bot"}, names(users.Data, userLogin))
	groups = ci.GetIdentityGroups()
	require.NoError(t, groups.Error)
	assert.Empty(t, groups.Data)
	rgs = ci.GetResourceGroups()
	require.NoError(t, rgs.Error)
	require.Len(t, rgs.Data, 1)
	assert.Equal(t, "prod", rgs.Data[0].(*mqlOvhcloudIamResourceGroup).Name.Data)

	// Two policies cost one list of groups, not a lookup per policy.
	assert.Equal(t, 1, api.hitCount("/me/identity/group"))
	assert.Equal(t, 1, api.hitCount("/v2/iam/resourceGroup"))
}

func TestIndexByAndPick(t *testing.T) {
	// Synthetic: URN lists in the shape of iam.policy.Response; no target showed this.
	list := []any{"urn:a", "urn:b", "", "urn:c"}
	index := indexBy(list, func(x any) string { return x.(string) })
	assert.Len(t, index, 3, "an empty URN is not indexed")
	assert.Equal(t, []any{"urn:c", "urn:a"}, pick(index, []string{"urn:c", "urn:x", "urn:a", "urn:c"}))
	assert.Empty(t, pick(index, []string{""}))
	assert.Empty(t, pick(nil, []string{"urn:a"}))
}

func TestLazyIndexBuildsOnceAndRetriesFailure(t *testing.T) {
	// Synthetic: the index is built from the list once; a failed build is
	// not kept.
	var ix lazyIndex[any]
	builds := 0
	_, err := ix.get(func() (map[string]any, error) {
		builds++
		return nil, errors.New("list failed")
	})
	require.Error(t, err)
	for range 3 {
		m, err := ix.get(func() (map[string]any, error) {
			builds++
			return map[string]any{"a": 1}, nil
		})
		require.NoError(t, err)
		assert.Equal(t, 1, m["a"])
	}
	assert.Equal(t, 2, builds)
}
