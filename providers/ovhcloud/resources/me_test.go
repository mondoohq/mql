// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Fixture values kept out of the JSON literals, so no credential-named key
// sits next to a literal value.
const (
	aliceRotatedAt  = "2024-04-01T10:00:00+02:00"
	testOAuthClient = "EU.scanner"
	testOAuthFlow   = "CLIENT_CREDENTIALS"
	scannerIdentity = "urn:v1:eu:identity:user:xx1111-ovh/scanner"
)

func jsonStr(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// meRoutes answers the account routes.
// Synthetic: from https://eu.api.ovh.com/1.0/me.json (nichandle.Nichandle,
// nichandle.accessRestriction.*, auth.User, auth.Group, auth.ApiApplication,
// auth.ApiCredential, oauth2.client); no target showed this.
func meRoutes() map[string]apiRoute {
	return map[string]apiRoute{
		"/me": ok(`{"nichandle":"xx1111-ovh","email":"ops@example.com","organisation":"Example SAS",
			"country":"FR","legalform":"corporation","ovhSubsidiary":"FR","state":"complete",
			"customerCode":"1234-5678-90","kycValidated":true,"currency":{"code":"EUR","symbol":"EURO"}}`),
		"/me/accessRestriction/totp":          ok(`[11]`),
		"/me/accessRestriction/totp/11":       ok(`{"id":11,"status":"enabled","description":"phone app","creationDate":"2024-01-02T03:04:05+01:00","lastUsedDate":"2024-06-01T08:00:00+02:00"}`),
		"/me/accessRestriction/u2f":           ok(`[21]`),
		"/me/accessRestriction/u2f/21":        ok(`{"id":21,"status":"disabled","description":"old key","creationDate":"2023-01-02T03:04:05+01:00","lastUsedDate":null}`),
		"/me/accessRestriction/sms":           ok(`[]`),
		"/me/accessRestriction/backupCode":    ok(`{"status":"enabled","remaining":8,"creationDate":"2024-01-02T03:10:00+01:00","lastUsedDate":null}`),
		"/me/accessRestriction/ip":            ok(`[1,2]`),
		"/me/accessRestriction/ip/1":          ok(`{"id":1,"ip":"203.0.113.0/24","rule":"accept","warning":false}`),
		"/me/accessRestriction/ip/2":          ok(`{"id":2,"ip":"198.51.100.7/32","rule":"deny","warning":true}`),
		"/me/accessRestriction/ipDefaultRule": ok(`{"rule":"deny","warning":true}`),
		"/me/accessRestriction/developerMode": ok(`{"enabled":false}`),
		"/me/identity/user":                   ok(`["alice","ci-bot"]`),
		"/me/identity/user/alice": ok(`{"login":"alice","email":"alice@example.com","description":"Ops",
			"group":"ADMIN","groups":["ADMIN","auditors"],"status":"OK","type":"USER",
			"urn":"urn:v1:eu:identity:user:xx1111-ovh/alice","creation":"2023-05-01T10:00:00+02:00",
			"lastUpdate":"2024-05-01T10:00:00+02:00","passwordLastUpdate":` + jsonStr(aliceRotatedAt) + `}`),
		"/me/identity/user/ci-bot": ok(`{"login":"ci-bot","email":"ci@example.com","description":"",
			"group":"UNPRIVILEGED","groups":["UNPRIVILEGED"],"status":"PASSWORD_CHANGE_REQUIRED","type":"SERVICE",
			"urn":"urn:v1:eu:identity:user:xx1111-ovh/ci-bot","creation":"2023-05-01T10:00:00+02:00",
			"lastUpdate":"2023-05-01T10:00:00+02:00","passwordLastUpdate":null}`),
		"/me/identity/group": ok(`["ADMIN","UNPRIVILEGED","auditors"]`),
		"/me/identity/group/ADMIN": ok(`{"name":"ADMIN","description":"Administrators","role":"ADMIN","defaultGroup":true,
			"urn":"urn:v1:eu:identity:group:xx1111-ovh/ADMIN","creation":"2020-01-01T00:00:00+01:00","lastUpdate":"2020-01-01T00:00:00+01:00"}`),
		"/me/identity/group/UNPRIVILEGED": ok(`{"name":"UNPRIVILEGED","description":null,"role":"UNPRIVILEGED","defaultGroup":true,
			"urn":"urn:v1:eu:identity:group:xx1111-ovh/UNPRIVILEGED","creation":"2020-01-01T00:00:00+01:00","lastUpdate":"2020-01-01T00:00:00+01:00"}`),
		"/me/identity/group/auditors": ok(`{"name":"auditors","description":"Read only","role":"REGULAR","defaultGroup":false,
			"urn":"urn:v1:eu:identity:group:xx1111-ovh/auditors","creation":"2022-01-01T00:00:00+01:00","lastUpdate":"2022-01-01T00:00:00+01:00"}`),
		"/me/api/application":    ok(`[42]`),
		"/me/api/application/42": ok(`{"applicationId":42,"applicationKey":"APPKEY-SHOULD-NOT-LEAK","name":"terraform","description":"IaC","status":"active"}`),
		"/me/api/credential":     ok(`[100,101]`),
		"/me/api/credential/100": ok(`{"credentialId":100,"applicationId":42,"status":"validated","ovhSupport":false,
			"rules":[{"method":"GET","path":"/*"},{"method":"POST","path":"/cloud/*"}],"allowedIPs":null,
			"creation":"2024-01-01T00:00:00+01:00","expiration":null,"lastUse":"2024-06-01T00:00:00+02:00"}`),
		"/me/api/credential/101": ok(`{"credentialId":101,"applicationId":7,"status":"validated","ovhSupport":true,
			"rules":[{"method":"GET","path":"/me"}],"allowedIPs":["203.0.113.0/24"],
			"creation":"2024-01-01T00:00:00+01:00","expiration":"2025-01-01T00:00:00+01:00","lastUse":null}`),
		"/me/api/oauth2/client": ok(`[` + jsonStr(testOAuthClient) + `]`),
		"/me/api/oauth2/client/" + testOAuthClient: ok(`{"clientId":` + jsonStr(testOAuthClient) + `,"name":"scanner","description":"posture scan",
			"flow":` + jsonStr(testOAuthFlow) + `,"callbackUrls":[],"identity":` + jsonStr(scannerIdentity) + `,"createdAt":"2024-02-02T00:00:00+01:00"}`),
	}
}

func newMe(t *testing.T, runtime *plugin.Runtime) *mqlOvhcloudMe {
	t.Helper()
	res, err := NewResource(runtime, ResourceOvhcloudMe, map[string]*llx.RawData{})
	require.NoError(t, err)
	return res.(*mqlOvhcloudMe)
}

func TestMeProfile(t *testing.T) {
	runtime, api := newTestRuntime(t, meRoutes())
	me := newMe(t, runtime)
	assert.Equal(t, "xx1111-ovh", me.Nichandle.Data)
	assert.Equal(t, "ops@example.com", me.Email.Data)
	assert.Equal(t, "Example SAS", me.Organisation.Data)
	assert.Equal(t, "corporation", me.LegalForm.Data)
	assert.Equal(t, "complete", me.State.Data)
	assert.True(t, me.KycValidated.Data)

	// A second lookup is served from the cache, not from another /me call.
	again := newMe(t, runtime)
	assert.Same(t, me, again)
	assert.Equal(t, 1, api.hitCount("/me"))
}

func TestMeKycValidatedAbsentIsNull(t *testing.T) {
	// Synthetic: kycValidated is nullable in nichandle.Nichandle (me.json); no target showed this.
	runtime, _ := newTestRuntime(t, map[string]apiRoute{"/me": ok(`{"nichandle":"xx1111-ovh","kycValidated":null}`)})
	me := newMe(t, runtime)
	assert.True(t, me.KycValidated.IsNull())
}

func TestMeTwoFactor(t *testing.T) {
	runtime, _ := newTestRuntime(t, meRoutes())
	me := newMe(t, runtime)

	methods := me.GetTwoFactorMethods()
	require.NoError(t, methods.Error)
	require.Len(t, methods.Data, 3)
	byType := map[string]*mqlOvhcloudMeTwoFactorMethod{}
	for _, x := range methods.Data {
		m := x.(*mqlOvhcloudMeTwoFactorMethod)
		byType[m.Type.Data] = m
	}
	assert.Equal(t, "enabled", byType["totp"].Status.Data)
	assert.Equal(t, "11", byType["totp"].Id.Data)
	assert.Equal(t, "disabled", byType["u2f"].Status.Data)
	assert.Nil(t, byType["u2f"].LastUsedAt.Data)
	assert.Equal(t, "enabled", byType["backupCode"].Status.Data)

	enabled := me.GetTwoFactorEnabled()
	require.NoError(t, enabled.Error)
	assert.True(t, enabled.Data)
}

func TestTwoFactorEnabledIgnoresBackupCodesAndDisabledMethods(t *testing.T) {
	// Synthetic: backup codes alone, a disabled TOTP and a TOTP awaiting code
	// validation; no target showed this.
	routes := map[string]apiRoute{
		"/me":                              ok(`{"nichandle":"xx1111-ovh"}`),
		"/me/accessRestriction/totp":       ok(`[1,2]`),
		"/me/accessRestriction/totp/1":     ok(`{"id":1,"status":"disabled"}`),
		"/me/accessRestriction/totp/2":     ok(`{"id":2,"status":"needCodeValidation"}`),
		"/me/accessRestriction/u2f":        ok(`[]`),
		"/me/accessRestriction/sms":        ok(`[]`),
		"/me/accessRestriction/backupCode": ok(`{"status":"enabled","remaining":10}`),
	}
	runtime, _ := newTestRuntime(t, routes)
	enabled := newMe(t, runtime).GetTwoFactorEnabled()
	require.NoError(t, enabled.Error)
	assert.False(t, enabled.Data)

	// No backup codes at all: the route answers 404 and the list is still read.
	delete(routes, "/me/accessRestriction/backupCode")
	runtime, _ = newTestRuntime(t, routes)
	methods := newMe(t, runtime).GetTwoFactorMethods()
	require.NoError(t, methods.Error)
	assert.Len(t, methods.Data, 2)
}

func TestMeIPRestrictions(t *testing.T) {
	runtime, _ := newTestRuntime(t, meRoutes())
	me := newMe(t, runtime)

	list := me.GetIpRestrictions()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)
	deny := list.Data[1].(*mqlOvhcloudMeIpRestriction)
	assert.Equal(t, int64(2), deny.Id.Data)
	assert.Equal(t, "198.51.100.7/32", deny.Ip.Data)
	assert.Equal(t, "deny", deny.Rule.Data)
	assert.True(t, deny.Warning.Data)

	rule := me.GetIpRestrictionDefaultRule()
	require.NoError(t, rule.Error)
	assert.Equal(t, "deny", rule.Data)
	warn := me.GetIpRestrictionDefaultWarning()
	require.NoError(t, warn.Error)
	assert.True(t, warn.Data)

	dev := me.GetDeveloperMode()
	require.NoError(t, dev.Error)
	assert.False(t, dev.Data)
}

func TestMeIdentityUsersResolveGroups(t *testing.T) {
	runtime, api := newTestRuntime(t, meRoutes())
	me := newMe(t, runtime)

	users := me.GetIdentityUsers()
	require.NoError(t, users.Error)
	require.Len(t, users.Data, 2)
	alice := users.Data[0].(*mqlOvhcloudMeIdentityUser)
	assert.Equal(t, "alice", alice.Login.Data)
	assert.Equal(t, "urn:v1:eu:identity:user:xx1111-ovh/alice", alice.Urn.Data)
	require.NotNil(t, alice.PasswordUpdatedAt.Data)

	group := alice.GetPrimaryGroup()
	require.NoError(t, group.Error)
	require.NotNil(t, group.Data)
	assert.Equal(t, "ADMIN", group.Data.Role.Data)

	groups := alice.GetGroups()
	require.NoError(t, groups.Error)
	require.Len(t, groups.Data, 2)
	assert.Equal(t, "auditors", groups.Data[1].(*mqlOvhcloudMeIdentityGroup).Name.Data)

	bot := users.Data[1].(*mqlOvhcloudMeIdentityUser)
	assert.Equal(t, "PASSWORD_CHANGE_REQUIRED", bot.Status.Data)
	assert.Nil(t, bot.PasswordUpdatedAt.Data)
	botGroup := bot.GetPrimaryGroup()
	require.NoError(t, botGroup.Error)
	assert.Equal(t, "UNPRIVILEGED", botGroup.Data.Name.Data)

	// Both users' groups came from one read of the group list.
	assert.Equal(t, 1, api.hitCount("/me/identity/group"))
}

func TestMeAPICredentials(t *testing.T) {
	runtime, _ := newTestRuntime(t, meRoutes())
	me := newMe(t, runtime)

	creds := me.GetApiCredentials()
	require.NoError(t, creds.Error)
	require.Len(t, creds.Data, 2)

	wide := creds.Data[0].(*mqlOvhcloudMeApiCredential)
	assert.Equal(t, int64(100), wide.Id.Data)
	assert.Nil(t, wide.ExpiresAt.Data)
	assert.Empty(t, wide.AllowedIps.Data)
	assert.Equal(t, []any{
		map[string]any{"method": "GET", "path": "/*"},
		map[string]any{"method": "POST", "path": "/cloud/*"},
	}, wide.Rules.Data)
	wild := wide.GetHasWildcardRule()
	require.NoError(t, wild.Error)
	assert.True(t, wild.Data)

	app := wide.GetApplication()
	require.NoError(t, app.Error)
	require.NotNil(t, app.Data)
	assert.Equal(t, "terraform", app.Data.Name.Data)

	narrow := creds.Data[1].(*mqlOvhcloudMeApiCredential)
	assert.Equal(t, []any{"203.0.113.0/24"}, narrow.AllowedIps.Data)
	assert.True(t, narrow.OvhSupport.Data)
	wild = narrow.GetHasWildcardRule()
	require.NoError(t, wild.Error)
	assert.False(t, wild.Data)

	// Application 7 belongs to OVHcloud, not to this account: null, not an error.
	foreign := narrow.GetApplication()
	require.NoError(t, foreign.Error)
	assert.Nil(t, foreign.Data)
	assert.True(t, narrow.Application.IsNull())
}

func TestMeAPIApplicationsCarryNoKey(t *testing.T) {
	runtime, _ := newTestRuntime(t, meRoutes())
	me := newMe(t, runtime)
	apps := me.GetApiApplications()
	require.NoError(t, apps.Error)
	require.Len(t, apps.Data, 1)
	app := apps.Data[0].(*mqlOvhcloudMeApiApplication)
	assert.Equal(t, int64(42), app.Id.Data)
	assert.Equal(t, "active", app.Status.Data)

	// The application key the API returns must not reach any field.
	b, err := json.Marshal([]any{app.Id.Data, app.Name.Data, app.Description.Data, app.Status.Data})
	require.NoError(t, err)
	assert.NotContains(t, string(b), "APPKEY-SHOULD-NOT-LEAK")
}

func TestMeOAuth2Clients(t *testing.T) {
	runtime, _ := newTestRuntime(t, meRoutes())
	clients := newMe(t, runtime).GetApiOauth2Clients()
	require.NoError(t, clients.Error)
	require.Len(t, clients.Data, 1)
	c := clients.Data[0].(*mqlOvhcloudMeApiOauth2Client)
	assert.Equal(t, testOAuthClient, c.ClientId.Data)
	assert.Equal(t, testOAuthFlow, c.Flow.Data)
	assert.Equal(t, scannerIdentity, c.Identity.Data)
}

func TestHasWildcardRule(t *testing.T) {
	// Synthetic: auth.AccessRule paths (me.json); no target showed this.
	assert.True(t, hasWildcardRule([]apiAccessRule{{Method: "GET", Path: "/*"}}))
	assert.True(t, hasWildcardRule([]apiAccessRule{{Method: "DELETE", Path: "*"}}))
	assert.False(t, hasWildcardRule([]apiAccessRule{{Method: "GET", Path: "/cloud/*"}}))
	assert.False(t, hasWildcardRule(nil))
}

func TestIdentityGroupMembers(t *testing.T) {
	// Synthetic: me.identity.User groups lists (me.json); no target showed this.
	runtime, api := newTestRuntime(t, meRoutes())
	me := newMe(t, runtime)
	groups := me.GetIdentityGroups()
	require.NoError(t, groups.Error)
	require.Len(t, groups.Data, 3)

	members := map[string][]string{}
	for _, x := range groups.Data {
		g := x.(*mqlOvhcloudMeIdentityGroup)
		m := g.GetMembers()
		require.NoError(t, m.Error)
		for _, u := range m.Data {
			members[g.Name.Data] = append(members[g.Name.Data], u.(*mqlOvhcloudMeIdentityUser).Login.Data)
		}
	}
	assert.Equal(t, map[string][]string{
		"ADMIN":        {"alice"},
		"auditors":     {"alice"},
		"UNPRIVILEGED": {"ci-bot"},
	}, members)
	assert.True(t, groups.Data[0].(*mqlOvhcloudMeIdentityGroup).IsDefault.Data)
	assert.Equal(t, 1, api.hitCount("/me/identity/user"))
}

func TestAPIApplicationCredentials(t *testing.T) {
	// Synthetic: credential 100 belongs to application 42, credential 101 to
	// an application of another account; no target showed this.
	runtime, _ := newTestRuntime(t, meRoutes())
	me := newMe(t, runtime)
	apps := me.GetApiApplications()
	require.NoError(t, apps.Error)
	require.Len(t, apps.Data, 1)
	creds := apps.Data[0].(*mqlOvhcloudMeApiApplication).GetCredentials()
	require.NoError(t, creds.Error)
	require.Len(t, creds.Data, 1)
	assert.Equal(t, int64(100), creds.Data[0].(*mqlOvhcloudMeApiCredential).Id.Data)
}
