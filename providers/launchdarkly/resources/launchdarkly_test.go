// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	ldapi "github.com/launchdarkly/api-client-go/v27"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/launchdarkly/connection"
)

// fixtures are the answers of the fake LaunchDarkly API, by request path.
// Every body follows the response schema of the endpoint's documentation.
var fixtures = map[string]string{
	// Synthetic: from https://launchdarkly.com/docs/api/other/get-caller-identity
	"/api/v2/caller-identity": `{"accountId":"acct-1","authKind":"token","tokenKind":"service","serviceToken":true}`,

	// Synthetic: from https://launchdarkly.com/docs/api/account-members/get-members
	"/api/v2/members": `{"_links":{},"totalCount":2,"items":[
{"_links":{},"_id":"m-admin","firstName":"Ada","role":"admin","email":"ada@example.com","_pendingInvite":false,"_verified":true,
 "customRoles":["role-id-1","release-managers"],"mfa":"enabled","_lastSeen":1700000000000,"creationDate":1600000000000,
 "teams":[{"customRoleKeys":[],"key":"platform","name":"Platform"}],"roleAttributes":{"projects":["default"]},"mfaEnforced":true},
{"_links":{},"_id":"m-new","role":"reader","email":"new@example.com","_pendingInvite":true,"_verified":false,
 "customRoles":[],"mfa":"disabled","_lastSeen":0,"creationDate":1600000000000,"teams":[{"customRoleKeys":[],"key":"ops","name":"Ops"}]}]}`,

	// Synthetic: from https://launchdarkly.com/docs/api/teams/get-teams with
	// expand=roleAttributes,roles,maintainers. The platform team answers all
	// of its roles and maintainers; the ops team answers one of its two roles
	// and no maintainers, so both are listed again. The platform team has no
	// fixture for /roles or /maintainers: a call for them fails the test.
	"/api/v2/teams": `{"totalCount":2,"items":[{"key":"platform","name":"Platform","description":"Platform team",
"_creationDate":1600000000000,"_lastModified":1610000000000,"_idpSynced":true,"roleAttributes":{"projects":["default"]},
"roles":{"totalCount":1,"items":[{"key":"release-managers","name":"Release managers"}]},
"maintainers":{"totalCount":1,"items":[{"_links":{},"_id":"m-admin","role":"admin","email":"ada@example.com"}]}},
{"key":"ops","name":"Ops","roles":{"totalCount":2,"items":[{"key":"readers-plus","name":"Readers plus"}]}}]}`,
	// Synthetic: from https://launchdarkly.com/docs/api/teams/get-team-maintainers
	"/api/v2/teams/ops/maintainers": `{"totalCount":1,"items":[{"_links":{},"_id":"m-new","role":"reader","email":"new@example.com"}]}`,
	// Synthetic: from https://launchdarkly.com/docs/api/teams/get-team-roles
	"/api/v2/teams/ops/roles": `{"totalCount":2,"items":[{"key":"readers-plus","name":"Readers plus"},{"key":"release-managers","name":"Release managers"}]}`,

	// Synthetic: from https://launchdarkly.com/docs/api/custom-roles/get-custom-roles
	"/api/v2/roles": `{"totalCount":2,"items":[
{"_id":"role-id-1","_links":{},"key":"readers-plus","name":"Readers plus","policy":[{"effect":"allow","actions":["*"],"resources":["proj/*:env/test:flag/*"]}]},
{"_id":"role-id-2","_links":{},"key":"release-managers","name":"Release managers","basePermissions":"no_access",
 "policy":[{"effect":"deny","notActions":["viewProject"],"notResources":["proj/*"]}]}]}`,

	// Synthetic: from https://launchdarkly.com/docs/api/access-tokens/get-tokens
	"/api/v2/tokens": `{"totalCount":2,"items":[
{"_id":"tok-admin","ownerId":"acct-1","memberId":"m-admin","name":"ci","creationDate":1600000000000,"lastModified":1600000000000,
 "role":"admin","token":"tokvalue-admin-7f3a","serviceToken":true,"_links":{},"defaultApiVersion":20240415},
{"_id":"tok-inline","ownerId":"acct-1","memberId":"m-gone","name":"script","creationDate":1600000000000,"lastModified":1600000000000,
 "customRoleIds":["role-id-2"],"inlineRole":[{"effect":"allow","actions":["updateOn"],"resources":["proj/default:env/test:flag/*"]}],
 "token":"tokvalue-inline-9c1e","_links":{},"lastUsed":1700000000000,"expiry":1800000000000}]}`,

	// Synthetic: from https://launchdarkly.com/docs/api/projects/get-projects
	"/api/v2/projects": `{"_links":{},"totalCount":1,"items":[{"_links":{},"_id":"proj-1","key":"default","includeInSnippetByDefault":false,
"defaultClientSideAvailability":{"usingMobileKey":true,"usingEnvironmentId":false},"name":"Default","tags":["core"]}]}`,
	// Synthetic: from https://launchdarkly.com/docs/api/environments/get-environments-by-project
	"/api/v2/projects/default/environments": `{"totalCount":2,"items":[
{"_links":{},"_id":"env-prod","key":"production","name":"Production","apiKey":"sdk-secret-prod","mobileKey":"mob-secret-prod","color":"417505",
 "defaultTtl":5,"secureMode":true,"defaultTrackEvents":false,"requireComments":true,"confirmChanges":true,"tags":[],"critical":true,
 "approvalSettings":{"required":true,"bypassApprovalsForPendingChanges":false,"minNumApprovals":2,"canReviewOwnRequest":false,
  "canApplyDeclinedChanges":false,"serviceKind":"launchdarkly","serviceConfig":{"token":"external-secret"},"requiredApprovalTags":[]},
 "resourceApprovalSettings":{"segment":{"required":false,"bypassApprovalsForPendingChanges":false,"minNumApprovals":1,"canReviewOwnRequest":true,
  "canApplyDeclinedChanges":true,"serviceKind":"launchdarkly","serviceConfig":{"token":"external-secret"},"requiredApprovalTags":["prod"]}}},
{"_links":{},"_id":"env-test","key":"test","name":"Test","apiKey":"sdk-secret-test","mobileKey":"mob-secret-test","color":"F5A623",
 "defaultTtl":0,"secureMode":false,"defaultTrackEvents":false,"requireComments":false,"confirmChanges":false,"tags":[],"critical":false}]}`,
	// Synthetic: from https://launchdarkly.com/docs/api/feature-flags/get-feature-flags
	"/api/v2/flags/default": `{"_links":{},"totalCount":1,"items":[{"name":"Dark mode","kind":"boolean","key":"dark-mode","_version":3,
"creationDate":1600000000000,"variations":[],"temporary":true,"tags":["ui"],"_links":{},"maintainerId":"m-admin",
"experiments":{"baselineIdx":0,"items":[]},"customProperties":{},"archived":false}]}`,

	// Synthetic: from https://launchdarkly.com/docs/api/webhooks/get-all-webhooks
	"/api/v2/webhooks": `{"_links":{},"items":[
{"_links":{},"_id":"wh-signed","name":"audit sink","url":"https://user:pw@hooks.example.com/path/with-token?key=abc","secret":"frobozz","on":true,"tags":[]},
{"_links":{},"_id":"wh-plain","url":"http://plain.example.com/hook","on":false,"tags":["legacy"],
 "statements":[{"effect":"allow","actions":["*"],"resources":["proj/*"]}]}]}`,

	// Synthetic: from https://launchdarkly.com/docs/api/relay-proxy-configurations/get-relay-proxy-configs
	"/api/v2/account/relay-auto-configs": `{"items":[{"_id":"relay-1","_creator":{"_links":{},"_id":"m-admin","role":"admin","email":"ada@example.com"},
"name":"edge","policy":[{"effect":"allow","actions":["*"],"resources":["proj/*:env/production"]}],"fullKey":"rel-secret-full",
"displayKey":"relaydisplay-4b2d","creationDate":1600000000000,"lastModified":1610000000000}]}`,

	// Synthetic: from https://launchdarkly.com/docs/api/ip-allowlist-beta/get-ip-allowlist
	"/api/v2/account/ip-allowlist": `{"sessionAllowlistEnabled":false,"apiTokenAllowlistEnabled":true,"totalCount":1,
"entries":[{"_id":"ip-1","ipAddress":"198.51.100.7","_createdAt":1700000000000,"_updatedAt":1700000000000}]}`,

	// Synthetic: from https://launchdarkly.com/docs/api/audit-log/get-audit-log-entries
	"/api/v2/auditlog": `{"_links":{},"items":[{"_links":{},"_id":"log-1","_accountId":"acct-1","date":1700000000000,"accesses":[],
"kind":"flag","name":"Dark mode","description":"","shortDescription":"turned on","comment":"rollout",
"member":{"_id":"m-admin","email":"ada@example.com"},"token":{"_id":"tok-admin","name":"ci","ending":"tokvalue-admin-7f3a"}}]}`,
}

// testRuntime returns a runtime whose connection talks to a fake LaunchDarkly
// API that answers with fixtures. The filtered flag listing (the archived
// walk) answers as its documented filter would.
func testRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := fixtures[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/api/v2/flags/default" && r.URL.Query().Get("filter") == "state:archived" {
			body = `{"_links":{},"totalCount":0,"items":[]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Type:        "launchdarkly",
		Options:     map[string]string{connection.OPTION_API_HOST: srv.URL},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "api-test-token")},
	}
	conn, err := connection.NewLaunchdarklyConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	return plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
}

func testAccount(t *testing.T, runtime *plugin.Runtime) *mqlLaunchdarkly {
	t.Helper()
	acc, err := account(runtime)
	require.NoError(t, err)
	return acc
}

func TestAccountIdentity(t *testing.T) {
	acc := testAccount(t, testRuntime(t))
	assert.Equal(t, "acct-1", acc.AccountId.Data)
	assert.Equal(t, "token", acc.AuthKind.Data)
	assert.Equal(t, "service", acc.TokenKind.Data)
}

func TestIPAllowlist(t *testing.T) {
	acc := testAccount(t, testRuntime(t))
	al := acc.GetIpAllowlist()
	require.NoError(t, al.Error)
	assert.False(t, al.Data.SessionAllowlistEnabled.Data)
	assert.True(t, al.Data.ApiTokenAllowlistEnabled.Data)
	require.Len(t, al.Data.Entries.Data, 1)
	entry := al.Data.Entries.Data[0].(map[string]any)
	assert.Equal(t, "198.51.100.7", entry["ipAddress"])
	assert.Nil(t, entry["description"])
	assert.Equal(t, "2023-11-14T22:13:20Z", entry["createdAt"])

	// The resource path launchdarkly.ipAllowlist is the field's path too; it
	// must resolve to the same filled resource, not a blank one.
	direct, err := NewResource(acc.MqlRuntime, "launchdarkly.ipAllowlist", map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.True(t, direct.(*mqlLaunchdarklyIpAllowlist).ApiTokenAllowlistEnabled.Data)
	assert.Same(t, al.Data, direct)
}

func TestAuditLog(t *testing.T) {
	acc := testAccount(t, testRuntime(t))
	log := acc.GetAuditLog()
	require.NoError(t, log.Error)
	require.Len(t, log.Data, 1)
	entry := log.Data[0].(*mqlLaunchdarklyAuditLogEntry)
	assert.Equal(t, "flag", entry.Kind.Data)
	assert.Equal(t, "rollout", entry.Comment.Data)
	assert.Equal(t, time.UnixMilli(1700000000000).UTC(), *entry.CreatedAt.Data)

	member := entry.GetActor()
	require.NoError(t, member.Error)
	assert.Equal(t, "m-admin", member.Data.Id.Data)
	assert.Equal(t, "ada@example.com", entry.ActorEmail.Data)

	token := entry.GetAccessToken()
	require.NoError(t, token.Error)
	assert.Equal(t, "tok-admin", token.Data.Id.Data)
}

func TestStatements(t *testing.T) {
	got := statements([]ldapi.Statement{
		{Effect: "allow", Actions: []string{"*"}, Resources: []string{"proj/*"}},
		{Effect: "deny", NotActions: []string{"deleteFlag"}, NotResources: []string{"proj/a"}},
	})
	require.Len(t, got, 2)
	allow := got[0].(map[string]any)
	assert.Equal(t, "allow", allow["effect"])
	assert.Equal(t, []any{"*"}, allow["actions"])
	assert.Equal(t, []any{"proj/*"}, allow["resources"])
	// Absent lists are empty, not null.
	assert.Equal(t, []any{}, allow["notActions"])
	assert.Equal(t, []any{}, allow["notResources"])

	deny := got[1].(map[string]any)
	assert.Equal(t, []any{"deleteFlag"}, deny["notActions"])
	assert.Equal(t, []any{}, deny["actions"])

	assert.Equal(t, []any{}, statements(nil))
}

func TestRoleAttributes(t *testing.T) {
	assert.Equal(t, map[string]any{}, roleAttributes(nil))
	attrs := map[string][]string{"projects": {"a", "b"}}
	assert.Equal(t, map[string]any{"projects": []any{"a", "b"}}, roleAttributes(&attrs))
}

func TestMsTime(t *testing.T) {
	assert.Nil(t, msTime(0), "LaunchDarkly reports 0 for a time it has no value for")
	assert.Nil(t, msTimePtr(nil))
	got := msTime(1700000000000)
	require.NotNil(t, got)
	assert.Equal(t, int64(1700000000), got.Unix())
	assert.Nil(t, msTimeString(0))
	assert.Equal(t, "2023-11-14T22:13:20Z", msTimeString(1700000000000))
}

func TestURLParts(t *testing.T) {
	host, scheme := urlParts("https://user:pw@hooks.example.com:8443/path/token?key=abc")
	assert.Equal(t, "hooks.example.com", host)
	assert.Equal(t, "https", scheme)

	host, scheme = urlParts("::not a url")
	assert.Equal(t, "", host)
	assert.Equal(t, "", scheme)
}

// fieldsOf returns the fields the generated code serves for a resource.
func fieldsOf(name string) []string {
	var fields []string
	for key := range getDataFields {
		if strings.HasPrefix(key, name+".") && !strings.Contains(key[len(name)+1:], ".") {
			fields = append(fields, key[len(name)+1:])
		}
	}
	return fields
}

// TestNoSecretInAnyField reads every field of every resource the fixtures
// produce and checks that none of the secret values in the fixtures appears.
func TestNoSecretInAnyField(t *testing.T) {
	runtime := testRuntime(t)
	acc := testAccount(t, runtime)

	resources := []plugin.Resource{acc}
	list := func(v *plugin.TValue[[]any]) []any {
		require.NoError(t, v.Error)
		return v.Data
	}
	for _, l := range [][]any{
		list(acc.GetMembers()), list(acc.GetTeams()), list(acc.GetCustomRoles()), list(acc.GetAccessTokens()),
		list(acc.GetWebhooks()), list(acc.GetRelayProxyConfigurations()), list(acc.GetAuditLog()),
	} {
		for _, r := range l {
			resources = append(resources, r.(plugin.Resource))
		}
	}
	for _, p := range list(acc.GetProjects()) {
		project := p.(*mqlLaunchdarklyProject)
		resources = append(resources, project)
		for _, r := range list(project.GetEnvironments()) {
			resources = append(resources, r.(plugin.Resource))
		}
		for _, r := range list(project.GetFeatureFlags()) {
			resources = append(resources, r.(plugin.Resource))
		}
	}
	al := acc.GetIpAllowlist()
	require.NoError(t, al.Error)
	resources = append(resources, al.Data)

	secrets := []string{"api-test-token", "sdk-secret", "mob-secret", "external-secret", "rel-secret-full", "frobozz", "with-token", "key=abc", "tokvalue-admin-7f3a", "tokvalue-inline-9c1e", "pw@", "relaydisplay-4b2d"}
	checked := 0
	for _, r := range resources {
		fields := fieldsOf(r.MqlName())
		require.NotEmpty(t, fields, r.MqlName())
		for _, field := range fields {
			res := GetData(r, field, nil)
			if res.Data == nil {
				continue
			}
			str := fmt.Sprintf("%#v", res.Data.RawData().Value)
			for _, secret := range secrets {
				assert.NotContains(t, str, secret, "%s.%s", r.MqlName(), field)
			}
			checked++
		}
	}
	assert.Greater(t, checked, 100)
}
