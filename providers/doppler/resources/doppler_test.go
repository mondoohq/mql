// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/doppler/connection"
)

// The fixtures below are the example responses of the Doppler API reference,
// adapted where noted so that references between them resolve. No live
// Doppler workplace was available.

// Synthetic: from https://docs.doppler.com/reference/workplace-get
const workplaceJSON = `{
  "workplace": {
    "id": "188f5",
    "name": "Test Workplace",
    "billing_email": "billing@example.com",
    "security_email": "security@example.com"
  }
}`

// Synthetic: from https://docs.doppler.com/reference/auth-me
const meJSON = `{
  "slug": "5ba6e0fd-a80a-4c39-9e85-3d5230d44e62",
  "name": "Doppler-Test",
  "created_at": "2023-06-15T20:17:33.539Z",
  "last_seen_at": "2023-06-16T17:09:16.079Z",
  "type": "cli",
  "token_preview": "dp.ct...b8aked",
  "workplace": {"slug": "2faa85f6610102d983522", "name": "Doppler University"}
}`

// Synthetic: from https://docs.doppler.com/reference/users-list
const usersJSON = `{
  "workplace_users": [
    {
      "id": "45786c9a-8c97-4f5b-a35b-ce941796502b",
      "access": "owner",
      "created_at": "2020-09-01T23:57:27.052Z",
      "user": {
        "email": "test@example.com",
        "name": "John Appleseed",
        "username": "john",
        "profile_image_url": ""
      }
    }
  ],
  "page": 1,
  "success": true
}`

// Synthetic: from https://docs.doppler.com/reference/groups-list, plus the
// workplace_role the Terraform provider's Group model reads, set to the
// workplace role of the other fixtures.
const groupsJSON = `{
  "groups": [{
    "name": "group",
    "slug": "00000000-0000-0000-0000-000000000000",
    "created_at": "2023-08-01T00:00:00.000Z",
    "default_project_role": {"identifier": "no_access"},
    "workplace_role": {"identifier": "custom"}
  }]
}`

// Synthetic: from https://docs.doppler.com/reference/groups-get; the project
// slug and the member slug are changed to the project and user of the other
// fixtures.
const groupJSON = `{
  "group": {
    "name": "group",
    "slug": "00000000-0000-0000-0000-000000000000",
    "created_at": "2023-08-01T00:00:00.000Z",
    "default_project_role": {"identifier": "no_access"},
    "projects": [{"name": "Compression", "slug": "compression", "role": {"identifier": "viewer"}}],
    "members": [{"type": "workplace_user", "slug": "45786c9a-8c97-4f5b-a35b-ce941796502b"}]
  }
}`

// Synthetic: from https://docs.doppler.com/reference/workplace_roles-list
const workplaceRolesJSON = `{
  "roles": [{
    "name": "custom",
    "permissions": ["team"],
    "identifier": "custom",
    "created_at": "2023-08-01T00:00:00.000Z",
    "is_custom_role": false,
    "is_inline_role": false
  }]
}`

// Synthetic: from https://docs.doppler.com/reference/project_roles-list, plus
// the built-in collaborator and no_access roles the other fixtures reference.
const projectRolesJSON = `{
  "roles": [
    {"name": "custom", "permissions": ["enclave_config_logs"], "identifier": "custom", "created_at": "2023-08-01T00:00:00.000Z", "is_custom_role": true},
    {"name": "Collaborator", "permissions": ["enclave_config_logs"], "identifier": "collaborator", "created_at": "2023-08-01T00:00:00.000Z", "is_custom_role": false},
    {"name": "No Access", "permissions": [], "identifier": "no_access", "created_at": "2023-08-01T00:00:00.000Z", "is_custom_role": false}
  ]
}`

// Synthetic: from https://docs.doppler.com/reference/service_accounts-list
const serviceAccountsJSON = `{
  "service_accounts": [{
    "name": "sa",
    "slug": "00000000-0000-0000-0000-000000000001",
    "created_at": "2023-08-01T00:00:00.000Z",
    "workplace_role": {
      "name": "Custom",
      "permissions": ["team"],
      "identifier": "custom",
      "created_at": "2023-08-01T00:00:00.000Z",
      "is_custom_role": false,
      "is_inline_role": true
    }
  }]
}`

// Synthetic: from https://docs.doppler.com/reference/service_account_tokens-list,
// plus a second token without expiry or use.
const apiTokensJSON = `{
  "api_tokens": [
    {"name": "token", "slug": "00000000-0000-0000-0000-000000000000", "created_at": "2023-08-01T00:00:00.000Z", "last_seen_at": "2024-01-05T00:00:00.000Z", "expires_at": "2024-02-01T00:00:00.000Z"},
    {"name": "forever", "slug": "00000000-0000-0000-0000-000000000002", "created_at": "2023-08-01T00:00:00.000Z", "last_seen_at": null, "expires_at": null}
  ],
  "success": true
}`

// Synthetic: from https://docs.doppler.com/reference/projects-list
const projectsJSON = `{
  "page": 1,
  "projects": [
    {
      "id": "ed0c2a68b6",
      "slug": "compression",
      "name": "Compression",
      "description": "Super rad middle-out compression algo.",
      "created_at": "2019-03-26T03:16:20.233Z"
    }
  ]
}`

// Synthetic: from https://docs.doppler.com/reference/environments-list; the
// documented response has no personal_configs, the field the Terraform
// provider reads, so prd carries it here to cover the decode.
const environmentsJSON = `{
  "environments": [
    {"id": "dev", "name": "Development", "initial_fetch_at": "2019-11-21T03:45:47.982Z", "created_at": "2019-11-19T07:19:00.476Z", "project": "ed0c2a68b6"},
    {"id": "stg", "name": "Staging", "initial_fetch_at": null, "created_at": "2019-11-19T07:19:00.484Z", "project": "ed0c2a68b6"},
    {"id": "prd", "name": "Production", "initial_fetch_at": null, "created_at": "2019-11-19T07:19:00.492Z", "project": "ed0c2a68b6", "personal_configs": false}
  ],
  "page": 1
}`

// Synthetic: from https://docs.doppler.com/reference/configs-list, plus a
// branch config carrying the inheritance fields of
// https://docs.doppler.com/reference/configs-inherits.
const configsJSON = `{
  "page": 1,
  "configs": [
    {"name": "dev", "root": true, "locked": true, "initial_fetch_at": "2019-11-19T07:36:12.000Z", "last_fetch_at": "2019-11-19T07:32:10.980Z", "created_at": "2019-11-19T07:19:00.480Z", "environment": "dev", "project": "ed0c2a68b6"},
    {"name": "stg", "root": true, "locked": true, "initial_fetch_at": null, "last_fetch_at": null, "created_at": "2019-11-19T07:19:00.488Z", "environment": "stg", "project": "ed0c2a68b6"},
    {"name": "prd", "root": true, "locked": true, "initial_fetch_at": null, "last_fetch_at": null, "created_at": "2019-11-19T07:19:00.495Z", "environment": "prd", "project": "ed0c2a68b6", "inheritable": true},
    {"name": "prd_aws", "root": false, "locked": false, "inheritable": false, "inheriting": true, "inherits": [{"project": "compression", "config": "prd"}, {"project": "gone", "config": "dev"}], "created_at": "2022-02-02T22:33:34.200Z", "environment": "prd", "project": "ed0c2a68b6"}
  ]
}`

// Synthetic: from https://docs.doppler.com/reference/secrets-names
const secretNamesJSON = `{"names": ["STRIPE", "ALGOLIA", "DATABASE", "USER"]}`

// Synthetic: from https://docs.doppler.com/reference/service_tokens-list, plus
// the access field of https://docs.doppler.com/reference/service_tokens-object.
const serviceTokensJSON = `{
  "tokens": [
    {"name": "AWS Lambda", "slug": "56c69f96-3045-11ea-978f-2e728ce88125", "created_at": "2019-11-19T07:19:01.073Z", "config": "dev", "environment": "dev", "project": "ed0c2a68b6t", "expires_at": null},
    {"name": "CI", "slug": "56c69f96-3045-11ea-978f-2e728ce88126", "access": "read/write", "created_at": "2019-11-19T07:19:01.073Z", "config": "dev", "environment": "dev", "project": "ed0c2a68b6t", "expires_at": "2030-01-01T00:00:00.000Z"}
  ]
}`

// Synthetic: from https://docs.doppler.com/reference/configs-list_trusted_ips
const trustedIPsJSON = `{"ips": ["0.0.0.0/0"]}`

// Synthetic: from https://docs.doppler.com/reference/project_members-list; the
// user slug is the user of the other fixtures, and a group and a service
// account member are added.
const membersJSON = `{
  "members": [
    {
      "type": "workplace_user",
      "slug": "45786c9a-8c97-4f5b-a35b-ce941796502b",
      "role": {"identifier": "collaborator"},
      "access_all_environments": false,
      "environments": ["dev"],
      "roles": [{"role": {"identifier": "collaborator"}, "access_all_environments": false, "environments": ["dev"], "configs": []}]
    },
    {"type": "group", "slug": "00000000-0000-0000-0000-000000000000", "role": {"identifier": "no_access"}, "access_all_environments": true, "environments": []},
    {"type": "service_account", "slug": "00000000-0000-0000-0000-000000000001", "role": {"identifier": "custom"}, "access_all_environments": false, "environments": ["prd"]}
  ]
}`

// Synthetic: from https://docs.doppler.com/reference/integrations-list, plus a
// sync to a config of the other fixtures.
const integrationsJSON = `{
  "integrations": [
    {"slug": "e32d0dcd-c094-4606-aefa-c4127e2a1282", "name": "Cloudflare Integration", "type": "cloudflare_tokens", "kind": "rotatedSecrets", "enabled": true},
    {
      "slug": "0cd84923-b8c5-49e6-8713-e6ea2148a6c1",
      "name": "Doppler University",
      "type": "qovery",
      "kind": "sync",
      "enabled": true,
      "syncs": [
        {"slug": "96e9647b-f114-4cf8-adf7-adee91b9f8c7", "enabled": true, "lastSyncedAt": "2023-05-12T19:08:17.089Z", "project": "backend", "config": "prd", "integration": "0cd84923-b8c5-49e6-8713-e6ea2148a6c1"},
        {"slug": "96e9647b-f114-4cf8-adf7-adee91b9f8c8", "enabled": false, "lastSyncedAt": null, "project": "compression", "config": "prd", "integration": "0cd84923-b8c5-49e6-8713-e6ea2148a6c1"}
      ]
    },
    {"slug": "836cf9fd-11b8-46a7-b0c6-730865b95263", "name": "Doppler University", "type": "railway", "kind": "sync", "enabled": true, "syncs": []}
  ],
  "success": true
}`

// activityLogJSON repeats the entry of
// https://docs.doppler.com/reference/activity_logs-list (Synthetic) n times,
// with a numbered id on every entry. The first entry names the project and
// user of the other fixtures; the others a project and user that do not exist.
func activityLogJSON(n int) string {
	entries := make([]string, 0, n)
	for i := 1; i <= n; i++ {
		project, email := "wk7radvodfneb", "adam@piedpiper.com"
		if i == 1 {
			project, email = "ed0c2a68b6", "test@example.com"
		}
		entries = append(entries, `{
    "id": "log-`+strconv.Itoa(i)+`",
    "text": "Modified Development defaults in Pied Piper Demo project",
    "html": "Modified defaults",
    "created_at": "2019-04-01T21:40:34.891Z",
    "config": "dev",
    "environment": "dev",
    "project": "`+project+`",
    "user": {"email": "`+email+`", "name": "Adam Smitth", "profile_image_url": ""}
  }`)
	}
	return `{"page": 1, "logs": [` + strings.Join(entries, ",") + `]}`
}

// fakeDoppler serves the fixtures and records every request. A paged list
// answers page 1 and an empty page after it.
type fakeDoppler struct {
	t    *testing.T
	mu   sync.Mutex
	reqs []*http.Request
	// logEntries is the number of activity log entries served, 2 when zero.
	logEntries int
}

func (f *fakeDoppler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.reqs = append(f.reqs, r)
	f.mu.Unlock()

	page := r.URL.Query().Get("page")
	paged := func(body, key string) string {
		if page == "" || page == "1" {
			return body
		}
		return `{"` + key + `": []}`
	}

	var body string
	switch r.URL.Path {
	case "/v3/me":
		body = meJSON
	case "/v3/workplace":
		body = workplaceJSON
	case "/v3/workplace/users":
		body = paged(usersJSON, "workplace_users")
	case "/v3/workplace/groups":
		body = paged(groupsJSON, "groups")
	case "/v3/workplace/groups/group/00000000-0000-0000-0000-000000000000":
		body = groupJSON
	case "/v3/workplace/roles":
		body = workplaceRolesJSON
	case "/v3/projects/roles":
		body = projectRolesJSON
	case "/v3/workplace/service_accounts":
		body = paged(serviceAccountsJSON, "service_accounts")
	case "/v3/workplace/service_accounts/service_account/00000000-0000-0000-0000-000000000001/tokens":
		body = paged(apiTokensJSON, "api_tokens")
	case "/v3/projects":
		body = paged(projectsJSON, "projects")
	case "/v3/environments":
		body = environmentsJSON
	case "/v3/configs":
		body = paged(configsJSON, "configs")
	case "/v3/configs/config/secrets/names":
		body = secretNamesJSON
	case "/v3/configs/config/tokens":
		body = serviceTokensJSON
	case "/v3/configs/config/trusted_ips":
		body = trustedIPsJSON
	case "/v3/projects/project/members":
		body = paged(membersJSON, "members")
	case "/v3/integrations":
		body = integrationsJSON
	case "/v3/logs":
		n := f.logEntries
		if n == 0 {
			n = 2
		}
		body = paged(activityLogJSON(n), "logs")
	default:
		f.t.Errorf("unexpected request: %s", r.URL.String())
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, body)
}

func (f *fakeDoppler) paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	res := make([]string, 0, len(f.reqs))
	for _, r := range f.reqs {
		res = append(res, r.URL.Path+"?"+r.URL.RawQuery)
	}
	return res
}

func newTestRuntime(t *testing.T) (*mqlDoppler, *fakeDoppler) {
	fake := &fakeDoppler{t: t}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Options:     map[string]string{connection.OptionAPIURL: srv.URL},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "test-token")},
	}
	conn, err := connection.NewDopplerConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	runtime := plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
	root, err := rootOf(runtime)
	require.NoError(t, err)
	return root, fake
}

func TestWorkplaceAndToken(t *testing.T) {
	root, _ := newTestRuntime(t)

	w := root.GetWorkplace()
	require.NoError(t, w.Error)
	assert.Equal(t, "188f5", w.Data.Id.Data)
	assert.Equal(t, "Test Workplace", w.Data.Name.Data)
	assert.Equal(t, "billing@example.com", w.Data.BillingEmail.Data)
	assert.Equal(t, "security@example.com", w.Data.SecurityEmail.Data)

	tok := root.GetCurrentToken()
	require.NoError(t, tok.Error)
	assert.Equal(t, "cli", tok.Data.Type.Data)
	assert.Equal(t, "Doppler-Test", tok.Data.Name.Data)
	require.NotNil(t, tok.Data.LastUsedAt.Data)
	assert.Equal(t, 2023, tok.Data.LastUsedAt.Data.Year())
}

func TestUsersGroupsRoles(t *testing.T) {
	root, _ := newTestRuntime(t)

	users := root.GetUsers()
	require.NoError(t, users.Error)
	require.Len(t, users.Data, 1)
	u := users.Data[0].(*mqlDopplerWorkplaceUser)
	assert.Equal(t, "test@example.com", u.Email.Data)
	assert.Equal(t, "owner", u.Access.Data)
	assert.Equal(t, "john", u.Username.Data)

	groups := root.GetGroups()
	require.NoError(t, groups.Error)
	require.Len(t, groups.Data, 1)
	g := groups.Data[0].(*mqlDopplerGroup)
	role := g.GetDefaultProjectRole()
	require.NoError(t, role.Error)
	require.NotNil(t, role.Data)
	assert.Equal(t, "no_access", role.Data.Identifier.Data)
	wrole := g.GetWorkplaceRole()
	require.NoError(t, wrole.Error)
	require.NotNil(t, wrole.Data)
	assert.Equal(t, "custom", wrole.Data.Identifier.Data)
	assert.False(t, wrole.Data.IsInlineRole.Data, "the workplace-wide role, not a service account's inline role")
	members := g.GetMembers()
	require.NoError(t, members.Error)
	require.Len(t, members.Data, 1)
	assert.Same(t, u, members.Data[0])
	projects := g.GetProjects()
	require.NoError(t, projects.Error)
	require.Len(t, projects.Data, 1)
	assert.Equal(t, "compression", projects.Data[0].(*mqlDopplerProject).Slug.Data)

	wroles := root.GetWorkplaceRoles()
	require.NoError(t, wroles.Error)
	require.Len(t, wroles.Data, 1)
	assert.Equal(t, []any{"team"}, wroles.Data[0].(*mqlDopplerWorkplaceRole).Permissions.Data)

	proles := root.GetProjectRoles()
	require.NoError(t, proles.Error)
	require.Len(t, proles.Data, 3)
	assert.True(t, proles.Data[0].(*mqlDopplerProjectRole).IsCustomRole.Data)
	assert.False(t, proles.Data[1].(*mqlDopplerProjectRole).IsCustomRole.Data)
}

func TestServiceAccounts(t *testing.T) {
	root, _ := newTestRuntime(t)

	accounts := root.GetServiceAccounts()
	require.NoError(t, accounts.Error)
	require.Len(t, accounts.Data, 1)
	sa := accounts.Data[0].(*mqlDopplerServiceAccount)

	role := sa.GetWorkplaceRole()
	require.NoError(t, role.Error)
	require.NotNil(t, role.Data)
	assert.Equal(t, "custom", role.Data.Identifier.Data)
	assert.True(t, role.Data.IsInlineRole.Data)

	// The inline role must not take the place of the workplace-wide role with
	// the same identifier.
	wroles := root.GetWorkplaceRoles()
	require.NoError(t, wroles.Error)
	assert.False(t, wroles.Data[0].(*mqlDopplerWorkplaceRole).IsInlineRole.Data)
	assert.NotSame(t, role.Data, wroles.Data[0])

	tokens := sa.GetApiTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 2)
	expiring := tokens.Data[0].(*mqlDopplerServiceAccountToken)
	require.NotNil(t, expiring.ExpiresAt.Data)
	require.NotNil(t, expiring.LastUsedAt.Data)
	forever := tokens.Data[1].(*mqlDopplerServiceAccountToken)
	assert.Nil(t, forever.ExpiresAt.Data)
	assert.Nil(t, forever.LastUsedAt.Data)
}

// Synthetic: lookups by key over the fixtures above.
func TestInitLookups(t *testing.T) {
	root, _ := newTestRuntime(t)
	runtime := root.MqlRuntime
	str := llx.StringData

	byEmail, err := NewResource(runtime, "doppler.workplaceUser", map[string]*llx.RawData{"email": str("Test@Example.com")})
	require.NoError(t, err)
	assert.Equal(t, "45786c9a-8c97-4f5b-a35b-ce941796502b", byEmail.(*mqlDopplerWorkplaceUser).Id.Data, "email matches without case")
	byID, err := NewResource(runtime, "doppler.workplaceUser", map[string]*llx.RawData{"id": str("45786c9a-8c97-4f5b-a35b-ce941796502b")})
	require.NoError(t, err)
	assert.Same(t, byEmail, byID)
	_, err = NewResource(runtime, "doppler.workplaceUser", map[string]*llx.RawData{
		"id":    str("45786c9a-8c97-4f5b-a35b-ce941796502b"),
		"email": str("someone@example.com"),
	})
	assert.ErrorContains(t, err, "not found", "id and email naming different users")
	_, err = NewResource(runtime, "doppler.workplaceUser", map[string]*llx.RawData{"email": str("nobody@example.com")})
	assert.ErrorContains(t, err, "not found")
	_, err = NewResource(runtime, "doppler.workplaceUser", map[string]*llx.RawData{})
	assert.Error(t, err)

	g, err := NewResource(runtime, "doppler.group", map[string]*llx.RawData{"slug": str("00000000-0000-0000-0000-000000000000")})
	require.NoError(t, err)
	assert.Equal(t, "group", g.(*mqlDopplerGroup).Name.Data)
	_, err = NewResource(runtime, "doppler.group", map[string]*llx.RawData{"slug": str("missing")})
	assert.ErrorContains(t, err, "not found")

	wr, err := NewResource(runtime, "doppler.workplaceRole", map[string]*llx.RawData{"identifier": str("custom")})
	require.NoError(t, err)
	assert.False(t, wr.(*mqlDopplerWorkplaceRole).IsInlineRole.Data)
	_, err = NewResource(runtime, "doppler.workplaceRole", map[string]*llx.RawData{"identifier": str("missing")})
	assert.ErrorContains(t, err, "not found")

	pr, err := NewResource(runtime, "doppler.projectRole", map[string]*llx.RawData{"identifier": str("collaborator")})
	require.NoError(t, err)
	assert.Equal(t, "Collaborator", pr.(*mqlDopplerProjectRole).Name.Data)
	_, err = NewResource(runtime, "doppler.projectRole", map[string]*llx.RawData{"identifier": str("missing")})
	assert.ErrorContains(t, err, "not found")

	sa, err := NewResource(runtime, "doppler.serviceAccount", map[string]*llx.RawData{"slug": str("00000000-0000-0000-0000-000000000001")})
	require.NoError(t, err)
	assert.Equal(t, "sa", sa.(*mqlDopplerServiceAccount).Name.Data)
	_, err = NewResource(runtime, "doppler.serviceAccount", map[string]*llx.RawData{"slug": str("missing")})
	assert.ErrorContains(t, err, "not found")

	p, err := NewResource(runtime, "doppler.project", map[string]*llx.RawData{"slug": str("compression")})
	require.NoError(t, err)
	assert.Equal(t, "ed0c2a68b6", p.(*mqlDopplerProject).Id.Data)
	_, err = NewResource(runtime, "doppler.project", map[string]*llx.RawData{"slug": str("missing")})
	assert.ErrorContains(t, err, "not found")
}

// Synthetic: reverse edges from a user and a service account to their groups
// and project memberships, read once for all users.
func TestReverseEdges(t *testing.T) {
	root, fake := newTestRuntime(t)

	users := root.GetUsers()
	require.NoError(t, users.Error)
	u := users.Data[0].(*mqlDopplerWorkplaceUser)

	groups := u.GetGroups()
	require.NoError(t, groups.Error)
	require.Len(t, groups.Data, 1)
	assert.Equal(t, "00000000-0000-0000-0000-000000000000", groups.Data[0].(*mqlDopplerGroup).Slug.Data)

	memberships := u.GetProjectMemberships()
	require.NoError(t, memberships.Error)
	require.Len(t, memberships.Data, 1)
	m := memberships.Data[0].(*mqlDopplerProjectMember)
	assert.Equal(t, "workplace_user", m.Type.Data)
	assert.Equal(t, "compression", m.parent.Slug.Data)

	accounts := root.GetServiceAccounts()
	require.NoError(t, accounts.Error)
	sa := accounts.Data[0].(*mqlDopplerServiceAccount)
	saMemberships := sa.GetProjectMemberships()
	require.NoError(t, saMemberships.Error)
	require.Len(t, saMemberships.Data, 1)
	assert.Equal(t, "service_account", saMemberships.Data[0].(*mqlDopplerProjectMember).Type.Data)

	// A user in no group and with no membership gets empty lists, not null.
	empty, err := root.groupsOf("nobody")
	require.NoError(t, err)
	assert.Equal(t, []any{}, empty)
	empty, err = root.projectMembershipsOf("workplace_user", "nobody")
	require.NoError(t, err)
	assert.Equal(t, []any{}, empty)

	var groupDetails, memberLists int
	for _, path := range fake.paths() {
		switch {
		case strings.HasPrefix(path, "/v3/workplace/groups/group/"):
			groupDetails++
		case strings.HasPrefix(path, "/v3/projects/project/members?") && strings.Contains(path, "?page=1&"):
			memberLists++
		}
	}
	assert.Equal(t, 1, groupDetails, "group details are read once")
	assert.Equal(t, 1, memberLists, "project members are read once per project")
}

// Synthetic: the key index skips empty keys, keeps the first element of a
// duplicate key and does not keep a failed list.
func TestKeyIndex(t *testing.T) {
	type elem struct{ a, b string }
	first, second := &elem{"x", ""}, &elem{"x", "y"}
	keys := func(e *elem) []string { return []string{e.a, e.b} }

	var ix keyIndex[*elem]
	calls := 0
	failing := func() *plugin.TValue[[]any] {
		calls++
		return &plugin.TValue[[]any]{Error: errors.New("boom")}
	}
	_, err := ix.find(failing, keys, "x")
	assert.EqualError(t, err, "boom")

	ok := func() *plugin.TValue[[]any] {
		calls++
		return &plugin.TValue[[]any]{Data: []any{first, second}}
	}
	got, err := ix.find(ok, keys, "x")
	require.NoError(t, err)
	assert.Same(t, first, got)
	got, err = ix.find(ok, keys, "y")
	require.NoError(t, err)
	assert.Same(t, second, got)
	_, err = ix.find(ok, keys, "")
	assert.ErrorIs(t, err, errNotFound)
	assert.Equal(t, 2, calls, "the failed list is asked again, the good one once")
}
