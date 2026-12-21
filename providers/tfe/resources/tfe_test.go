// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-tfe"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tfe/connection"
	"go.mondoo.com/mql/utils/syncx"
)

func TestPaginateFollowsNextPage(t *testing.T) {
	// Synthetic: three pages, the last reporting next-page 0.
	pages := map[int]struct {
		items []string
		next  int
	}{1: {[]string{"a", "b"}, 2}, 2: {[]string{"c"}, 3}, 3: {[]string{"d"}, 0}}
	var asked []int
	got, err := paginate(func(opts tfe.ListOptions) ([]string, *tfe.Pagination, error) {
		asked = append(asked, opts.PageNumber)
		assert.Equal(t, pageSize, opts.PageSize)
		p := pages[opts.PageNumber]
		return p.items, &tfe.Pagination{CurrentPage: opts.PageNumber, NextPage: p.next}, nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b", "c", "d"}, got)
	assert.Equal(t, []int{1, 2, 3}, asked)
}

func TestPaginateWithoutPaginationBlock(t *testing.T) {
	// Synthetic: an endpoint that answers without meta.pagination.
	calls := 0
	got, err := paginate(func(opts tfe.ListOptions) ([]string, *tfe.Pagination, error) {
		calls++
		return []string{"only"}, nil, nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"only"}, got)
	assert.Equal(t, 1, calls)
}

func TestPaginateStuckCursor(t *testing.T) {
	// Synthetic: a next page that does not advance must not loop or truncate.
	calls := 0
	got, err := paginate(func(opts tfe.ListOptions) ([]string, *tfe.Pagination, error) {
		calls++
		return []string{"x"}, &tfe.Pagination{CurrentPage: 1, NextPage: 1}, nil
	})
	assert.Nil(t, got)
	assert.True(t, errors.Is(err, llx.ErrMalformedData))
	assert.Equal(t, 1, calls)
}

func TestPaginateEmpty(t *testing.T) {
	// Synthetic: an empty organization lists as an empty, non-nil slice.
	got, err := paginate(func(opts tfe.ListOptions) ([]string, *tfe.Pagination, error) {
		return nil, &tfe.Pagination{CurrentPage: 1}, nil
	})
	require.NoError(t, err)
	assert.NotNil(t, got)
	assert.Empty(t, got)
}

func TestClassify(t *testing.T) {
	// Synthetic: go-tfe's sentinel errors.
	assert.NoError(t, classify(nil))
	assert.True(t, errors.Is(classify(tfe.ErrUnauthorized), llx.ErrUnauthenticated))
	assert.True(t, errors.Is(classify(tfe.ErrUnauthorized), tfe.ErrUnauthorized), "the SDK error stays wrapped")

	notFound := classify(tfe.ErrResourceNotFound)
	assert.Equal(t, tfe.ErrResourceNotFound, notFound, "a 404 is ambiguous on this API and stays unclassified")

	transport := errors.New("dial tcp: connection refused")
	assert.Equal(t, transport, classify(transport))
}

func TestTimePtr(t *testing.T) {
	// Synthetic: go-tfe leaves an absent timestamp at the zero time.
	assert.Nil(t, timePtr(time.Time{}), "absent timestamp is null, not year 1")
	ts := time.Date(2024, 4, 1, 12, 0, 0, 0, time.UTC)
	require.NotNil(t, timePtr(ts))
	assert.Equal(t, ts, *timePtr(ts))
}

func TestDictData(t *testing.T) {
	// Synthetic.
	assert.Equal(t, llx.NilData, dictData(nil))
	got := dictData(map[string]any{"a": true})
	assert.Equal(t, map[string]any{"a": true}, got.Value)
}

func TestPolicySetAppliesTo(t *testing.T) {
	// Synthetic: the enforcement rules of the policy sets documentation.
	ws := func(id string) *tfe.Workspace { return &tfe.Workspace{ID: id} }
	prj := func(id string) *tfe.Project { return &tfe.Project{ID: id} }

	global := &tfe.PolicySet{Global: true}
	assert.True(t, policySetAppliesTo(global, "ws-1", "prj-1"))

	globalExcluding := &tfe.PolicySet{Global: true, WorkspaceExclusions: []*tfe.Workspace{ws("ws-1")}}
	assert.False(t, policySetAppliesTo(globalExcluding, "ws-1", "prj-1"), "an exclusion wins over global")
	assert.True(t, policySetAppliesTo(globalExcluding, "ws-2", "prj-1"))

	direct := &tfe.PolicySet{Workspaces: []*tfe.Workspace{nil, ws("ws-1")}}
	assert.True(t, policySetAppliesTo(direct, "ws-1", ""))
	assert.False(t, policySetAppliesTo(direct, "ws-2", ""))

	byProject := &tfe.PolicySet{
		Projects:            []*tfe.Project{prj("prj-1")},
		WorkspaceExclusions: []*tfe.Workspace{ws("ws-3")},
	}
	assert.True(t, policySetAppliesTo(byProject, "ws-1", "prj-1"))
	assert.False(t, policySetAppliesTo(byProject, "ws-1", "prj-2"))
	assert.False(t, policySetAppliesTo(byProject, "ws-1", ""), "a workspace without a project matches no project")
	assert.False(t, policySetAppliesTo(byProject, "ws-3", "prj-1"), "an exclusion wins over the project")

	assert.False(t, policySetAppliesTo(&tfe.PolicySet{}, "ws-1", "prj-1"), "an unattached set enforces nowhere")
}

func TestOAuthClientForToken(t *testing.T) {
	// Synthetic: two VCS connections, one with two tokens.
	clients := []*tfe.OAuthClient{
		{ID: "oc-a", OAuthTokens: []*tfe.OAuthToken{{ID: "ot-1"}}},
		{ID: "oc-b", OAuthTokens: []*tfe.OAuthToken{nil, {ID: "ot-2"}, {ID: "ot-3"}}},
	}
	assert.Equal(t, "oc-a", oauthClientForToken(clients, "ot-1").ID)
	assert.Equal(t, "oc-b", oauthClientForToken(clients, "ot-3").ID)
	assert.Nil(t, oauthClientForToken(clients, "ot-9"))
	assert.Nil(t, oauthClientForToken(nil, "ot-1"))
}

func TestRelationIDs(t *testing.T) {
	// Synthetic: nil entries and empty ids are skipped.
	got := relationIDs([]*tfe.Workspace{{ID: "ws-1"}, nil, {ID: ""}, {ID: "ws-2"}}, func(w *tfe.Workspace) string { return w.ID })
	assert.Equal(t, []string{"ws-1", "ws-2"}, got)
	assert.Empty(t, relationIDs[tfe.Workspace](nil, func(w *tfe.Workspace) string { return w.ID }))
}

func TestVcsRepoDict(t *testing.T) {
	// Synthetic.
	assert.Nil(t, vcsRepoDict(nil), "a workspace without a repository has no vcsRepo")
	got := vcsRepoDict(&tfe.VCSRepo{
		Identifier: "acme/infra", DisplayIdentifier: "acme/infra", Branch: "main",
		IngressSubmodules: true, OAuthTokenID: "ot-1", ServiceProvider: "github",
		RepositoryHTTPURL: "https://github.com/acme/infra",
	})
	assert.Equal(t, "acme/infra", got["identifier"])
	assert.Equal(t, true, got["ingressSubmodules"])
	assert.Equal(t, "https://github.com/acme/infra", got["repositoryHttpUrl"])
	assert.NotContains(t, got, "oauthTokenId", "the token id is reachable as vcsOauthClient")
}

func TestURLWithoutUserinfo(t *testing.T) {
	// Synthetic: VCS addresses with and without credentials written into them.
	for in, want := range map[string]string{
		"":                                    "",
		"https://github.com":                  "https://github.com",
		"https://api.github.com":              "https://api.github.com",
		"https://gitlab.example.com:8443/api": "https://gitlab.example.com:8443/api",
		"https://github.com/acme/infra":       "https://github.com/acme/infra",
		"https://user:s3cret@git.example.com/acme/infra": "https://git.example.com/acme/infra",
		"https://token@git.example.com":                  "https://git.example.com",
		// An invalid port makes url.Parse fail; the fallback still drops the credential.
		"https://user:s3cret@git.example.com:bad/acme": "https://git.example.com:bad/acme",
		"user:s3cret@git.example.com":                  "git.example.com",
		"mailto:ops@example.com":                       "example.com",
		"git.example.com":                              "git.example.com",
	} {
		got := urlWithoutUserinfo(in)
		assert.Equal(t, want, got, in)
		if strings.Contains(in, "s3cret@") {
			assert.NotContains(t, got, "s3cret", in)
		}
	}
}

func TestOrganizationAccessDict(t *testing.T) {
	// Synthetic.
	assert.Nil(t, organizationAccessDict(nil))
	got := organizationAccessDict(&tfe.OrganizationAccess{ManagePolicies: true, ManageVCSSettings: true, AccessSecretTeams: true})
	assert.Len(t, got, 16)
	assert.Equal(t, true, got["managePolicies"])
	assert.Equal(t, true, got["manageVcsSettings"])
	assert.Equal(t, true, got["accessSecretTeams"])
	assert.Equal(t, false, got["manageWorkspaces"])
}

// fixtureServer serves JSON:API fixtures under /api/v2/ and counts the
// requests per path. A route with a status and no file answers with that
// status and an empty JSON:API error document.
type fixtureRoute struct {
	file   string
	status int
}

type fixtureServer struct {
	t     *testing.T
	mu    sync.Mutex
	calls map[string]int
	query map[string][]string
}

func (f *fixtureServer) count(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[path]
}

// newFixtureRuntime starts a test server for the routes and returns a runtime
// whose connection is scoped to org (empty for an unscoped connection).
func newFixtureRuntime(t *testing.T, org string, asset *inventory.Asset, routes map[string]fixtureRoute) (*plugin.Runtime, *fixtureServer) {
	t.Helper()
	fs := &fixtureServer{t: t, calls: map[string]int{}, query: map[string][]string{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("request without the API token: %s", r.URL.Path)
		}
		path := strings.TrimPrefix(r.URL.Path, "/api/v2/")
		fs.mu.Lock()
		fs.calls[path]++
		fs.query[path] = append(fs.query[path], r.URL.RawQuery)
		fs.mu.Unlock()

		if path == "ping" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		// A route keyed "<path>|<id>" answers a list filtered to one workspace
		// or project; the bare path answers every other filter.
		route, ok := routes[path+"|"+r.URL.Query().Get("filter[workspace][id]")+r.URL.Query().Get("filter[project][id]")]
		if !ok {
			route, ok = routes[path]
		}
		if !ok {
			t.Errorf("unexpected request: %s?%s", path, r.URL.RawQuery)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/vnd.api+json")
		if route.status != 0 {
			w.WriteHeader(route.status)
			_, _ = w.Write([]byte(`{"errors":[{"status":"` + strconv.Itoa(route.status) + `"}]}`))
			return
		}
		body, err := os.ReadFile(filepath.Join("testdata", route.file))
		if err != nil {
			t.Fatalf("fixture %s: %v", route.file, err)
		}
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)

	client, err := connection.NewClient(srv.URL, "test-token", srv.Client())
	require.NoError(t, err)
	conn := connection.NewTestConnection(client, "app.terraform.io", org, asset)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}, fs
}

// Fixture routes. Every fixture is synthetic, rebuilt from the sample response
// on the HCP Terraform API documentation page named next to it. Where a
// relationship ID was changed so that two documented samples link up, or a
// value the excerpt did not show was filled in, the fixture test says so.
var (
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/organizations (Show an Organization;
	// default-agent-pool pointed at the agent pools sample instead of null)
	routeOrganization = fixtureRoute{file: "organization.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/organizations (List Organizations)
	routeOrganizations = fixtureRoute{file: "organizations.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/organization-memberships
	// (List Memberships; the included user is the one of the Invite a User sample)
	routeMemberships = fixtureRoute{file: "memberships.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/teams (List teams)
	routeTeams = fixtureRoute{file: "teams.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/team-access
	routeTeamAccess = fixtureRoute{file: "team_access.json"}
	// Synthetic: the team-access sample with the team of the teams sample holding write access on
	// the second workspace of the workspaces sample
	routeTeamAccessProduction = fixtureRoute{file: "team_access_production.json"}
	// Synthetic: an empty page, as the API answers a list with no items
	routeEmptyList = fixtureRoute{file: "empty_list.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/project-team-access
	// (team and project IDs changed to the teams and projects samples)
	routeTeamProjects = fixtureRoute{file: "team_projects.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/projects (List projects;
	// auto-destroy-activity-duration added to the second project)
	routeProjects = fixtureRoute{file: "projects.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/workspaces (List workspaces;
	// project and ssh-key IDs changed to the projects and SSH keys samples; the second, VCS-linked workspace
	// and the included run, from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/run, are added;
	// auto-destroy attributes and two included effective tag bindings, one without a value, filled in;
	// the agent-pool relationship points at the agent pools sample)
	routeWorkspaces = fixtureRoute{file: "workspaces.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/workspace-variables
	routeVariables = fixtureRoute{file: "variables.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/workspaces
	// (Get Remote State Consumers; the consumer is the second workspace of the workspaces sample)
	routeRemoteStateConsumers = fixtureRoute{file: "remote_state_consumers.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/variable-sets (List Variable Sets;
	// workspace and project IDs changed to the workspaces and projects samples, plus one unknown workspace)
	routeVarsets = fixtureRoute{file: "varsets.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/variable-sets (List Variables in a Variable Set;
	// the documented hex key and value are replaced with a plain key and a placeholder value)
	routeVarsetVars = fixtureRoute{file: "varset_vars.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/policy-sets (List Policy Sets;
	// the policies relationship is the one of the "individual policy relationships" sample)
	routePolicySets = fixtureRoute{file: "policy_sets.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/oauth-clients (List OAuth Clients;
	// the documented empty oauth-tokens relationship carries the token of the VCS-linked workspace)
	routeOAuthClients = fixtureRoute{file: "oauth_clients.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/ssh-keys (List SSH Keys)
	routeSSHKeys = fixtureRoute{file: "ssh_keys.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/organization-tokens
	// (the page documents no GET; this is the Generate response, with a placeholder token value)
	routeOrgToken = fixtureRoute{file: "org_token.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/team-tokens (List team tokens;
	// placeholder token value, timestamps the excerpt did not show filled in)
	routeTeamTokens = fixtureRoute{file: "team_tokens.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/agents (List Agent Pools;
	// relationship IDs changed to the workspaces and projects samples; excluded-workspaces, absent from the
	// List sample, is the one of the Show sample)
	routeAgentPools = fixtureRoute{file: "agent_pools.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/policies (List Policies)
	routePolicies = fixtureRoute{file: "policies.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/account (Get your account details)
	routeAccount = fixtureRoute{file: "account.json"}
	// Synthetic: from https://developer.hashicorp.com/terraform/cloud-docs/api-docs/user-tokens (List User Tokens;
	// timestamps the excerpt did not show filled in)
	routeUserTokens = fixtureRoute{file: "user_tokens.json"}
)

// orgRoutes are the organization-wide endpoints of the fixture organization.
func orgRoutes() map[string]fixtureRoute {
	return map[string]fixtureRoute{
		"organizations/hashicorp":                          routeOrganization,
		"organizations/hashicorp/organization-memberships": routeMemberships,
		"organizations/hashicorp/teams":                    routeTeams,
		"organizations/hashicorp/projects":                 routeProjects,
		"organizations/hashicorp/workspaces":               routeWorkspaces,
		"organizations/hashicorp/varsets":                  routeVarsets,
		"organizations/hashicorp/policy-sets":              routePolicySets,
		"organizations/hashicorp/oauth-clients":            routeOAuthClients,
		"organizations/hashicorp/ssh-keys":                 routeSSHKeys,
		"organizations/hashicorp/team-tokens":              routeTeamTokens,
		"organizations/hashicorp/authentication-token":     routeOrgToken,
		"organizations/hashicorp/agent-pools":              routeAgentPools,
		"organizations/hashicorp/policies":                 routePolicies,
	}
}

// fixtureOrg returns the scoped organization resource, resolved the way an
// organization asset resolves its root.
func fixtureOrg(t *testing.T, routes map[string]fixtureRoute) (*mqlTfeOrganization, *fixtureServer) {
	t.Helper()
	runtime, fs := newFixtureRuntime(t, "hashicorp", nil, routes)
	res, err := NewResource(runtime, "tfe.organization", map[string]*llx.RawData{})
	require.NoError(t, err)
	return res.(*mqlTfeOrganization), fs
}

func TestRootFromFixtures(t *testing.T) {
	runtime, fs := newFixtureRuntime(t, "", nil, map[string]fixtureRoute{
		"organizations":   routeOrganizations,
		"account/details": routeAccount,
		"users/user-V3R563qtJNcExAkN/authentication-tokens": routeUserTokens,
	})
	root, err := CreateResource(runtime, "tfe", map[string]*llx.RawData{})
	require.NoError(t, err)
	r := root.(*mqlTfe)

	host, err := r.hostname()
	require.NoError(t, err)
	assert.Equal(t, "app.terraform.io", host)

	orgs, err := r.organizations()
	require.NoError(t, err)
	require.Len(t, orgs, 1)
	assert.Equal(t, "hashicorp", orgs[0].(*mqlTfeOrganization).Name.Data)
	assert.Equal(t, "org-Bzyc2JuegvVLAibn", orgs[0].(*mqlTfeOrganization).ExternalId.Data)

	u, err := r.currentUser()
	require.NoError(t, err)
	assert.Equal(t, "admin", u.Username.Data)
	assert.True(t, u.IsAdmin.IsNull(), "the account sample carries only the deprecated is-site-admin: null")
	assert.True(t, u.TwoFactorEnabled.IsNull(), "the account sample carries no two-factor block: null, not false")

	tokens, err := r.userTokens()
	require.NoError(t, err)
	require.Len(t, tokens, 2)
	never := tokens[0].(*mqlTfeUserToken)
	assert.Equal(t, "at-QmATJea6aWj1xR2t", never.Id.Data)
	assert.Nil(t, never.LastUsedAt.Data, "a never-used token has a null lastUsedAt")
	assert.Nil(t, never.ExpiresAt.Data, "a token without expiry has a null expiresAt")
	assert.Equal(t, "", never.Description.Data)
	api := tokens[1].(*mqlTfeUserToken)
	assert.Equal(t, "api", api.Description.Data)
	require.NotNil(t, api.ExpiresAt.Data)
	assert.Equal(t, time.Date(2023, 4, 6, 12, 0, 0, 0, time.UTC), api.ExpiresAt.Data.UTC())

	assert.Contains(t, fs.query["users/user-V3R563qtJNcExAkN/authentication-tokens"][0], "page%5Bnumber%5D=1",
		"user tokens are requested page by page")
	assert.Equal(t, 1, fs.count("account/details"), "the current user is read once for both fields")
}

// dumpResource renders every field of a resource, for sweeps that a secret
// value never reaches it.
func dumpResource(r any) string {
	return fmt.Sprintf("%+v", r)
}

func TestIndexByID(t *testing.T) {
	// Synthetic: nil items and empty IDs are skipped, a repeated ID keeps its first item.
	a, b, dup := &tfe.Team{ID: "team-a"}, &tfe.Team{ID: "team-b"}, &tfe.Team{ID: "team-a", Name: "dup"}
	got := indexByID([]*tfe.Team{a, nil, {ID: ""}, b, dup}, func(t *tfe.Team) string { return t.ID })
	assert.Len(t, got, 2)
	assert.Same(t, a, got["team-a"])
	assert.Same(t, b, got["team-b"])
	assert.Empty(t, indexByID[tfe.Team](nil, func(t *tfe.Team) string { return t.ID }))
}

func TestFanOutKeepsOrderAndBound(t *testing.T) {
	// Synthetic: results come back in key order whatever order calls finish in,
	// and no more than the limit run at once.
	keys := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"}
	var mu sync.Mutex
	inFlight, peak := 0, 0
	got, err := fanOut(keys, 3, func(key string) (string, error) {
		mu.Lock()
		inFlight++
		peak = max(peak, inFlight)
		mu.Unlock()
		time.Sleep(time.Duration(len(keys)-strings.Index("abcdefghij", key)) * time.Millisecond)
		mu.Lock()
		inFlight--
		mu.Unlock()
		return strings.ToUpper(key), nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{"A", "B", "C", "D", "E", "F", "G", "H", "I", "J"}, got)
	assert.LessOrEqual(t, peak, 3)
}

func TestFanOutReturnsError(t *testing.T) {
	// Synthetic: one failing key fails the whole list instead of dropping its part.
	boom := errors.New("boom")
	got, err := fanOut([]string{"a", "b", "c"}, 2, func(key string) (int, error) {
		if key == "b" {
			return 0, boom
		}
		return 1, nil
	})
	assert.ErrorIs(t, err, boom)
	assert.Nil(t, got)
}
