// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/planetscale/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// fakeAPI serves fixed bodies by path and counts the requests per path. A
// body keyed "<path>?<names>" answers a request whose filters (the query
// parameters other than page and per_page, sorted and comma-joined) are
// exactly those names, ahead of a body keyed by the path alone. A path it
// does not know answers 404; a status set in failures answers that.
type fakeAPI struct {
	mu       sync.Mutex
	bodies   map[string]string
	failures map[string]int
	hits     map[string]int
	queries  map[string][]url.Values
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits[r.URL.Path]++
	if f.queries == nil {
		f.queries = map[string][]url.Values{}
	}
	f.queries[r.URL.Path] = append(f.queries[r.URL.Path], r.URL.Query())
	if status, ok := f.failures[r.URL.Path]; ok {
		w.WriteHeader(status)
		fmt.Fprint(w, `{"code":"forbidden","message":"denied"}`)
		return
	}
	var filters []string
	for k := range r.URL.Query() {
		if k != "page" && k != "per_page" {
			filters = append(filters, k)
		}
	}
	sort.Strings(filters)
	body, ok := f.bodies[r.URL.Path+"?"+strings.Join(filters, ",")]
	if !ok {
		body, ok = f.bodies[r.URL.Path]
	}
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, `{"code":"not_found","message":"Not Found"}`)
		return
	}
	fmt.Fprint(w, body)
}

func (f *fakeAPI) hitCount(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[path]
}

// list wraps items in the page envelope of list endpoints.
func list(items string) string {
	return `{"type":"list","current_page":1,"next_page":null,"data":[` + items + `]}`
}

// The fixtures below are built from the response schemas in
// https://api.planetscale.com/v1/openapi-spec. No live PlanetScale account was
// available. Synthetic: from that document, one MySQL and one PostgreSQL
// database in the organization "acme".
func acmeAPI() *fakeAPI {
	const org = "/organizations/acme"
	return &fakeAPI{
		failures: map[string]int{},
		hits:     map[string]int{},
		bodies: map[string]string{
			org: `{"id":"o1","name":"acme","plan":"scaler_pro","sso":true,"sso_directory":false,
				"idp_managed_roles":false,"database_count":2,"mcp_access_level":"none",
				"multiple_admins_required_for_database_deletion":false,"features":{"insights":true}}`,
			org + "/members": list(`
				{"id":"m1","role":"admin","user":{"id":"u1","email":"admin@example.com","two_factor_auth_configured":true}},
				{"id":"m2","role":"member","user":{"id":"u2","email":"dev@example.com","two_factor_auth_configured":false,"sso":null}}`),
			org + "/databases": list(`
				{"id":"db1","name":"app","kind":"mysql","default_branch":"main","require_approval_for_deploy":true,
				 "region":{"id":"r1","slug":"us-east","provider":"AWS","enabled":true,"tenancy":"single"}},
				{"id":"db2","name":"pg","kind":"postgresql","default_branch":"main","region":null}`),
			org + "/databases/app/branches": list(`
				{"id":"b1","name":"main","kind":"mysql","production":true,"safe_migrations":true,"parent_branch":null,
				 "region":{"slug":"us-east"}},
				{"id":"b2","name":"dev","kind":"mysql","production":false,"safe_migrations":false,"parent_branch":"main"},
				{"id":"b3","name":"orphan","kind":"mysql","parent_branch":"deleted-branch"}`),
			org + "/databases/pg/branches": list(`
				{"id":"b4","name":"main","kind":"postgresql","production":true,"safe_migrations":false}`),
			org + "/databases/app/branches/main/passwords": list(`
				{"id":"pw1","name":"ci","role":"admin","cidrs":["10.0.0.0/8"],"expires_at":null,
				 "plain_text":null,"region":{"slug":"us-east"},"actor":{"id":"u1","display_name":"Admin"}},
				{"id":"pw2","name":"ro","role":"reader","cidrs":null,"expires_at":"2027-01-01T00:00:00.000Z","ttl_seconds":86400,
				 "actor":{"id":"u9","display_name":"Former Member"}}`),
			org + "/databases/pg/branches/main/roles": list(`
				{"id":"rl1","name":"app","default":true,"inherited_roles":["pg_read_all_data"],"with_replication":false,"ttl":null,
				 "actor":{"id":"u2","display_name":"Dev"}}`),
			org + "/databases/app/backup-policies": list(`
				{"id":"bp1","name":"default","target":"production","retention_value":2,"retention_unit":"day",
				 "frequency_value":12,"frequency_unit":"hour","required":true}`),
			org + "/databases/pg/cidrs": list(`
				{"id":"ip1","schema":"","role":"","cidrs":["198.51.100.0/24"],"description":null}`),
			// dr3 names the branch "dev" but carries the ID of an earlier,
			// deleted branch of that name; dr1 is open and was also deployed,
			// so both lists return it.
			org + "/databases/app/deploy-requests?state": list(`
				{"id":"dr1","number":1,"branch":"dev","branch_id":"b2","branch_deleted":false,"into_branch":"main","approved":true,"state":"open"},
				{"id":"dr3","number":3,"branch":"dev","branch_id":"b-old","branch_deleted":false,"into_branch":"main","approved":false,"state":"open"}`),
			org + "/databases/app/deploy-requests?deployed_at": list(`
				{"id":"dr2","number":2,"branch":"gone","branch_id":"b-gone","branch_deleted":true,"into_branch":"main","approved":false,"state":"closed",
				 "deployed_at":"2026-12-01T00:00:00.000Z"},
				{"id":"dr1","number":1,"branch":"dev","branch_id":"b2","branch_deleted":false,"into_branch":"main","approved":true,"state":"open"}`),
			org + "/service-tokens": list(`
				{"id":"st1","display_name":"listed","cidrs":[],"expires_at":null,
				 "actor_id":"u1","actor_display_name":"Admin","actor_type":"User",
				 "service_token_accesses":[{"id":"a1","access":"read_branch","resource_type":"Database","resource_id":"db1","resource_name":"app"},
				                           {"id":"a2","access":"read_organization","resource_type":"Organization","resource_id":"o1","resource_name":"acme"}]},
				{"id":"st2","display_name":"unlisted","service_token_accesses":null,
				 "actor_id":"st9","actor_display_name":"ci","actor_type":"ServiceToken"}`),
			org + "/service-tokens/st2": `{"id":"st2","display_name":"unlisted",
				"service_token_accesses":[{"id":"a3","access":"delete_database","resource_type":"Database","resource_id":"db2","resource_name":"pg"}]}`,
			org + "/audit-log": `{"has_next":false,"cursor_end":"e1","data":[
				{"id":"e1","action":"branch.created","actor_id":"u1","actor_type":"User","actor_display_name":"admin","created_at":"` + time.Now().UTC().Format(time.RFC3339) + `"},
				{"id":"e2","action":"branch.deleted","actor_id":"st1","actor_type":"ServiceToken","actor_display_name":"listed","created_at":"` + time.Now().UTC().Format(time.RFC3339) + `"}]}`,
		},
	}
}

// Placeholder service token values. They are not credentials.
var (
	placeholderTokenID    = "tokid"
	placeholderTokenValue = strings.Repeat("x", 8)
)

func placeholderCredential() *vault.Credential {
	return vault.NewPasswordCredential(placeholderTokenID, placeholderTokenValue)
}

func newTestRuntime(t *testing.T, api *fakeAPI) *plugin.Runtime {
	t.Helper()
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	conf := &inventory.Config{
		Options: map[string]string{
			connection.OptionOrganization: "acme",
			connection.OptionBaseURL:      srv.URL,
		},
		Credentials: []*vault.Credential{placeholderCredential()},
	}
	conn, err := connection.NewPlanetscaleConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	return &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}
}

func testOrg(t *testing.T, runtime *plugin.Runtime) *mqlPlanetscaleOrganization {
	t.Helper()
	res, err := NewResource(runtime, "planetscale.organization", map[string]*llx.RawData{})
	require.NoError(t, err)
	return res.(*mqlPlanetscaleOrganization)
}

func TestOrganizationInit(t *testing.T) {
	org := testOrg(t, newTestRuntime(t, acmeAPI()))
	assert.Equal(t, "acme", org.Name.Data)
	assert.True(t, org.SsoEnabled.Data)
	assert.False(t, org.SsoDirectoryEnabled.Data)
	assert.Equal(t, int64(2), org.DatabaseCount.Data)
	assert.Equal(t, "planetscale.organization/acme", org.MqlID())
}

func TestOrganizationInitForbidden(t *testing.T) {
	api := acmeAPI()
	api.failures["/organizations/acme"] = http.StatusForbidden
	_, err := NewResource(newTestRuntime(t, api), "planetscale.organization", map[string]*llx.RawData{})
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrForbidden)
}

func TestOrganizationMembers(t *testing.T) {
	org := testOrg(t, newTestRuntime(t, acmeAPI()))
	members := org.GetMembers()
	require.NoError(t, members.Error)
	require.Len(t, members.Data, 2)
	m2 := members.Data[1].(*mqlPlanetscaleMember)
	assert.Equal(t, "dev@example.com", m2.Email.Data)
	assert.False(t, m2.TwoFactorEnabled.Data)
	assert.True(t, m2.SsoManaged.IsNull(), "absent ssoManaged stays null, not false")
	assert.NotEqual(t, members.Data[0].(*mqlPlanetscaleMember).MqlID(), m2.MqlID())
}

func TestOrganizationAuditLog(t *testing.T) {
	org := testOrg(t, newTestRuntime(t, acmeAPI()))
	logs := org.GetAuditLog()
	require.NoError(t, logs.Error)
	require.Len(t, logs.Data, 2)
	byUser := logs.Data[0].(*mqlPlanetscaleAuditLogEntry)
	assert.Equal(t, "branch.created", byUser.Action.Data)
	assert.Equal(t, "admin", byUser.ActorName.Data)
	actor := byUser.GetActor()
	require.NoError(t, actor.Error)
	require.NotNil(t, actor.Data)
	assert.Equal(t, "admin@example.com", actor.Data.Email.Data)

	// Synthetic: a service token is no member, so actor is null and the
	// name stays readable.
	byToken := logs.Data[1].(*mqlPlanetscaleAuditLogEntry)
	actor = byToken.GetActor()
	require.NoError(t, actor.Error)
	assert.True(t, actor.IsNull())
	assert.Equal(t, "listed", byToken.ActorName.Data)
}

func TestOrganizationAuditLogForbidden(t *testing.T) {
	api := acmeAPI()
	api.failures["/organizations/acme/audit-log"] = http.StatusForbidden
	org := testOrg(t, newTestRuntime(t, api))
	logs := org.GetAuditLog()
	require.Error(t, logs.Error)
	assert.ErrorIs(t, logs.Error, llx.ErrForbidden, "a refusal is an error, never an empty list")
}

func TestFindDatabaseByID(t *testing.T) {
	api := acmeAPI()
	org := testOrg(t, newTestRuntime(t, api))
	db, err := org.findDatabaseByID("db2")
	require.NoError(t, err)
	require.NotNil(t, db)
	assert.Equal(t, "pg", db.Name.Data)

	db, err = org.findDatabaseByID("nope")
	require.NoError(t, err)
	assert.Nil(t, db)
	assert.Equal(t, 1, api.hitCount("/organizations/acme/databases"), "lookups reuse the listed databases")
}
