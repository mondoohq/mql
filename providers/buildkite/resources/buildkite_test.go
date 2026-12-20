// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/buildkite/connection"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/syncx"
)

// testEnv serves recorded REST and GraphQL answers to a runtime, so the
// resources can be driven end to end with no credentials. No live Buildkite
// organization was available; every answer is synthetic, shaped by the
// documentation each handler names.
type testEnv struct {
	Mux     *http.ServeMux
	Runtime *plugin.Runtime
	// gql maps a GraphQL operation name to its answer.
	gql map[string]string
	// onGQL, when set, is called with each GraphQL operation served.
	onGQL func(op string)
	// hits counts the REST requests served per path.
	hitsLock sync.Mutex
	hits     map[string]int
}

func (env *testEnv) hitCount(path string) int {
	env.hitsLock.Lock()
	defer env.hitsLock.Unlock()
	return env.hits[path]
}

func setupTestEnv(t *testing.T) *testEnv {
	t.Helper()
	env := &testEnv{Mux: http.NewServeMux(), gql: map[string]string{}, hits: map[string]int{}}
	env.Mux.HandleFunc("/graphql", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query string `json:"query"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		for op, answer := range env.gql {
			if strings.HasPrefix(req.Query, "query "+op+"(") {
				if env.onGQL != nil {
					env.onGQL(op)
				}
				_, _ = io.WriteString(w, answer)
				return
			}
		}
		t.Errorf("unexpected GraphQL query: %.60s", req.Query)
		_, _ = io.WriteString(w, `{"errors":[{"message":"unexpected"}]}`)
	})
	srv := httptest.NewServer(env.Mux)
	t.Cleanup(srv.Close)
	conn, err := connection.NewTestConnection("acme", srv.URL+"/", srv.URL+"/graphql", srv.Client())
	require.NoError(t, err)
	env.Runtime = &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
		Callback:   &testCallbacks{},
	}
	return env
}

// json registers a REST answer for a path.
func (env *testEnv) json(path, body string) {
	env.Mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		env.hitsLock.Lock()
		env.hits[path]++
		env.hitsLock.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, body)
	})
}

func (env *testEnv) status(path string, code int) {
	env.Mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(code)
		_, _ = io.WriteString(w, `{"message":"refused"}`)
	})
}

type testCallbacks struct{}

func (p *testCallbacks) GetData(req *plugin.DataReq) (*plugin.DataRes, error) {
	return &plugin.DataRes{Data: &llx.Primitive{Type: string(types.Resource(req.Resource))}}, nil
}

func (p *testCallbacks) GetRecording(req *plugin.DataReq) (*plugin.ResourceData, error) {
	return &plugin.ResourceData{}, nil
}

func (p *testCallbacks) Collect(req *plugin.DataRes) error { return nil }

// Synthetic: from https://buildkite.com/docs/apis/rest-api/organizations.
const orgPayload = `{
  "id": "1c4a5b7e-3f0d-4b8e-9a51-0e3f6a7d2c11",
  "graphql_id": "T3JnYW5pemF0aW9uLS0tMWM0YTViN2U=",
  "url": "https://api.buildkite.com/v2/organizations/acme",
  "web_url": "https://buildkite.com/acme",
  "name": "ACME",
  "slug": "acme",
  "created_at": "2015-05-09T21:05:59.874Z"
}`

func testOrg(t *testing.T, env *testEnv) *mqlBuildkiteOrganization {
	t.Helper()
	env.json("/v2/organizations/acme", orgPayload)
	org, err := organization(env.Runtime)
	require.NoError(t, err)
	return org
}

func TestOrganizationInit(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	assert.Equal(t, "1c4a5b7e-3f0d-4b8e-9a51-0e3f6a7d2c11", org.Id.Data)
	assert.Equal(t, "acme", org.Slug.Data)
	assert.Equal(t, "https://buildkite.com/acme", org.Url.Data)
	assert.Equal(t, 2015, org.CreatedAt.Data.Year())

	// A second lookup returns the cached resource instead of a new request.
	again, err := organization(env.Runtime)
	require.NoError(t, err)
	assert.Same(t, org, again)
}

func TestOrganizationInitRefused(t *testing.T) {
	env := setupTestEnv(t)
	env.status("/v2/organizations/acme", http.StatusUnauthorized)
	_, err := organization(env.Runtime)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err))
}

func TestOrganizationSettings(t *testing.T) {
	env := setupTestEnv(t)
	env.gql["OrgSettings"] = `{"data":{"organization":{
	  "public": false,
	  "membersRequireTwoFactorAuthentication": true,
	  "allowedApiIpAddresses": "192.0.2.0/24 198.51.100.7",
	  "revokeInactiveTokensAfter": "DAYS_90",
	  "sso": {"isEnabled": true}
	}}}`
	org := testOrg(t, env)
	assert.True(t, org.GetTwoFactorRequired().Data)
	assert.True(t, org.GetSsoEnabled().Data)
	assert.False(t, org.GetPublic().Data)
	assert.Equal(t, []any{"192.0.2.0/24", "198.51.100.7"}, org.GetAllowedApiIpAddresses().Data)
	assert.Equal(t, "DAYS_90", org.GetRevokeInactiveTokensAfter().Data)
}

// Synthetic: an organization that never configured 2FA, SSO, an allowlist or
// token revocation answers with nulls; no target showed this.
func TestOrganizationSettingsUnset(t *testing.T) {
	env := setupTestEnv(t)
	env.gql["OrgSettings"] = `{"data":{"organization":{
	  "public": true,
	  "membersRequireTwoFactorAuthentication": null,
	  "allowedApiIpAddresses": null,
	  "revokeInactiveTokensAfter": null,
	  "sso": {"isEnabled": false}
	}}}`
	org := testOrg(t, env)
	enforce := org.GetTwoFactorRequired()
	require.NoError(t, enforce.Error)
	assert.True(t, enforce.IsNull(), "an unreported 2FA requirement is null, not false")
	sso := org.GetSsoEnabled()
	require.NoError(t, sso.Error)
	assert.False(t, sso.IsNull())
	assert.False(t, sso.Data)
	assert.True(t, org.GetPublic().Data)
	assert.True(t, org.GetRevokeInactiveTokensAfter().IsNull())
	allow := org.GetAllowedApiIpAddresses()
	require.NoError(t, allow.Error)
	assert.True(t, allow.IsNull(), "an unreported allowlist is null, not an empty list")
}

// Synthetic: an organization whose sso member is null; no target showed this.
func TestOrganizationSettingsNoSSO(t *testing.T) {
	env := setupTestEnv(t)
	env.gql["OrgSettings"] = `{"data":{"organization":{"membersRequireTwoFactorAuthentication": false, "allowedApiIpAddresses": "", "sso": null}}}`
	org := testOrg(t, env)
	assert.True(t, org.GetSsoEnabled().IsNull())
	enforce := org.GetTwoFactorRequired()
	assert.False(t, enforce.IsNull())
	assert.False(t, enforce.Data)
	assert.Equal(t, []any{}, org.GetAllowedApiIpAddresses().Data, "an empty allowlist string is an empty list")
}

// Synthetic: the root resolves the organization and the access token; no
// target showed this.
func TestRootAccessors(t *testing.T) {
	env := setupTestEnv(t)
	org := testOrg(t, env)
	env.json("/v2/access-token", `{"uuid":"tok1","scopes":["read_pipelines"],"description":"scanner"}`)
	root := &mqlBuildkite{MqlRuntime: env.Runtime}
	gotOrg, err := root.organization()
	require.NoError(t, err)
	assert.Same(t, org, gotOrg)
	tok, err := root.currentToken()
	require.NoError(t, err)
	assert.Equal(t, "tok1", tok.Id.Data)
}

// Synthetic: a token without the GraphQL scope must fail the settings as a
// refusal, never report 2FA or SSO as off; no target showed this.
func TestOrganizationSettingsRefused(t *testing.T) {
	env := setupTestEnv(t)
	env.gql["OrgSettings"] = `{"errors":[{"message":"Your access token does not have the graphql scope"}]}`
	org := testOrg(t, env)
	assert.ErrorIs(t, org.GetTwoFactorRequired().Error, llx.ErrForbidden)
	assert.ErrorIs(t, org.GetSsoEnabled().Error, llx.ErrForbidden)
}

func TestOrganizationSSOProviders(t *testing.T) {
	env := setupTestEnv(t)
	env.gql["SSOProviders"] = `{"data":{"organization":{"list":{
	  "pageInfo":{"hasNextPage":false,"endCursor":null},
	  "edges":[{"node":{"uuid":"s1","type":"SAML","state":"ENABLED","emailDomain":"acme.example",
	    "emailDomainVerifiedAt":"2024-01-01T00:00:00Z","sessionDurationInHours":12,"pinSessionToIpAddress":true,
	    "createdAt":"2023-01-01T00:00:00Z","enabledAt":"2023-01-02T00:00:00Z","disabledAt":null}}]}}}}`
	org := testOrg(t, env)
	list := org.GetSsoProviders()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	p := list.Data[0].(*mqlBuildkiteSsoProvider)
	assert.Equal(t, "ENABLED", p.State.Data)
	assert.Equal(t, int64(12), p.SessionDurationHours.Data)
	assert.True(t, p.PinSessionToIpAddress.Data)
	assert.True(t, p.DisabledAt.IsNull())
}
