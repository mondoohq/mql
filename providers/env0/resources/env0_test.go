// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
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
	"go.mondoo.com/mql/providers/env0/connection"
	"go.mondoo.com/mql/utils/syncx"
)

const testOrgID = "org-1"

// fixtureServer answers env0 API requests from canned bodies keyed by
// "METHOD /path", or by "METHOD /path?key=value" when one query parameter
// tells two requests apart. A missing route answers 404. It records the
// request bodies of POSTs.
type fixtureServer struct {
	*httptest.Server
	mu        sync.Mutex
	postBody  map[string]string
	requested map[string]int
}

func newFixtureServer(t *testing.T, routes map[string]string) *fixtureServer {
	t.Helper()
	fs := &fixtureServer{postBody: map[string]string{}, requested: map[string]int{}}
	fs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Method + " " + r.URL.Path
		fs.mu.Lock()
		fs.requested[key]++
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			fs.postBody[key] = string(b)
		}
		fs.mu.Unlock()

		for _, k := range []string{"projectId", "environmentId", "blueprintId"} {
			if v := r.URL.Query().Get(k); v != "" {
				if body, ok := routes[key+"?"+k+"="+v]; ok {
					_, _ = w.Write([]byte(body))
					return
				}
			}
		}
		body, ok := routes[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"message":"not found"}`))
			return
		}
		if strings.HasPrefix(body, "status:") {
			switch body {
			case "status:403":
				w.WriteHeader(http.StatusForbidden)
			default:
				w.WriteHeader(http.StatusInternalServerError)
			}
			_, _ = w.Write([]byte(`{"message":"refused"}`))
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(fs.Close)
	return fs
}

func newTestRuntime(t *testing.T, routes map[string]string) (*plugin.Runtime, *fixtureServer) {
	t.Helper()
	fs := newFixtureServer(t, routes)
	conf := &inventory.Config{
		Options: map[string]string{
			connection.OptionAPIEndpoint:    fs.URL,
			connection.OptionOrganizationID: testOrgID,
		},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("u", "p")},
	}
	conn, err := connection.NewEnv0Connection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}, fs
}

// Synthetic: OrganizationApi.Organization from
// https://docs.envzero.com/api-reference/organization/list-organizations.md
const organizationsFixture = `[{
  "id": "org-1",
  "name": "Acme",
  "description": "Platform team",
  "mode": "paying",
  "role": "Admin",
  "createdBy": "auth0|admin",
  "createdAt": "2024-03-01T10:00:00.000Z",
  "updatedAt": "2026-11-02T08:30:00.000Z",
  "maxTtl": "1-w",
  "defaultTtl": null,
  "enableOidc": true,
  "enforcePrCommenterPermissions": true,
  "requireDestroyEnvironmentPermission": false,
  "apiKeyMaxLifetimeSeconds": 7776000,
  "projectCustomFlowsPolicy": "MERGE_WITH_TEMPLATES",
  "ipAllowlist": [{"type": "subnet", "network": "10.0.0.0", "prefix": 8, "family": "ipv4"}],
  "isSelfHostedK8s": false
}, {
  "id": "org-2",
  "name": "Other",
  "ipBlocked": true
}]`

func TestOrganizationDecode(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{"GET /organizations": organizationsFixture})

	org, err := (&mqlEnv0{MqlRuntime: runtime}).organization()
	require.NoError(t, err)
	assert.Equal(t, "org-1", org.Id.Data)
	assert.Equal(t, "Acme", org.Name.Data)
	assert.Equal(t, "1-w", org.MaxTtl.Data)
	assert.Equal(t, int64(168), org.MaxTtlHours.Data)
	// defaultTtl: null means no TTL, which must read as null, not "".
	assert.True(t, org.DefaultTtl.IsNull())
	assert.True(t, org.DefaultTtlHours.IsNull())
	assert.True(t, org.OidcEnabled.Data)
	assert.True(t, org.EnforcePrCommenterPermissions.Data)
	assert.False(t, org.RequireDestroyEnvironmentPermission.Data)
	assert.Equal(t, int64(7776000), org.ApiKeyMaxLifetimeSeconds.Data)
	// repositoryCustomFlowsPolicy is absent; absent reads null.
	assert.True(t, org.RepositoryCustomFlowsPolicy.IsNull())
	assert.Equal(t, time.Date(2024, 3, 1, 10, 0, 0, 0, time.UTC), org.CreatedAt.Data.UTC())
	require.Len(t, org.IpAllowlist.Data, 1)
	rule := org.IpAllowlist.Data[0].(map[string]any)
	assert.Equal(t, "subnet", rule["type"])
	assert.Equal(t, float64(8), rule["prefix"])
}

// Synthetic: no API key lifetime limit is an explicit null; no target showed this.
func TestOrganizationNoKeyLifetimeLimit(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{
		"GET /organizations": `[{"id":"org-1","name":"Acme","apiKeyMaxLifetimeSeconds":null}]`,
	})
	org, err := (&mqlEnv0{MqlRuntime: runtime}).organization()
	require.NoError(t, err)
	assert.True(t, org.ApiKeyMaxLifetimeSeconds.IsNull())
}

// Synthetic: OrganizationApi.IpBlockedOrganization from
// https://docs.envzero.com/api-reference/organization/list-organizations.md
func TestOrganizationIPBlockedIsForbidden(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{
		"GET /organizations": `[{"id":"org-1","name":"Acme","ipBlocked":true}]`,
	})
	_, err := fetchOrganization(runtime)
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden))
}

// Synthetic: a 403 on the organization list; no target showed this.
func TestOrganizationRefusalIsClassified(t *testing.T) {
	runtime, _ := newTestRuntime(t, map[string]string{"GET /organizations": "status:403"})
	_, err := fetchOrganization(runtime)
	assert.True(t, errors.Is(err, llx.ErrForbidden))
}

// Synthetic: OrganizationApi.GetSsoConfig.Response (an object, or null when
// none is configured) from
// https://docs.envzero.com/api-reference/organization/get-sso-configuration.md
func TestOrganizationSso(t *testing.T) {
	t.Run("configured", func(t *testing.T) {
		runtime, _ := newTestRuntime(t, map[string]string{
			"GET /organizations":           organizationsFixture,
			"GET /organizations/org-1/sso": `{"organizationId":"org-1","type":"saml","connectionId":"con_1","connectionName":"acme-okta"}`,
		})
		org, err := (&mqlEnv0{MqlRuntime: runtime}).organization()
		require.NoError(t, err)
		enabled, err := org.ssoEnabled()
		require.NoError(t, err)
		assert.True(t, enabled)
		typ, err := org.ssoType()
		require.NoError(t, err)
		assert.Equal(t, "saml", typ)
		name, err := org.ssoConnectionName()
		require.NoError(t, err)
		assert.Equal(t, "acme-okta", name)
	})

	t.Run("not configured", func(t *testing.T) {
		runtime, _ := newTestRuntime(t, map[string]string{
			"GET /organizations":           organizationsFixture,
			"GET /organizations/org-1/sso": `null`,
		})
		org, err := (&mqlEnv0{MqlRuntime: runtime}).organization()
		require.NoError(t, err)
		enabled, err := org.ssoEnabled()
		require.NoError(t, err)
		assert.False(t, enabled)
		_, err = org.ssoType()
		require.NoError(t, err)
		assert.True(t, org.SsoType.IsNull())
	})

	t.Run("refused", func(t *testing.T) {
		runtime, _ := newTestRuntime(t, map[string]string{
			"GET /organizations":           organizationsFixture,
			"GET /organizations/org-1/sso": "status:403",
		})
		org, err := (&mqlEnv0{MqlRuntime: runtime}).organization()
		require.NoError(t, err)
		_, err = org.ssoEnabled()
		assert.True(t, errors.Is(err, llx.ErrForbidden), "a refusal must not read as SSO off")
	})
}

// Synthetic: timestamp layouts from the env0 API reference examples, and
// malformed input; no target showed this.
func TestParseTime(t *testing.T) {
	assert.Nil(t, parseTime(""))
	assert.Nil(t, parseTime("not a time"))
	got := parseTime("2026-01-02T03:04:05.678Z")
	require.NotNil(t, got)
	assert.Equal(t, 678*time.Millisecond, time.Duration(got.Nanosecond()))
	got = parseTime("2026-01-02T03:04:05+02:00")
	require.NotNil(t, got)
	assert.Equal(t, 1, got.UTC().Hour())
}

// Synthetic: the built-in role names from the env0 API reference and a custom
// role UUID; no target showed this.
func TestIsCustomRole(t *testing.T) {
	for _, builtin := range []string{"Admin", "User", "Deployer", "Planner", "Viewer", ""} {
		assert.False(t, isCustomRole(builtin), builtin)
	}
	assert.True(t, isCustomRole("6f2b2f4e-3c3a-4f5e-9d8c-1a2b3c4d5e6f"))
}

// Synthetic: the TTL values the env0 UI offers (6-h through 1-M) and the
// non-durations Infinite and inherit.
func TestTtlHours(t *testing.T) {
	s := func(v string) *string { return &v }
	cases := map[string]*int64{
		"6-h": ptrInt(6), "3-d": ptrInt(72), "2-w": ptrInt(336), "1-M": ptrInt(720),
		"Infinite": nil, "inherit": nil, "0-h": nil, "x-d": nil, "5-y": nil,
	}
	for in, want := range cases {
		assert.Equal(t, want, ttlHours(s(in)), in)
	}
	assert.Nil(t, ttlHours(nil))
}

func ptrInt(v int64) *int64 { return &v }

// Synthetic: presence of a value that must not be held; no target showed this.
func TestPresent(t *testing.T) {
	var rec struct {
		A present `json:"a"`
		B present `json:"b"`
		C present `json:"c"`
		D present `json:"d"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{"a": "client-key", "b": null, "c": ""}`), &rec))
	assert.True(t, bool(rec.A))
	assert.False(t, bool(rec.B))
	assert.False(t, bool(rec.C))
	assert.False(t, bool(rec.D), "absent")
}
