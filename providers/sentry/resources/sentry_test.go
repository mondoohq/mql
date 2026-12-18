// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/sentry/connection"
)

// The responses are the example 200 responses of Sentry's API reference
// (https://docs.sentry.io/api/), in ../connection/testdata, served for the
// organization "acme". Secret values in them were replaced with
// secretSentinel. No live Sentry organization was available.

const secretSentinel = "SENTINEL-SECRET-MUST-NOT-SURFACE"

var routes = map[string]string{
	"/api/0/organizations/acme/":                       "organization.json",
	"/api/0/organizations/acme/members/":               "members.json",
	"/api/0/organizations/acme/teams/":                 "teams.json",
	"/api/0/teams/acme/powerful-abolitionist/members/": "team-members.json",
	"/api/0/organizations/acme/projects/":              "projects.json",
	"/api/0/projects/acme/prime-mover/":                "project.json",
	"/api/0/projects/acme/prime-mover/keys/":           "keys.json",
	"/api/0/projects/acme/prime-mover/filters/":        "filters.json",
	"/api/0/organizations/acme/integrations/":          "integrations.json",
	"/api/0/organizations/acme/repos/":                 "repos.json",
	"/api/0/organizations/acme/org-auth-tokens/":       "org-auth-tokens.json",
	"/api/0/organizations/acme/workflows/":             "workflows.json",
}

func testRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()
	runtime, _ := testRuntimeCounting(t)
	return runtime
}

// testRuntimeCounting is testRuntime that also reports how often the server
// was asked for a path.
func testRuntimeCounting(t *testing.T) (*plugin.Runtime, func(path string) int) {
	t.Helper()
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		if r.URL.Path == "/api/0/teams/acme/ancient-gabelers/members/" {
			// Synthetic: a team without members.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[]`))
			return
		}
		if r.URL.Path == "/api/0/organizations/acme/detectors/" {
			// Synthetic: monitors shaped like
			// https://docs.sentry.io/api/monitors/fetch-an-organizations-monitors/,
			// two in project 3 and one in a project the list does not hold.
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"id":"11","projectId":"3"},{"id":12,"projectId":3},{"id":"13","projectId":"99"}]`))
			return
		}
		if r.URL.Path == "/api/0/organizations/acme/auth-provider/" {
			// Synthetic: no auth provider configured, which the endpoint
			// answers with 204 No Content.
			w.WriteHeader(http.StatusNoContent)
			return
		}
		file, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		b, err := os.ReadFile(filepath.Join("..", "connection", "testdata", file))
		require.NoError(t, err)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)

	conn, err := connection.NewSentryConnection(1, &inventory.Asset{}, &inventory.Config{
		Options:     map[string]string{connection.OptionOrganization: "acme", connection.OptionURL: srv.URL},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "test-token")},
	})
	require.NoError(t, err)
	runtime := plugin.NewRuntime(conn, nil, false, CreateResource, NewResource, GetData, SetData, nil)
	return runtime, func(path string) int {
		mu.Lock()
		defer mu.Unlock()
		return hits[path]
	}
}

func testOrganization(t *testing.T) *mqlSentryOrganization {
	t.Helper()
	org, err := organization(testRuntime(t))
	require.NoError(t, err)
	return org
}

func TestOrganizationResource(t *testing.T) {
	org := testOrganization(t)
	assert.Equal(t, "the-interstellar-jurisdiction", org.Slug.Data)
	assert.False(t, org.TwoFactorRequired.Data)
	assert.True(t, org.TwoFactorRequired.IsSet() && !org.TwoFactorRequired.IsNull())
	assert.True(t, org.OpenMembership.Data)
	assert.Equal(t, int64(0), org.StoreCrashReports.Data)
	assert.Equal(t, "https://us.sentry.io", org.RegionUrl.Data)
	// Not in the documented response: null, not false.
	assert.True(t, org.RequireEmailVerification.IsNull())

	ap := org.GetAuthProvider()
	require.NoError(t, ap.Error)
	assert.True(t, ap.IsNull())
}

func TestLookupInit(t *testing.T) {
	runtime := testRuntime(t)
	newRes := func(name string, args map[string]*llx.RawData) (plugin.Resource, error) {
		return NewResource(runtime, name, args)
	}

	// The documented team list: 48531 ancient-gabelers, 100253 powerful-abolitionist.
	bySlug, err := newRes(ResourceSentryTeam, map[string]*llx.RawData{"slug": llx.StringData("powerful-abolitionist")})
	require.NoError(t, err)
	assert.Equal(t, "100253", bySlug.(*mqlSentryTeam).Id.Data)
	byID, err := newRes(ResourceSentryTeam, map[string]*llx.RawData{"id": llx.StringData("48531")})
	require.NoError(t, err)
	assert.Equal(t, "ancient-gabelers", byID.(*mqlSentryTeam).Slug.Data)

	project, err := newRes(ResourceSentryProject, map[string]*llx.RawData{"slug": llx.StringData("prime-mover")})
	require.NoError(t, err)
	assert.Equal(t, "3", project.(*mqlSentryProject).Id.Data)

	member, err := newRes(ResourceSentryMember, map[string]*llx.RawData{"email": llx.StringData("sirpenguin@antarcticarocks.com")})
	require.NoError(t, err)
	assert.Equal(t, "57377908164", member.(*mqlSentryMember).Id.Data)

	// Synthetic: lookups that miss, and a lookup without any key.
	_, err = newRes(ResourceSentryTeam, map[string]*llx.RawData{"slug": llx.StringData("no-such-team")})
	assert.EqualError(t, err, `sentry.team with slug "no-such-team" not found`)
	_, err = newRes(ResourceSentryProject, map[string]*llx.RawData{"id": llx.StringData("")})
	assert.EqualError(t, err, "sentry.project requires a non-empty id")
	_, err = newRes(ResourceSentryMember, map[string]*llx.RawData{"name": llx.StringData("x")})
	assert.EqualError(t, err, "sentry.member requires one of: id, email")
}

func TestOrganizationIsReadOnce(t *testing.T) {
	runtime, hits := testRuntimeCounting(t)

	// Every typed reference and lookup goes through organization(); before
	// the memoization each one read the organization again.
	for i := 0; i < 5; i++ {
		_, err := organization(runtime)
		require.NoError(t, err)
	}
	_, err := NewResource(runtime, ResourceSentryTeam, map[string]*llx.RawData{"slug": llx.StringData("powerful-abolitionist")})
	require.NoError(t, err)
	_, err = NewResource(runtime, ResourceSentryProject, map[string]*llx.RawData{"slug": llx.StringData("prime-mover")})
	require.NoError(t, err)
	assert.Equal(t, 1, hits("/api/0/organizations/acme/"))
	assert.Equal(t, 1, hits("/api/0/organizations/acme/teams/"))
}

func TestCachedIndex(t *testing.T) {
	org := testOrganization(t)

	// Synthetic: a build that fails is not kept, the next call builds again,
	// and a stored index is returned without building.
	builds := 0
	failing := func() (map[string]int, error) {
		builds++
		return nil, errors.New("boom")
	}
	_, err := cachedIndex(org, "test", failing)
	require.Error(t, err)
	ok := func() (map[string]int, error) {
		builds++
		return map[string]int{"a": 1}, nil
	}
	idx, err := cachedIndex(org, "test", ok)
	require.NoError(t, err)
	assert.Equal(t, 1, idx["a"])
	idx, err = cachedIndex(org, "test", failing)
	require.NoError(t, err)
	assert.Equal(t, 1, idx["a"])
	assert.Equal(t, 2, builds)
}
