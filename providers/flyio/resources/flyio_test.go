// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/flyio/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// newTestRuntime returns a runtime whose connection talks to an httptest
// server running handler.
func newTestRuntime(t *testing.T, handler http.HandlerFunc) *plugin.Runtime {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	conn := connection.NewTestConnection(1, &inventory.Asset{}, "test-token", "acme", srv.URL, srv.Client())
	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

// Synthetic: RFC 3339 forms Fly's APIs emit, plus the zero time the Machines
// API reports for an unreachable host and an unreadable value.
func TestParseTime(t *testing.T) {
	got := parseTime("2026-11-03T11:30:00Z")
	require.NotNil(t, got)
	assert.Equal(t, 2026, got.Year())
	assert.NotNil(t, parseTime("2026-11-03T11:30:00.123456+02:00"))
	assert.Nil(t, parseTime(""))
	assert.Nil(t, parseTime("0001-01-01T00:00:00Z"))
	assert.Nil(t, parseTime("not a time"))
}

// Synthetic: from fly-go v0.12.23 schema.graphql, type
// OrganizationMembershipsEdge (role ADMIN|MEMBER, alertsEnabled
// ENABLED|NOT_ENABLED) and type User.
func TestMemberRecordDecodes(t *testing.T) {
	var rec memberRecord
	require.NoError(t, json.Unmarshal([]byte(`{
		"role": "ADMIN", "joinedAt": "2025-06-01T00:00:00Z", "alertsEnabled": "NOT_ENABLED",
		"node": {"id": "user_1", "name": null, "email": "ops@example.com"}
	}`), &rec))
	assert.Equal(t, "ADMIN", rec.Role)
	assert.Equal(t, "NOT_ENABLED", rec.AlertsEnabled)
	require.NotNil(t, rec.Node)
	assert.Nil(t, rec.Node.Name)
	assert.Equal(t, "ops@example.com", rec.Node.Email)
}

// Synthetic: from fly-go v0.12.23 schema.graphql, type Organization.
func TestOrganizationRecordDecodes(t *testing.T) {
	var rec organizationRecord
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "org_1", "name": "Acme", "slug": "acme", "type": "SHARED", "paidPlan": true,
		"viewerRole": "admin", "allowAllCrossNetworkReplays": false,
		"allowedReplaySourceOrgSlugs": ["acme-staging"]
	}`), &rec))
	assert.Equal(t, "SHARED", rec.Type)
	assert.True(t, rec.PaidPlan)
	assert.Equal(t, "admin", rec.ViewerRole)
	assert.Equal(t, []string{"acme-staging"}, rec.AllowedReplaySourceOrgSlugs)
}

// Synthetic: from fly-go v0.12.23 schema.graphql, type LimitedAccessToken. The
// payload carries a token value, as a response selecting it would; the record
// has nowhere to put it and the query never selects it.
func TestTokenRecordNeverHoldsTheValue(t *testing.T) {
	var rec tokenRecord
	require.NoError(t, json.Unmarshal([]byte(`{
		"id": "tok_1", "name": "deploy-ci", "profile": "deploy",
		"profileParams": {"app_id": "app_1"},
		"createdAt": "2026-01-01T00:00:00Z", "expiresAt": "2046-01-01T00:00:00Z",
		"revokedAt": null, "revokedBy": null, "user": {"id": "user_1"},
		"token": "FlyV1 fm2_SECRET", "tokenHeader": "FlyV1 fm2_SECRET"
	}`), &rec))
	assert.Equal(t, "deploy", rec.Profile)
	assert.Nil(t, parseTime(rec.RevokedAt))
	assert.Equal(t, "user_1", rec.User.ID)

	encoded, err := json.Marshal(rec)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "SECRET")

	for _, q := range []string{orgTokensQuery, appTokensQuery} {
		for _, f := range strings.Fields(q) {
			assert.NotEqual(t, "token", f)
		}
	}
}

// Synthetic: from https://docs.fly.io/api/machines/openapi.json, AppSecret: a
// value appears only with show_secrets=true, which is never sent. The record
// has no field for it either.
func TestAppSecretRecordNeverHoldsTheValue(t *testing.T) {
	var rec appSecretRecord
	require.NoError(t, json.Unmarshal([]byte(`{"name":"DATABASE_URL","digest":"a1b2c3d4","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-02-01T00:00:00Z","value":"placeholder-value"}`), &rec))
	assert.Equal(t, "DATABASE_URL", rec.Name)
	assert.Equal(t, "a1b2c3d4", rec.Digest)

	typ := reflect.TypeOf(rec)
	for i := range typ.NumField() {
		assert.NotEqual(t, "value", typ.Field(i).Tag.Get("json"))
	}
	encoded, err := json.Marshal(rec)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "placeholder-value")
}

// Synthetic: from fly-go v0.12.23 schema.graphql, type WireGuardPeer.
func TestWireGuardPeerRecordDecodes(t *testing.T) {
	var rec wireGuardPeerRecord
	require.NoError(t, json.Unmarshal([]byte(`{"id":"wg_1","name":"laptop","region":"fra","peerip":"fdaa:0:1234:a7b:9::2","pubkey":"Zm9vYmFy","network":null}`), &rec))
	assert.Equal(t, "fdaa:0:1234:a7b:9::2", rec.PeerIP)
	assert.Equal(t, "Zm9vYmFy", rec.PubKey)
	assert.Nil(t, rec.Network)
}

// Synthetic: from fly-go v0.12.23 schema.graphql (Organization.members,
// User.twoFactorProtection, Organization.limitedAccessTokens). Whether Fly
// discloses twoFactorProtection for users other than the viewer is not
// documented, so the fixture answers it for one member and null for the other.
func TestMembersTwoFactorAndTokenCreator(t *testing.T) {
	queries := map[string]int{}
	runtime := newTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
		}
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		assert.Equal(t, "acme", req.Variables["slug"])
		switch {
		case strings.Contains(req.Query, "twoFactorProtection"):
			queries["twoFactor"]++
			_, _ = io.WriteString(w, `{"data":{"organization":{"members":{"edges":[
				{"node":{"id":"user_1","twoFactorProtection":true}},
				{"node":{"id":"user_2","twoFactorProtection":null}}
			],"pageInfo":{"hasNextPage":false,"endCursor":"x"}}}}}`)
		case strings.Contains(req.Query, "members("):
			queries["members"]++
			_, _ = io.WriteString(w, `{"data":{"organization":{"members":{"edges":[
				{"role":"ADMIN","joinedAt":"2025-01-01T00:00:00Z","alertsEnabled":"ENABLED","node":{"id":"user_1","name":"Ops","email":"ops@example.com"}},
				{"role":"MEMBER","joinedAt":"2025-02-01T00:00:00Z","alertsEnabled":"NOT_ENABLED","node":{"id":"user_2","name":null,"email":"dev@example.com"}}
			],"pageInfo":{"hasNextPage":false,"endCursor":"y"}}}}}`)
		case strings.Contains(req.Query, "limitedAccessTokens"):
			queries["tokens"]++
			_, _ = io.WriteString(w, `{"data":{"organization":{"limitedAccessTokens":{"nodes":[
				{"id":"tok_1","name":"deploy-ci","profile":"deploy","profileParams":{"app_id":"app_1"},"createdAt":"2026-01-01T00:00:00Z","expiresAt":"2046-01-01T00:00:00Z","revokedAt":null,"revokedBy":null,"user":{"id":"user_2"}},
				{"id":"tok_2","name":"old","profile":"org","profileParams":null,"createdAt":"2024-01-01T00:00:00Z","expiresAt":"2025-01-01T00:00:00Z","revokedAt":"2024-06-01T00:00:00Z","revokedBy":"ops@example.com","user":{"id":"user_gone"}}
			],"pageInfo":{"hasNextPage":false,"endCursor":"z"}}}}}`)
		default:
			t.Errorf("unexpected query %s", req.Query)
		}
	})

	org := &mqlFlyioOrganization{MqlRuntime: runtime}
	members, err := org.members()
	require.NoError(t, err)
	require.Len(t, members, 2)
	ops := members[0].(*mqlFlyioOrganizationMember)
	dev := members[1].(*mqlFlyioOrganizationMember)
	assert.Equal(t, "ADMIN", ops.Role.Data)
	assert.True(t, ops.AlertsEnabled.Data)
	assert.False(t, dev.AlertsEnabled.Data)
	assert.True(t, dev.Name.IsNull())

	tfa, err := ops.twoFactorEnabled()
	require.NoError(t, err)
	assert.True(t, tfa)
	_, err = dev.twoFactorEnabled()
	require.NoError(t, err)
	assert.True(t, dev.TwoFactorEnabled.IsNull())

	tokens, err := org.tokens()
	require.NoError(t, err)
	require.Len(t, tokens, 2)
	active := tokens[0].(*mqlFlyioToken)
	assert.Equal(t, map[string]any{"app_id": "app_1"}, active.ProfileParams.Data)
	assert.True(t, active.RevokedAt.IsNull())
	creator, err := active.createdBy()
	require.NoError(t, err)
	assert.Same(t, dev, creator)

	revoked := tokens[1].(*mqlFlyioToken)
	assert.Equal(t, 2024, revoked.RevokedAt.Data.Year())
	gone, err := revoked.createdBy()
	require.NoError(t, err)
	assert.Nil(t, gone)
	assert.True(t, revoked.CreatedBy.IsNull())

	// The reverse edge reads the same cached token list.
	devTokens, err := dev.tokens()
	require.NoError(t, err)
	require.Len(t, devTokens, 1)
	assert.Same(t, active, devTokens[0])
	opsTokens, err := ops.tokens()
	require.NoError(t, err)
	assert.Empty(t, opsTokens)

	assert.Equal(t, 1, queries["members"])
	assert.Equal(t, 1, queries["twoFactor"])
	assert.Equal(t, 1, queries["tokens"])
}

// Synthetic: fly-go schema.graphql types profileParams as JSON; flyctl writes
// {"app_id": ...} for a deploy token. A number is accepted as well.
func TestProfileAppID(t *testing.T) {
	assert.Equal(t, "app_1", profileAppID(map[string]any{"app_id": "app_1"}))
	assert.Equal(t, "42", profileAppID(map[string]any{"app_id": float64(42)}))
	assert.Equal(t, "", profileAppID(map[string]any{"organization_id": "org_1"}))
	assert.Equal(t, "", profileAppID(nil))
}

// Synthetic: a deploy token names its app by id, a second one by numeric id,
// a third names an app no longer in the organization, and an org token names
// none. The app is resolved from the cached app list, not one call per token.
func TestTokenAppResolvesThroughAppList(t *testing.T) {
	var appListCalls int
	runtime := newTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/apps" {
			appListCalls++
			_, _ = io.WriteString(w, `{"apps":[{"id":"app_1","internal_numeric_id":42,"name":"web"},{"id":"app_2","internal_numeric_id":43,"name":"worker"}]}`)
			return
		}
		_, _ = io.WriteString(w, `{"data":{"organization":{"limitedAccessTokens":{"nodes":[
			{"id":"tok_1","name":"a","profile":"deploy","profileParams":{"app_id":"app_1"},"user":{"id":"u"}},
			{"id":"tok_2","name":"b","profile":"deploy","profileParams":{"app_id":43},"user":{"id":"u"}},
			{"id":"tok_3","name":"c","profile":"deploy","profileParams":{"app_id":"app_gone"},"user":{"id":"u"}},
			{"id":"tok_4","name":"d","profile":"org","profileParams":null,"user":{"id":"u"}}
		],"pageInfo":{"hasNextPage":false}}}}}`)
	})

	org := &mqlFlyioOrganization{MqlRuntime: runtime}
	tokens, err := org.tokens()
	require.NoError(t, err)
	require.Len(t, tokens, 4)

	app1, err := tokens[0].(*mqlFlyioToken).app()
	require.NoError(t, err)
	assert.Equal(t, "web", app1.Name.Data)
	app2, err := tokens[1].(*mqlFlyioToken).app()
	require.NoError(t, err)
	assert.Equal(t, "worker", app2.Name.Data)
	for _, i := range []int{2, 3} {
		tok := tokens[i].(*mqlFlyioToken)
		got, err := tok.app()
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.True(t, tok.App.IsNull(), "token %s", tok.Id.Data)
	}
	assert.Equal(t, 1, appListCalls)
}

// Synthetic: the organization lookup returns the id that keys the platform id,
// and a refused lookup is Forbidden rather than a blank organization.
func TestResolveOrganization(t *testing.T) {
	runtime := newTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"data":{"organization":{"id":"org_9f3","slug":"personal","name":"Jane","type":"PERSONAL"}}}`)
	})
	id, slug, err := ResolveOrganization(flyConn(runtime))
	require.NoError(t, err)
	assert.Equal(t, "org_9f3", id)
	assert.Equal(t, "personal", slug)

	denied := newTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"data":{"organization":null},"errors":[{"message":"Not authorized to access this organization"}]}`)
	})
	_, _, err = ResolveOrganization(flyConn(denied))
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	missing := newTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"data":{"organization":null}}`)
	})
	_, _, err = ResolveOrganization(flyConn(missing))
	assert.ErrorContains(t, err, "not found")
}

// Synthetic: `flyio.organization` resolves to the scanned organization, a
// matching slug resolves to it too, and another slug is not found.
func TestInitFlyioOrganization(t *testing.T) {
	calls := 0
	runtime := newTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = io.WriteString(w, `{"data":{"organization":{"id":"org_1","slug":"acme","name":"Acme","type":"SHARED","allowedReplaySourceOrgSlugs":["edge"]}}}`)
	})

	_, res, err := initFlyioOrganization(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	org := res.(*mqlFlyioOrganization)
	assert.Equal(t, "org_1", org.Id.Data)
	assert.Equal(t, []any{"edge"}, org.AllowedReplaySourceOrganizationSlugs.Data)

	_, res, err = initFlyioOrganization(runtime, map[string]*llx.RawData{"slug": llx.StringData("acme")})
	require.NoError(t, err)
	assert.Same(t, org, res)

	_, _, err = initFlyioOrganization(runtime, map[string]*llx.RawData{"slug": llx.StringData("other")})
	assert.ErrorContains(t, err, "not found")
	assert.Equal(t, 1, calls)
}
