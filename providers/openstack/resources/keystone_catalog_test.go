// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/trusts"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestTrustArgs(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("expired trust with roles", func(t *testing.T) {
		// Synthetic: no cloud was read. The fields are the ones of
		// gophercloud's trusts.Trust; the values are made up to cover a
		// trust whose expiry has passed and a role without an id.
		expiry := time.Date(2026, 5, 31, 12, 0, 0, 0, time.UTC)
		deleted := time.Date(2026, 5, 30, 8, 0, 0, 0, time.UTC)
		args, roleIDs := trustArgs(trusts.Trust{
			ID:                "trust-one",
			Impersonation:     true,
			AllowRedelegation: true,
			RedelegationCount: 2,
			RemainingUses:     5,
			Roles: []trusts.Role{
				{ID: "role-member", Name: "member"},
				{Name: "reader"},
			},
			ExpiresAt: expiry,
			DeletedAt: deleted,
		}, now)

		assert.Equal(t, "openstack.trust/trust-one", args["__id"].Value)
		assert.Equal(t, "trust-one", args["id"].Value)
		assert.Equal(t, true, args["impersonation"].Value)
		assert.Equal(t, true, args["allowRedelegation"].Value)
		assert.Equal(t, int64(2), args["redelegationCount"].Value)
		assert.Equal(t, int64(5), args["remainingUses"].Value)
		assert.Equal(t, []any{"member", "reader"}, args["roleNames"].Value)
		assert.Equal(t, []string{"role-member"}, roleIDs, "a role without an id cannot be resolved and is left out of the ids")
		require.NotNil(t, args["expiresAt"].Value)
		assert.True(t, expiry.Equal(*args["expiresAt"].Value.(*time.Time)))
		assert.Equal(t, true, args["expired"].Value)
		require.NotNil(t, args["deletedAt"].Value)
		assert.True(t, deleted.Equal(*args["deletedAt"].Value.(*time.Time)))
	})

	t.Run("trust that is still valid", func(t *testing.T) {
		// Synthetic: an expiry after the time the trust is judged at.
		args, _ := trustArgs(trusts.Trust{ID: "trust-two", ExpiresAt: now.Add(time.Hour)}, now)
		assert.Equal(t, false, args["expired"].Value)
	})

	t.Run("trust without expiry or deletion", func(t *testing.T) {
		// Synthetic: Keystone's null expires_at and deleted_at arrive as the
		// zero time. Both must read as null, and expired as unknown.
		args, roleIDs := trustArgs(trusts.Trust{ID: "trust-three"}, now)
		assert.Nil(t, args["expiresAt"].Value, "no expiry is null, not year 1")
		assert.Nil(t, args["expired"].Value, "a trust without an expiry is not reported as not expired")
		assert.Nil(t, args["deletedAt"].Value, "no deletion is null, not year 1")
		assert.Equal(t, false, args["impersonation"].Value)
		assert.Empty(t, args["roleNames"].Value)
		assert.Empty(t, roleIDs)
	})
}

// userTrustsBody is a /v3/OS-TRUST/trusts answer with the keys gophercloud's
// trusts.Trust reads. One entry names another trustor, as a Keystone that
// ignored the filter would return it.
const userTrustsBody = `{"trusts": [
	{"id": "trust-a", "impersonation": true,
	 "trustor_user_id": "user-a", "trustee_user_id": "user-b",
	 "project_id": "project-web", "remaining_uses": null,
	 "expires_at": "2030-01-02T03:04:05.000000Z", "deleted_at": null,
	 "roles": [{"id": "role-member", "name": "member"}]},
	{"id": "trust-b", "impersonation": false,
	 "trustor_user_id": "user-c", "trustee_user_id": "user-a",
	 "redelegated_trust_id": "trust-a", "redelegation_count": 1, "allow_redelegation": true,
	 "expires_at": null, "deleted_at": null}
], "links": {"next": null}}`

func TestListUserTrusts(t *testing.T) {
	// Synthetic: no cloud was read; see userTrustsBody.
	t.Run("trustor", func(t *testing.T) {
		client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "/OS-TRUST/trusts", r.URL.Path)
			assert.Equal(t, "user-a", r.URL.Query().Get("trustor_user_id"))
			assert.False(t, r.URL.Query().Has("trustee_user_id"), "only the asked side is filtered")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(userTrustsBody))
		})

		items, err := listUserTrusts(client, "user-a", trustPartyTrustor)
		require.NoError(t, err)
		require.Len(t, items, 1, "a trust of another trustor is not attributed to this user")
		got := items[0]
		assert.Equal(t, "trust-a", got.ID)
		assert.True(t, got.Impersonation)
		assert.Equal(t, "user-a", got.TrustorUserID)
		assert.Equal(t, "user-b", got.TrusteeUserID)
		assert.Equal(t, "project-web", got.ProjectID)
		assert.Equal(t, 0, got.RemainingUses)
		assert.True(t, time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC).Equal(got.ExpiresAt))
		assert.True(t, got.DeletedAt.IsZero())
		assert.Equal(t, []trusts.Role{{ID: "role-member", Name: "member"}}, got.Roles)
	})

	t.Run("trustee", func(t *testing.T) {
		client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
			assert.Equal(t, "user-a", r.URL.Query().Get("trustee_user_id"))
			assert.False(t, r.URL.Query().Has("trustor_user_id"), "only the asked side is filtered")
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(userTrustsBody))
		})

		items, err := listUserTrusts(client, "user-a", trustPartyTrustee)
		require.NoError(t, err)
		require.Len(t, items, 1)
		got := items[0]
		assert.Equal(t, "trust-b", got.ID)
		assert.Equal(t, "trust-a", got.RedelegatedTrustID)
		assert.Equal(t, 1, got.RedelegationCount)
		assert.True(t, got.AllowRedelegation)
		assert.True(t, got.ExpiresAt.IsZero())
	})
}

func TestListUserTrustsPages(t *testing.T) {
	// Synthetic: two pages joined by the links.next key that gophercloud's
	// TrustPage follows.
	var calls atomic.Int32
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("page") == "2" {
			_, _ = w.Write([]byte(`{"trusts": [{"id": "trust-second", "trustor_user_id": "user-a"}], "links": {"next": null}}`))
			return
		}
		next := "http://" + r.Host + "/OS-TRUST/trusts?trustor_user_id=user-a&page=2"
		_, _ = w.Write([]byte(`{"trusts": [{"id": "trust-first", "trustor_user_id": "user-a"}], "links": {"next": "` + next + `"}}`))
	})

	items, err := listUserTrusts(client, "user-a", trustPartyTrustor)
	require.NoError(t, err)
	require.Len(t, items, 2)
	assert.Equal(t, "trust-first", items[0].ID)
	assert.Equal(t, "trust-second", items[1].ID)
	assert.Equal(t, int32(2), calls.Load())
}

func TestListUserTrustsWithoutUser(t *testing.T) {
	// Synthetic: a user resource without an id. A request without a filter
	// would list every trust the token can see, so none is sent.
	var calls atomic.Int32
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(userTrustsBody))
	})

	items, err := listUserTrusts(client, "", trustPartyTrustor)
	require.NoError(t, err)
	assert.Empty(t, items)
	assert.Equal(t, int32(0), calls.Load())
}

func TestListUserTrustsErrors(t *testing.T) {
	// Synthetic: no cloud was read. A refusal or a failure is an error, so
	// that it does not read as "this user has no trusts".
	tests := []struct {
		status int
		kind   llx.ErrorKind
	}{
		{http.StatusForbidden, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusUnauthorized, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusInternalServerError, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tt.status)
			})

			items, err := listUserTrusts(client, "user-a", trustPartyTrustee)
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
			assert.Nil(t, items)
		})
	}
}

func TestListProjectEndpointIDs(t *testing.T) {
	// Synthetic: no cloud was read. The keys are the ones gophercloud's
	// projectendpoints.Endpoint reads; one endpoint is repeated and one entry
	// has no id.
	var calls atomic.Int32
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		assert.Equal(t, "/OS-EP-FILTER/projects/project-web/endpoints", r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"endpoints": [
			{"id": "endpoint-b", "interface": "public", "region": "RegionOne", "service_id": "service-compute", "url": "https://compute.example.com"},
			{"id": "endpoint-a", "interface": "internal", "service_id": "service-image", "url": "https://image.example.com"},
			{"id": "endpoint-b"},
			{"interface": "admin"}
		], "links": {"next": null}}`))
	})

	ids, err := listProjectEndpointIDs(client, "project-web")
	require.NoError(t, err)
	assert.Equal(t, []string{"endpoint-b", "endpoint-a"}, ids)

	// Synthetic: a project without an id sends no request.
	before := calls.Load()
	ids, err = listProjectEndpointIDs(client, "")
	require.NoError(t, err)
	assert.Empty(t, ids)
	assert.Equal(t, before, calls.Load())
}

func TestListProjectEndpointIDsErrors(t *testing.T) {
	// Synthetic: no cloud was read. A refusal is an error, so that it does
	// not read as "no associated endpoints".
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})

	ids, err := listProjectEndpointIDs(client, "project-web")
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	assert.Nil(t, ids)
}

func TestListedEndpoints(t *testing.T) {
	// Synthetic: an endpoint list of three, as identityEndpoints builds it.
	endpoint := func(id string) *mqlOpenstackIdentityEndpoint {
		return &mqlOpenstackIdentityEndpoint{Id: plugin.TValue[string]{Data: id, State: plugin.StateIsSet}}
	}
	a, b, c := endpoint("endpoint-a"), endpoint("endpoint-b"), endpoint("endpoint-c")
	list := []any{a, b, c}

	got := listedEndpoints(list, []string{"endpoint-c", "endpoint-gone", "endpoint-a"})
	require.Len(t, got, 2, "an id the list does not hold is left out")
	assert.Same(t, c, got[0])
	assert.Same(t, a, got[1])
	assert.Empty(t, listedEndpoints(list, nil))
}
