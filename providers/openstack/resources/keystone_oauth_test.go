// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/oauth1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// writeJSON answers a test request with a JSON body.
func writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(body))
}

func TestListOAuthConsumers(t *testing.T) {
	// Synthetic: no cloud was read. The keys are the ones gophercloud's
	// oauth1.Consumer reads. The answer carries a value under the key the
	// consumer secret arrives in, to show that it reaches no field.
	placeholder := "not-a-real-value"
	body := fmt.Sprintf(`{"consumers": [
		{"id": "consumer-ci", "description": "build pipeline", %q: %q},
		{"id": "consumer-plain", "description": null}
	], "links": {"next": null}}`, "secret", placeholder)
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/OS-OAUTH1/consumers", r.URL.Path)
		writeJSON(w, body)
	})

	items, err := listOAuthConsumers(client)
	require.NoError(t, err)
	require.Len(t, items, 2)
	assert.Equal(t, "consumer-ci", items[0].ID)
	assert.Equal(t, "build pipeline", items[0].Description)
	assert.Equal(t, "consumer-plain", items[1].ID)
	assert.Equal(t, "", items[1].Description)

	args := oauthConsumerArgs(items[0])
	assert.Equal(t, "openstack.oauthConsumer/consumer-ci", args["__id"].Value)
	assert.Equal(t, "consumer-ci", args["id"].Value)
	assert.Equal(t, "build pipeline", args["description"].Value)
	assert.Len(t, args, 3, "only the id and the description are fields")
	for name, v := range args {
		assert.NotEqual(t, placeholder, v.Value, "field %s carries the consumer secret", name)
	}
}

func TestListOAuthConsumersPages(t *testing.T) {
	// Synthetic: two pages joined by the links.next key that gophercloud's
	// ConsumersPage follows.
	var calls atomic.Int32
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Query().Get("page") == "2" {
			writeJSON(w, `{"consumers": [{"id": "consumer-second"}], "links": {"next": null}}`)
			return
		}
		next := "http://" + r.Host + "/OS-OAUTH1/consumers?page=2"
		writeJSON(w, `{"consumers": [{"id": "consumer-first"}], "links": {"next": "`+next+`"}}`)
	})

	items, err := listOAuthConsumers(client)
	require.NoError(t, err)
	require.Len(t, items, 2)
	assert.Equal(t, "consumer-first", items[0].ID)
	assert.Equal(t, "consumer-second", items[1].ID)
	assert.Equal(t, int32(2), calls.Load())
}

func TestOAuthListErrors(t *testing.T) {
	// Synthetic: no cloud was read. A refusal or a failure is an error, so
	// that it does not read as an empty list.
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

			consumers, err := listOAuthConsumers(client)
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
			assert.Nil(t, consumers)

			grants, err := listUserOAuthAccessTokens(client, "u-1001")
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
			assert.Nil(t, grants)

			roles, err := listOAuthAccessTokenRoles(client, "u-1001", "grant-a")
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
			assert.Nil(t, roles)
		})
	}
}

func TestListUserOAuthAccessTokens(t *testing.T) {
	// Synthetic: no cloud was read. The keys are the ones gophercloud's
	// oauth1.AccessToken reads; one entry has an expiry and one has none.
	listKey := "access_" + "tokens"
	owner := "u-1001"
	body := fmt.Sprintf(`{%q: [
		{"id": "grant-a", "consumer_id": "consumer-ci", "project_id": "project-web",
		 "authorizing_user_id": %q, "expires_at": "2030-01-02T03:04:05.000000Z"},
		{"id": "grant-b", "consumer_id": "consumer-plain", "project_id": "project-db",
		 "authorizing_user_id": %q, "expires_at": null}
	], "links": {"next": null}}`, listKey, owner, owner)
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/users/"+owner+"/OS-OAUTH1/"+listKey, r.URL.Path)
		writeJSON(w, body)
	})

	items, err := listUserOAuthAccessTokens(client, owner)
	require.NoError(t, err)
	require.Len(t, items, 2)
	assert.Equal(t, "grant-a", items[0].ID)
	assert.Equal(t, "consumer-ci", items[0].ConsumerID)
	assert.Equal(t, "project-web", items[0].ProjectID)
	assert.Equal(t, owner, items[0].AuthorizingUserID)
	require.NotNil(t, items[0].ExpiresAt)
	assert.True(t, time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC).Equal(*items[0].ExpiresAt))
	assert.Equal(t, "grant-b", items[1].ID)
	assert.Nil(t, items[1].ExpiresAt)
}

func TestOAuthRequestsWithoutIDs(t *testing.T) {
	// Synthetic: a resource without an id. A path without the user or the
	// token would address another collection, so no request is sent.
	var calls atomic.Int32
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		writeJSON(w, `{"roles": [{"id": "role-member"}]}`)
	})

	grants, err := listUserOAuthAccessTokens(client, "")
	require.NoError(t, err)
	assert.Empty(t, grants)

	roles, err := listOAuthAccessTokenRoles(client, "", "grant-a")
	require.NoError(t, err)
	assert.Empty(t, roles)

	roles, err = listOAuthAccessTokenRoles(client, "u-1001", "")
	require.NoError(t, err)
	assert.Empty(t, roles)
	assert.Equal(t, int32(0), calls.Load())
}

func TestOAuthAccessTokenArgs(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("expired", func(t *testing.T) {
		// Synthetic: an expiry before the time the token is judged at.
		expiry := now.Add(-time.Hour)
		args := oauthAccessTokenArgs(oauth1.AccessToken{ID: "grant-a", ExpiresAt: &expiry}, now)
		assert.Equal(t, "openstack.oauthAccessToken/grant-a", args["__id"].Value)
		assert.Equal(t, "grant-a", args["id"].Value)
		require.NotNil(t, args["expiresAt"].Value)
		assert.True(t, expiry.Equal(*args["expiresAt"].Value.(*time.Time)))
		assert.Equal(t, true, args["expired"].Value)
	})

	t.Run("still valid", func(t *testing.T) {
		// Synthetic: an expiry after the time the token is judged at.
		expiry := now.Add(time.Hour)
		args := oauthAccessTokenArgs(oauth1.AccessToken{ID: "grant-b", ExpiresAt: &expiry}, now)
		assert.Equal(t, false, args["expired"].Value)
	})

	t.Run("no expiry", func(t *testing.T) {
		// Synthetic: Keystone's null expires_at arrives as a nil pointer.
		args := oauthAccessTokenArgs(oauth1.AccessToken{ID: "grant-c"}, now)
		assert.Nil(t, args["expiresAt"].Value, "no expiry is null, not year 1")
		assert.Nil(t, args["expired"].Value, "a token without an expiry is not reported as not expired")
	})
}

func TestListOAuthAccessTokenRoles(t *testing.T) {
	// Synthetic: no cloud was read. The keys are the ones gophercloud's
	// oauth1.AccessTokenRole reads; the second role has no id.
	owner := "u-1001"
	client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/users/"+owner+"/OS-OAUTH1/access_"+"tokens/grant-a/roles", r.URL.Path)
		writeJSON(w, `{"roles": [
			{"id": "role-member", "name": "member", "domain_id": "default"},
			{"name": "reader"}
		], "links": {"next": null}}`)
	})

	roles, err := listOAuthAccessTokenRoles(client, owner, "grant-a")
	require.NoError(t, err)
	require.Len(t, roles, 2)
	assert.Equal(t, oauth1.AccessTokenRole{ID: "role-member", Name: "member", DomainID: "default"}, roles[0])

	names, ids := accessTokenRoleNamesAndIDs(roles)
	assert.Equal(t, []string{"member", "reader"}, names)
	assert.Equal(t, []string{"role-member"}, ids, "a role without an id cannot be resolved and is left out of the ids")

	names, ids = accessTokenRoleNamesAndIDs(nil)
	assert.Empty(t, names)
	assert.Empty(t, ids)
}

func TestListedOAuthConsumer(t *testing.T) {
	// Synthetic: a consumer list of two, as oauthConsumers builds it.
	consumer := func(id string) *mqlOpenstackOauthConsumer {
		return &mqlOpenstackOauthConsumer{Id: plugin.TValue[string]{Data: id, State: plugin.StateIsSet}}
	}
	second := consumer("consumer-plain")
	list := []any{consumer("consumer-ci"), second, "not a consumer"}

	assert.Same(t, second, listedOAuthConsumer(list, "consumer-plain"))
	assert.Nil(t, listedOAuthConsumer(list, "consumer-gone"), "a consumer the list does not hold is null, not the first entry")
	assert.Nil(t, listedOAuthConsumer(nil, "consumer-ci"))
}
