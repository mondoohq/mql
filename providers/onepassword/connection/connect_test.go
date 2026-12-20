// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: the vault object from https://www.1password.dev/connect/api-reference,
// returned as the array GET /v1/vaults responds with, plus an EVERYONE vault
// with no dates to cover the absent-timestamp case.
const connectVaults = `[
	{
		"id": "ytrfte14kw1uex5txaore1emkz",
		"name": "Demo",
		"attributeVersion": 1,
		"contentVersion": 72,
		"items": 7,
		"type": "USER_CREATED",
		"createdAt": "2021-04-10T17:34:26Z",
		"updatedAt": "2021-04-13T14:33:50Z"
	},
	{
		"id": "ftz4pm2xxwmwrsd7rjqn7grzfz",
		"name": "Shared",
		"items": 2,
		"type": "EVERYONE"
	}
]`

// Synthetic: the non-secret top-level keys of the item object from
// https://www.1password.dev/connect/api-reference, plus urls, favorite,
// version, lastEditedBy and an ARCHIVED state from the Item schema of
// https://i.1password.com/media/1password-connect/1password-connect-api_1.8.1.yaml
const connectItems = `[
	{
		"id": "2fcbqwe9ndg175zg2dzwftvkpa",
		"title": "Secrets Automation Item",
		"tags": ["connect", "\ud83d\udc27"],
		"vault": {"id": "ftz4pm2xxwmwrsd7rjqn7grzfz"},
		"category": "LOGIN",
		"urls": [{"label": "website", "primary": true, "href": "https://example.com"}],
		"version": 3,
		"lastEditedBy": "4HCGRGYCTRQFBMGVEGTABYDU2V",
		"createdAt": "2021-04-10T17:20:05.98944527Z",
		"updatedAt": "2021-04-13T17:20:05.989445411Z"
	},
	{
		"id": "6xnq7a3e4bxqzvgx3vpnhm6ugi",
		"title": "Old server",
		"vault": {"id": "ftz4pm2xxwmwrsd7rjqn7grzfz"},
		"category": "SERVER",
		"favorite": true,
		"state": "ARCHIVED"
	}
]`

func connectServer(t *testing.T, itemCalls *int32) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer connect-token" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"status":401,"message":"Invalid token signature"}`))
			return
		}
		switch r.URL.Path {
		case "/v1/vaults":
			_, _ = w.Write([]byte(connectVaults))
		case "/v1/vaults/ftz4pm2xxwmwrsd7rjqn7grzfz/items":
			atomic.AddInt32(itemCalls, 1)
			_, _ = w.Write([]byte(connectItems))
		case "/v1/vaults/ytrfte14kw1uex5txaore1emkz/items":
			atomic.AddInt32(itemCalls, 1)
			_, _ = w.Write([]byte(`[]`))
		case "/v1/vaults/deleted/items":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"status":404,"message":"vault not found"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

// Synthetic: the connectVaults fixture.
func TestListVaults(t *testing.T) {
	var calls int32
	srv := connectServer(t, &calls)
	defer srv.Close()
	conn := testConn(t, srv, Options{ConnectHost: srv.URL, ConnectToken: "connect-token"})

	vaults, err := conn.ListVaults(context.Background())
	require.NoError(t, err)
	require.Len(t, vaults, 2)

	demo := vaults[0]
	assert.Equal(t, "ytrfte14kw1uex5txaore1emkz", demo.ID)
	assert.Equal(t, "Demo", demo.Name)
	assert.Equal(t, "USER_CREATED", demo.Type)
	assert.Equal(t, int64(7), demo.Items)
	assert.Equal(t, int64(72), demo.ContentVersion)
	assert.Equal(t, int64(1), demo.AttributeVersion)
	require.NotNil(t, demo.CreatedAt)
	assert.Equal(t, "2021-04-10T17:34:26Z", demo.CreatedAt.Format("2006-01-02T15:04:05Z07:00"))

	shared := vaults[1]
	assert.Equal(t, "EVERYONE", shared.Type)
	assert.Nil(t, shared.CreatedAt, "an absent timestamp stays nil, not year 1")
	assert.Nil(t, shared.UpdatedAt)
}

// Synthetic: the connectItems fixture.
func TestListItemsAndFindItem(t *testing.T) {
	var calls int32
	srv := connectServer(t, &calls)
	defer srv.Close()
	conn := testConn(t, srv, Options{ConnectHost: srv.URL, ConnectToken: "connect-token"})
	ctx := context.Background()

	items, err := conn.ListItems(ctx, "ftz4pm2xxwmwrsd7rjqn7grzfz")
	require.NoError(t, err)
	require.Len(t, items, 2)

	login := items[0]
	assert.Equal(t, "Secrets Automation Item", login.Title)
	assert.Equal(t, "LOGIN", login.Category)
	assert.Equal(t, "ftz4pm2xxwmwrsd7rjqn7grzfz", login.Vault.ID)
	assert.Equal(t, []string{"connect", "🐧"}, login.Tags)
	assert.Equal(t, "https://example.com", login.URLs[0].Href)
	assert.Equal(t, "", login.State, "Connect omits the state of an active item")
	assert.Equal(t, "4HCGRGYCTRQFBMGVEGTABYDU2V", login.LastEditedBy)
	assert.False(t, login.Favorite)
	require.NotNil(t, login.CreatedAt)
	assert.Equal(t, 989445270, login.CreatedAt.Nanosecond())

	assert.Equal(t, "ARCHIVED", items[1].State)
	assert.True(t, items[1].Favorite)

	found, err := conn.FindItem(ctx, "6xnq7a3e4bxqzvgx3vpnhm6ugi")
	require.NoError(t, err)
	require.NotNil(t, found)
	assert.Equal(t, "Old server", found.Title)

	v, err := conn.VaultByID(ctx, "ftz4pm2xxwmwrsd7rjqn7grzfz")
	require.NoError(t, err)
	require.NotNil(t, v)
	assert.Equal(t, "ftz4pm2xxwmwrsd7rjqn7grzfz", v.ID)
	v, err = conn.VaultByID(ctx, "doesnotexist")
	require.NoError(t, err)
	assert.Nil(t, v)

	missing, err := conn.FindItem(ctx, "doesnotexist")
	require.NoError(t, err)
	assert.Nil(t, missing)

	// Each vault's item list is read once, however many lookups follow.
	assert.Equal(t, int32(2), atomic.LoadInt32(&calls))
}

// Synthetic: a Connect server that rejects the token.
func TestConnectRefusal(t *testing.T) {
	var calls int32
	srv := connectServer(t, &calls)
	defer srv.Close()
	conn := testConn(t, srv, Options{ConnectHost: srv.URL, ConnectToken: "wrong"})
	_, err := conn.ListVaults(context.Background())
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err))
}

// Synthetic: a connection without Connect credentials.
func TestConnectNotConfigured(t *testing.T) {
	srv := serveStatus(200, `{}`, nil)
	defer srv.Close()
	conn := testConn(t, srv, Options{ScimURL: srv.URL, ScimToken: "t"})
	_, err := conn.ListVaults(context.Background())
	var nc *ErrNotConfigured
	assert.True(t, errors.As(err, &nc))
	_, err = conn.ListItems(context.Background(), "x")
	assert.True(t, errors.As(err, &nc))
}

// Synthetic: Connect answers 404 for the items of a vault that no longer
// exists; no target showed this.
func TestListItemsVaultGone(t *testing.T) {
	var calls int32
	srv := connectServer(t, &calls)
	defer srv.Close()
	conn := testConn(t, srv, Options{ConnectHost: srv.URL, ConnectToken: "connect-token"})
	_, err := conn.ListItems(context.Background(), "deleted")
	assert.ErrorIs(t, err, llx.ErrNotFound)
}
