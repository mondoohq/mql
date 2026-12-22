// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
)

// Measured: Portainer CE 2.45.6, 2026-12-21, read with curl after setting the
// theme and the cache of the account. GET /api/users leaves out what
// GET /api/users/1 reports.
const (
	summarizedUsers = `[{"Id":1,"Username":"admin","Role":1}]`
	adminDetails    = `{"Id":1,"Username":"admin","Role":1,"TokenIssueAt":0,"ThemeSettings":{"color":"dark"},"UseCache":true,"PortainerAuthorizations":null,"EndpointAuthorizations":null}`
)

// firstUser lists the accounts of a server that answers GET /api/users with
// list and GET /api/users/1 with detail, and counts the latter in reads.
func firstUser(t *testing.T, list string, detail http.HandlerFunc, reads *int) *mqlPortainerUser {
	t.Helper()
	r := testPortainer(t, "/users", func(w http.ResponseWriter, req *http.Request) {
		if strings.HasSuffix(req.URL.Path, "/users/1") {
			*reads++
			detail(w, req)
			return
		}
		_, _ = w.Write([]byte(list))
	})
	users, err := r.users()
	require.NoError(t, err)
	require.Len(t, users, 1)
	return users[0].(*mqlPortainerUser)
}

func TestUserDetails(t *testing.T) {
	t.Run("a list of summaries is completed per account", func(t *testing.T) {
		reads := 0
		u := firstUser(t, summarizedUsers, respond(http.StatusOK, adminDetails), &reads)
		assert.Equal(t, "admin", u.Username.Data)
		assert.Zero(t, reads, "listing accounts must not read each of them")

		assert.True(t, u.GetUseCache().Data)
		assert.Equal(t, "dark", u.GetTheme().Data)
		assert.True(t, u.GetTokenIssueAt().IsNull())
		assert.True(t, u.GetAuthorizations().IsNull())
		assert.True(t, u.GetEnvironmentAuthorizations().IsNull())
		assert.Equal(t, 1, reads)
	})

	// Synthetic: a server that lists accounts in full, as the API client's
	// model describes them; no target showed this.
	t.Run("a complete list needs no further call", func(t *testing.T) {
		reads := 0
		u := firstUser(t, `[{"Id":1,"Username":"admin","Role":1,"TokenIssueAt":1700000000,"ThemeSettings":{"color":"light"},"UseCache":false,
			"PortainerAuthorizations":{"PortainerUserList":true,"PortainerUserCreate":false},"EndpointAuthorizations":{"4":{"DockerContainerList":true}}}]`,
			http.NotFound, &reads)

		cache := u.GetUseCache()
		require.NoError(t, cache.Error)
		assert.False(t, cache.Data)
		assert.False(t, cache.IsNull())
		assert.Equal(t, "light", u.GetTheme().Data)
		assert.Equal(t, int64(1700000000), u.GetTokenIssueAt().Data.Unix())
		assert.Equal(t, []any{"PortainerUserList"}, u.GetAuthorizations().Data)
		auths := u.GetEnvironmentAuthorizations().Data
		require.Len(t, auths, 1)
		assert.Equal(t, []any{"DockerContainerList"}, auths[0].(*mqlPortainerUserEnvironmentAuthorization).Authorizations.Data)
		assert.Zero(t, reads)
	})

	t.Run("a refusal is not a default value", func(t *testing.T) {
		reads := 0
		u := firstUser(t, summarizedUsers, accessDenied, &reads)
		assert.True(t, u.GetUseCache().IsNull())
		assert.True(t, u.GetTheme().IsNull())
		assert.True(t, u.GetTokenIssueAt().IsNull())

		setFeature(t, mql.StructuredErrors)
		u = firstUser(t, summarizedUsers, accessDenied, &reads)
		for name, err := range map[string]error{
			"useCache": u.GetUseCache().Error, "theme": u.GetTheme().Error, "tokenIssueAt": u.GetTokenIssueAt().Error,
			"authorizations": u.GetAuthorizations().Error, "environmentAuthorizations": u.GetEnvironmentAuthorizations().Error,
		} {
			assert.ErrorIs(t, err, llx.ErrForbidden, name)
		}
	})
}
