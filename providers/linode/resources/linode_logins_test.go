// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

const (
	// Synthetic: the field set of
	// https://techdocs.akamai.com/linode-api/reference/get-account-logins
	// with a documentation address; no target showed this.
	loginSuccessfulRecord = `{"datetime":"2018-01-01T00:01:01","id":1234,"ip":"192.0.2.0","restricted":true,"status":"successful","username":"example_user"}`
	// Synthetic: a failed attempt over IPv6 for a user who is no longer on
	// the account; no target showed this.
	loginFailedRecord = `{"datetime":"2018-01-02T03:04:05","id":1235,"ip":"2001:db8::1","restricted":false,"status":"failed","username":"former_admin"}`
	// Synthetic: a record with every optional value unset and a status the
	// API does not document; no target showed this.
	loginBareRecord = `{"id":1236,"status":"pending"}`
)

func TestLogins(t *testing.T) {
	r, calls := testRoot(t, apiRoutes{
		"/account/logins": page(loginSuccessfulRecord, loginFailedRecord, loginBareRecord),
		// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-users
		"/account/users": page(`{"username":"example_user","email":"example_user@example.com","restricted":true,"tfa_enabled":false,"ssh_keys":[]}`),
	})
	list := r.GetLogins()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 3)

	ok := list.Data[0].(*mqlLinodeLogin)
	assert.Equal(t, int64(1234), ok.Id.Data)
	assert.Equal(t, "example_user", ok.Username.Data)
	assert.Equal(t, "192.0.2.0", ok.Ip.Data)
	assert.Equal(t, time.Date(2018, 1, 1, 0, 1, 1, 0, time.UTC), ok.CreatedAt.Data.UTC())
	assert.False(t, ok.Successful.IsNull())
	assert.True(t, ok.Successful.Data)
	assert.True(t, ok.Restricted.Data)
	user := ok.GetUser()
	require.NoError(t, user.Error)
	require.NotNil(t, user.Data)
	assert.Equal(t, "example_user@example.com", user.Data.Email.Data)

	failed := list.Data[1].(*mqlLinodeLogin)
	assert.Equal(t, int64(1235), failed.Id.Data)
	assert.Equal(t, "2001:db8::1", failed.Ip.Data)
	assert.False(t, failed.Successful.IsNull(), "a failed login is false, not null")
	assert.False(t, failed.Successful.Data)
	assert.False(t, failed.Restricted.Data)
	// The name of a deleted user is kept, the user is null.
	assert.Equal(t, "former_admin", failed.Username.Data)
	gone := failed.GetUser()
	require.NoError(t, gone.Error)
	assert.True(t, gone.IsNull())

	bare := list.Data[2].(*mqlLinodeLogin)
	assert.True(t, bare.Username.IsNull())
	assert.True(t, bare.Ip.IsNull())
	assert.True(t, bare.CreatedAt.IsNull(), "an absent timestamp is null, not year 1")
	assert.True(t, bare.Successful.IsNull(), "an unknown status is null, not a failed login")
	none := bare.GetUser()
	require.NoError(t, none.Error)
	assert.True(t, none.IsNull())

	assert.Equal(t, 1, calls.get("/account/logins"))
	assert.Equal(t, 1, calls.get("/account/users"), "the users are listed once for every login")
}

// Synthetic: the two statuses the API documents, an absent one and one it
// does not document; no target showed these.
func TestLoginSuccessful(t *testing.T) {
	assert.Equal(t, llx.BoolData(true), loginSuccessful("successful"))
	assert.Equal(t, llx.BoolData(false), loginSuccessful("failed"))
	assert.Equal(t, llx.NilData, loginSuccessful(""))
	assert.Equal(t, llx.NilData, loginSuccessful("Successful"))
}

// Synthetic: a token without account:read_only. The refusal is an error
// naming the scope, not an empty login history.
func TestLoginsRefused(t *testing.T) {
	r, _ := testRoot(t, apiRoutes{"/account/logins": `!403 {"errors":[{"reason":"Unauthorized"}]}`})
	list := r.GetLogins()
	require.Error(t, list.Error)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(list.Error))
	var lerr *llx.Error
	require.True(t, errors.As(list.Error, &lerr))
	assert.Equal(t, []string{"account:read_only"}, lerr.Permissions)
}
