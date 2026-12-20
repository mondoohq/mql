// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// testConn builds a connection whose configured APIs all point at srv.
func testConn(t *testing.T, srv *httptest.Server, o Options) *OnepasswordConnection {
	t.Helper()
	conf := &inventory.Config{Type: "onepassword"}
	conn, err := newConnection(1, &inventory.Asset{}, conf, o, srv.Client())
	require.NoError(t, err)
	conn.now = func() time.Time { return time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC) }
	return conn
}

// Synthetic: flags, credentials and environment variables.
func TestOptionsFromConfig(t *testing.T) {
	for _, env := range []string{ENV_CONNECT_HOST, ENV_CONNECT_TOKEN, ENV_CLIENT_ID, ENV_CLIENT_SECRET, ENV_ACCOUNT, ENV_API_URL, ENV_SCIM_URL, ENV_SCIM_TOKEN} {
		t.Setenv(env, "")
	}
	t.Setenv(ENV_SCIM_TOKEN, "env-scim-token")

	conf := &inventory.Config{
		Options: map[string]string{
			OPTION_CONNECT_HOST: "https://connect.example.com",
			OPTION_CLIENT_ID:    "client",
			OPTION_EVENTS_DAYS:  "90",
		},
		Credentials: []*vault.Credential{
			vault.NewPasswordCredential(ConnectTokenCred, "connect-secret"),
			vault.NewPasswordCredential(ClientSecretCred, "client-secret"),
		},
	}
	o := OptionsFromConfig(conf)
	assert.Equal(t, "https://connect.example.com", o.ConnectHost)
	assert.Equal(t, "connect-secret", o.ConnectToken)
	assert.Equal(t, "client", o.ClientID)
	assert.Equal(t, "client-secret", o.ClientSecret)
	assert.Equal(t, DefaultAPIURL, o.APIURL)
	assert.Equal(t, "env-scim-token", o.ScimToken, "environment fills what the flags leave empty")
	assert.Equal(t, 90, o.EventsDays)

	assert.Equal(t, DefaultEventsDays, OptionsFromConfig(&inventory.Config{}).EventsDays)
}

// Synthetic: windows below, inside and above the Events API retention.
func TestClampEventsDays(t *testing.T) {
	assert.Equal(t, 1, ClampEventsDays(0))
	assert.Equal(t, 1, ClampEventsDays(-5))
	assert.Equal(t, 45, ClampEventsDays(45))
	assert.Equal(t, MaxEventsDays, ClampEventsDays(365))
}

// Synthetic: incomplete credential pairs.
func TestNewConnectionValidation(t *testing.T) {
	conf := &inventory.Config{}
	cases := map[string]Options{
		"nothing configured":       {},
		"connect host only":        {ConnectHost: "https://c"},
		"oauth client id only":     {ClientID: "id"},
		"scim token without url":   {ScimToken: "tok"},
		"connect token only":       {ConnectToken: "tok"},
		"oauth client secret only": {ClientSecret: "s"},
	}
	for name, o := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := newConnection(1, &inventory.Asset{}, conf, o, http.DefaultClient)
			assert.Error(t, err)
		})
	}

	conn, err := newConnection(1, &inventory.Asset{}, conf, Options{ScimURL: "https://provisioning.1password.com/scim/v2/", ScimToken: "t", EventsDays: 500}, http.DefaultClient)
	require.NoError(t, err)
	assert.Equal(t, "provisioning.1password.com/scim/v2", conn.Identity())
	assert.Equal(t, MaxEventsDays, conn.EventsDays())
	assert.False(t, conn.HasConnect())
	assert.True(t, conn.HasScim())
	assert.False(t, conn.HasEvents())
}

// Synthetic: connections with and without an account ID.
func TestIdentityPrefersAccountID(t *testing.T) {
	conn, err := newConnection(1, &inventory.Asset{}, &inventory.Config{}, Options{
		ConnectHost: "https://connect.example.com", ConnectToken: "t",
		ClientID: "id", ClientSecret: "s", AccountID: "WX52YXL2MVEPBK43P3R4XMWKXI", APIURL: DefaultAPIURL,
	}, http.DefaultClient)
	require.NoError(t, err)
	assert.Equal(t, "WX52YXL2MVEPBK43P3R4XMWKXI", conn.Identity())

	conn, err = newConnection(1, &inventory.Asset{}, &inventory.Config{}, Options{ConnectHost: "http://localhost:8080", ConnectToken: "t"}, http.DefaultClient)
	require.NoError(t, err)
	assert.Equal(t, "localhost:8080", conn.Identity())
}

// Synthetic: a read that fails transiently, then permanently; no target
// showed this.
func TestLazyKeepsOnlyPermanentFailures(t *testing.T) {
	var l lazy[int]
	calls := 0
	transient := func() (int, error) {
		calls++
		return 0, llx.Unavailable(errors.New("503"))
	}
	_, err := l.get(transient)
	require.Error(t, err)
	_, err = l.get(transient)
	require.Error(t, err)
	assert.Equal(t, 2, calls, "a transient failure is asked again")

	forbidden := func() (int, error) {
		calls++
		return 0, llx.Forbidden(errors.New("403"))
	}
	_, err = l.get(forbidden)
	assert.ErrorIs(t, err, llx.ErrForbidden)
	_, err = l.get(forbidden)
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.Equal(t, 3, calls, "a refusal is kept")

	var ok lazy[int]
	v, err := ok.get(func() (int, error) { return 42, nil })
	require.NoError(t, err)
	v2, _ := ok.get(func() (int, error) { return 0, errors.New("not called") })
	assert.Equal(t, 42, v)
	assert.Equal(t, 42, v2)
}

// Synthetic: the production HTTP client.
func TestNewConnectionHasTimeout(t *testing.T) {
	for _, env := range []string{ENV_CONNECT_HOST, ENV_CONNECT_TOKEN, ENV_CLIENT_ID, ENV_CLIENT_SECRET} {
		t.Setenv(env, "")
	}
	conn, err := NewOnepasswordConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OPTION_SCIM_URL: "https://scim.example.com"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential(ScimTokenCred, "t")}})
	require.NoError(t, err)
	assert.Equal(t, httpTimeout, conn.scim.httpClient.Timeout)
}
