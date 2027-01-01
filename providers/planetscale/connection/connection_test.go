// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Placeholder service token values. They are not credentials.
var (
	testTokenID    = "tokid"
	testTokenValue = strings.Repeat("x", 8)
	envTokenValue  = strings.Repeat("y", 8)
)

func testCredential() *vault.Credential {
	return vault.NewPasswordCredential(testTokenID, testTokenValue)
}

func orgServer(t *testing.T, body string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/organizations", r.URL.Path)
		fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestNewConnectionPicksSoleOrganization(t *testing.T) {
	t.Setenv(EnvOrganization, "")
	// Synthetic: from https://api.planetscale.com/v1/openapi-spec (list_organizations).
	u := orgServer(t, `{"current_page":1,"next_page":null,"data":[{"id":"o1","name":"acme"}]}`)
	conf := &inventory.Config{
		Options:     map[string]string{OptionBaseURL: u},
		Credentials: []*vault.Credential{testCredential()},
	}
	c, err := NewPlanetscaleConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	assert.Equal(t, "acme", c.Organization())
	assert.Equal(t, "acme", conf.Options[OptionOrganization])
	assert.Equal(t, testTokenID, c.tokenID)
	assert.Equal(t, testTokenValue, c.token)
}

func TestNewConnectionRefusesSeveralOrganizations(t *testing.T) {
	t.Setenv(EnvOrganization, "")
	// Synthetic: a token with access to two organizations.
	u := orgServer(t, `{"current_page":1,"next_page":null,"data":[{"name":"acme"},{"name":"other"}]}`)
	conf := &inventory.Config{
		Options:     map[string]string{OptionBaseURL: u},
		Credentials: []*vault.Credential{testCredential()},
	}
	_, err := NewPlanetscaleConnection(1, &inventory.Asset{}, conf)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "acme, other")
	assert.Contains(t, err.Error(), "--organization")
}

func TestNewConnectionUsesOrganizationFlagWithoutLookup(t *testing.T) {
	conf := &inventory.Config{
		// An unreachable endpoint: the organization flag must not trigger a lookup.
		Options:     map[string]string{OptionOrganization: "acme", OptionBaseURL: "http://127.0.0.1:0"},
		Credentials: []*vault.Credential{testCredential()},
	}
	c, err := NewPlanetscaleConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	assert.Equal(t, "acme", c.Organization())
}

func TestNewConnectionReadsTokenFromEnvironment(t *testing.T) {
	t.Setenv(EnvServiceTokenID, "envid")
	t.Setenv(EnvServiceToken, envTokenValue)
	conf := &inventory.Config{Options: map[string]string{OptionOrganization: "acme"}}
	c, err := NewPlanetscaleConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	assert.Equal(t, "envid", c.tokenID)
	assert.Equal(t, envTokenValue, c.token)
}

func TestNewConnectionRequiresToken(t *testing.T) {
	t.Setenv(EnvServiceTokenID, "")
	t.Setenv(EnvServiceToken, "")
	conf := &inventory.Config{Options: map[string]string{OptionOrganization: "acme"}}
	_, err := NewPlanetscaleConnection(1, &inventory.Asset{}, conf)
	assert.ErrorIs(t, err, llx.ErrUnauthenticated)
	assert.ErrorContains(t, err, EnvServiceToken)
}

// Synthetic: how the API answers the organization lookup at connect; no target
// showed these.
func TestNewConnectionClassifiesOrganizationLookup(t *testing.T) {
	t.Setenv(EnvOrganization, "")
	connect := func(url string) error {
		_, err := NewPlanetscaleConnection(1, &inventory.Asset{}, &inventory.Config{
			Options:     map[string]string{OptionBaseURL: url},
			Credentials: []*vault.Credential{testCredential()},
		})
		return err
	}
	answer := func(status int) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		t.Cleanup(srv.Close)
		return srv.URL
	}

	err := connect(answer(http.StatusUnauthorized))
	assert.ErrorIs(t, err, llx.ErrUnauthenticated)
	assert.NotContains(t, err.Error(), "--organization", "the flag does not fix a wrong token")

	err = connect(answer(http.StatusForbidden))
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.ErrorContains(t, err, "--organization")

	srv := httptest.NewServer(http.NotFoundHandler())
	srv.Close()
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(connect(srv.URL)), "nothing listens there")
}
