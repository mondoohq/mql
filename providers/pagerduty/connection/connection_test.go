// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAPIEndpoint(t *testing.T) {
	for region, want := range map[string]string{
		"":     "https://api.pagerduty.com",
		"us":   "https://api.pagerduty.com",
		"EU":   "https://api.eu.pagerduty.com",
		" eu ": "https://api.eu.pagerduty.com",
	} {
		got, err := APIEndpoint(region)
		require.NoError(t, err, region)
		assert.Equal(t, want, got, region)
	}
	_, err := APIEndpoint("ap")
	assert.Error(t, err)
}

func TestSubdomainFromHTMLURL(t *testing.T) {
	// Synthetic: from the html_url values in the documented examples.
	assert.Equal(t, "subdomain", SubdomainFromHTMLURL("https://subdomain.pagerduty.com/users/PXPGF42"))
	// Synthetic: an EU account; no account showed this.
	assert.Equal(t, "acme", SubdomainFromHTMLURL("https://acme.eu.pagerduty.com/users/PXPGF42"))
	assert.Equal(t, "", SubdomainFromHTMLURL("https://api.pagerduty.com/users/PXPGF42"))
	assert.Equal(t, "", SubdomainFromHTMLURL("https://acme.example.com/users/PXPGF42"))
	assert.Equal(t, "", SubdomainFromHTMLURL(""))
	assert.Equal(t, "", SubdomainFromHTMLURL("::"))
}

func TestPlatformId(t *testing.T) {
	c := &PagerdutyConnection{tokenHash: "abcd"}
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/pagerduty/key/abcd", c.PlatformId())
	assert.Equal(t, "abcd", c.Identifier())
	c.subdomain = "acme"
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/pagerduty/account/acme", c.PlatformId())
	assert.Equal(t, "acme", c.Identifier())
}

// The account subdomain is the asset's identity. Only a refusal, which every
// scan with that key gets, may fall back to the key hash; any other failure
// fails the connection instead of reporting the account as a second asset.
func TestNewConnectionIdentity(t *testing.T) {
	connect := func(status int, body string) (*PagerdutyConnection, error) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			fmt.Fprint(w, body)
		}))
		t.Cleanup(srv.Close)
		return NewConnectionWithClient(1, &inventory.Asset{}, &inventory.Config{}, NewClient("test-token", srv.URL), RegionUS, "test-token")
	}

	// Synthetic: from the documented users example.
	conn, err := connect(http.StatusOK, `{"users":[{"id":"PXPGF42","html_url":"https://acme.pagerduty.com/users/PXPGF42"}],"more":false}`)
	require.NoError(t, err)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/pagerduty/account/acme", conn.PlatformId())

	// Synthetic: a key refused the user list; no account showed this.
	conn, err = connect(http.StatusForbidden, `{"error":{"message":"Access Denied","code":2010}}`)
	require.NoError(t, err)
	assert.Contains(t, conn.PlatformId(), "/key/")

	// Synthetic: a server error must not switch the identity to the key hash.
	_, err = connect(http.StatusServiceUnavailable, `{"error":{"message":"Service Unavailable","code":0}}`)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAVAILABLE, llx.KindOf(err))

	_, err = connect(http.StatusUnauthorized, `{"error":{"message":"Unauthorized","code":2006}}`)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err))
}
