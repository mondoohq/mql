// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: from https://api.aiven.io/doc/#tag/Organizations/operation/UserOrganizationsList
// and https://api.aiven.io/doc/#tag/Users/operation/UserInfo
const meBody = `{"user":{"user_id":"u1","user":"alice@example.com","real_name":"Alice","state":"active"}}`

func detect(t *testing.T, meStatus, orgStatus int, orgBody string) (*Identity, error) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/organizations":
			w.WriteHeader(orgStatus)
			_, _ = w.Write([]byte(orgBody))
		case "/v1/me":
			w.WriteHeader(meStatus)
			if meStatus == http.StatusOK {
				_, _ = w.Write([]byte(meBody))
			} else {
				_, _ = w.Write([]byte(`{"message":"Invalid token","errors":[]}`))
			}
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	client, err := NewClient("tok", srv.URL, srv.Client())
	require.NoError(t, err)
	return DetectIdentity(context.Background(), client)
}

const userPlatformID = "//platformid.api.mondoo.app/runtime/aiven/user/u1"

// Synthetic: a user in one organization; no live account showed this.
func TestIdentitySingleOrganization(t *testing.T) {
	id, err := detect(t, 200, 200, `{"organizations":[{"organization_id":"org1","organization_name":"Acme"}]}`)
	require.NoError(t, err)
	assert.Equal(t, "Aiven organization Acme", id.Name)
	assert.Equal(t, userPlatformID, id.PlatformID, "the platform ID is the user's, not the organization's")
}

// Synthetic: the same user before and after joining a second organization,
// and with a token that may not list organizations; no live account showed
// this.
func TestIdentityPlatformIDIsStable(t *testing.T) {
	one, err := detect(t, 200, 200, `{"organizations":[{"organization_id":"org1","organization_name":"Acme"}]}`)
	require.NoError(t, err)
	two, err := detect(t, 200, 200, `{"organizations":[{"organization_id":"org1"},{"organization_id":"org2"}]}`)
	require.NoError(t, err)
	refused, err := detect(t, 200, 403, `{"message":"Forbidden","errors":[]}`)
	require.NoError(t, err)

	assert.Equal(t, one.PlatformID, two.PlatformID, "joining an organization does not change the asset")
	assert.Equal(t, one.PlatformID, refused.PlatformID)
	assert.Equal(t, "Aiven (alice@example.com)", two.Name)
	assert.Equal(t, "Aiven (alice@example.com)", refused.Name)
}

// Synthetic: a 401 for an invalid token; no live account showed this.
func TestIdentityRejectsBadToken(t *testing.T) {
	_, err := detect(t, 401, 200, `{"organizations":[]}`)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err))
}
