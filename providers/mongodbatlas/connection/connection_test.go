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
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Synthetic: an access token is sent as a bearer token to the base URL.
func TestNewMongoDBAtlasConnectionAccessToken(t *testing.T) {
	var gotAuth, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/vnd.atlas.2023-01-01+json")
		_, _ = w.Write([]byte(`{"results":[{"id":"org-1","name":"org"}],"totalCount":1}`))
	}))
	defer srv.Close()

	accessToken := "access-token"
	conf := &inventory.Config{
		Options:     map[string]string{OptionBaseURL: srv.URL},
		Credentials: []*vault.Credential{vault.NewPasswordCredential(CredentialAccessToken, accessToken)},
	}
	conn, err := NewMongoDBAtlasConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)

	orgID, err := conn.EnsureOrgID(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "org-1", orgID)
	assert.Equal(t, "Bearer "+accessToken, gotAuth)
	assert.Equal(t, "/api/atlas/v2/orgs", gotPath)
}

func TestNewMongoDBAtlasConnectionNoCredentials(t *testing.T) {
	_, err := NewMongoDBAtlasConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{}})
	assert.ErrorContains(t, err, "credentials required")
}
