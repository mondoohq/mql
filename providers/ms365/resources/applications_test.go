// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/microsoft/kiota-abstractions-go/authentication"
	msgraphsdkgo "github.com/microsoftgraph/msgraph-sdk-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestKeyCredentialByKeyID(t *testing.T) {
	// Synthetic: key IDs are GUIDs; Graph writes them in lower case, and the
	// comparison must not depend on that.
	signing := &mqlMicrosoftKeyCredential{KeyId: plugin.TValue[string]{Data: "0f2c6d6e-2a6b-4b8e-9d55-8a7e4b0c1f11"}}
	encryption := &mqlMicrosoftKeyCredential{KeyId: plugin.TValue[string]{Data: "6a1d2c3b-4e5f-4a7b-8c9d-0e1f2a3b4c5d"}}
	creds := []any{signing, encryption}

	assert.Same(t, encryption, keyCredentialByKeyID(creds, "6a1d2c3b-4e5f-4a7b-8c9d-0e1f2a3b4c5d"))
	assert.Same(t, encryption, keyCredentialByKeyID(creds, "6A1D2C3B-4E5F-4A7B-8C9D-0E1F2A3B4C5D"))
	assert.Nil(t, keyCredentialByKeyID(creds, ""), "token encryption not configured")
	assert.Nil(t, keyCredentialByKeyID(creds, "11111111-1111-1111-1111-111111111111"), "no credential with that key ID")
	assert.Nil(t, keyCredentialByKeyID(nil, "6a1d2c3b-4e5f-4a7b-8c9d-0e1f2a3b4c5d"))
}

// newAuthenticationBehaviorsGraph serves GET /v1.0/applications the way Graph
// does: authenticationBehaviors is in an entry only when $select names it.
// The first page links to a second one.
func newAuthenticationBehaviorsGraph(t *testing.T) *msgraphsdkgo.GraphServiceClient {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1.0/applications" {
			http.NotFound(w, r)
			return
		}
		selected := strings.Contains(r.URL.Query().Get("$select"), "authenticationBehaviors")
		behaviors := func(v string) string {
			if !selected {
				return ""
			}
			return `, "authenticationBehaviors": ` + v
		}
		var body string
		if r.URL.Query().Get("page") == "2" {
			body = `{"value": [
			  {"id": "app-3"` + behaviors(`null`) + `}
			]}`
		} else {
			body = `{"@odata.nextLink": "` + srv.URL + `/v1.0/applications?page=2", "value": [
			  {"id": "app-1"` + behaviors(`{"blockAzureADGraphAccess": true, "removeUnverifiedEmailClaim": false, "requireClientServicePrincipal": true, "coopEnforcement": false}`) + `},
			  {"id": "app-2"` + behaviors(`{"removeUnverifiedEmailClaim": true}`) + `},
			  {"displayName": "no id"}
			]}`
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	adapter, err := msgraphsdkgo.NewGraphRequestAdapter(&authentication.AnonymousAuthenticationProvider{})
	require.NoError(t, err)
	adapter.SetBaseUrl(srv.URL + "/v1.0")
	return msgraphsdkgo.NewGraphServiceClient(adapter)
}

func TestFetchApplicationAuthenticationBehaviors(t *testing.T) {
	// Synthetic: payload shapes follow the v1.0 authenticationBehaviors
	// documentation; no tenant was read.
	got, err := fetchApplicationAuthenticationBehaviors(context.Background(), newAuthenticationBehaviorsGraph(t))
	require.NoError(t, err)
	require.Len(t, got, 3, "an entry without an id is skipped, the second page is read")

	app1 := got["app-1"]
	require.NotNil(t, app1.blockAzureADGraphAccess, "authenticationBehaviors needs $select to come back")
	assert.True(t, *app1.blockAzureADGraphAccess)
	require.NotNil(t, app1.removeUnverifiedEmailClaim)
	assert.False(t, *app1.removeUnverifiedEmailClaim)
	require.NotNil(t, app1.requireClientServicePrincipal)
	assert.True(t, *app1.requireClientServicePrincipal)
	require.NotNil(t, app1.coopEnforcement)
	assert.False(t, *app1.coopEnforcement)

	// a behavior the application leaves unset is nil, not false
	app2 := got["app-2"]
	assert.Nil(t, app2.blockAzureADGraphAccess)
	require.NotNil(t, app2.removeUnverifiedEmailClaim)
	assert.True(t, *app2.removeUnverifiedEmailClaim)
	assert.Nil(t, app2.requireClientServicePrincipal)
	assert.Nil(t, app2.coopEnforcement)

	// authenticationBehaviors null: every behavior is unset
	assert.Equal(t, applicationAuthenticationBehaviors{}, got["app-3"])
}
