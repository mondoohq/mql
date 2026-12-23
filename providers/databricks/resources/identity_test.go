// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/databricks/databricks-sdk-go/service/iam"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/databricks/connection"
	"go.mondoo.com/mql/utils/syncx"
)

const (
	testUsersPath             = "/api/2.0/preview/scim/v2/Users"
	testServicePrincipalsPath = "/api/2.0/preview/scim/v2/ServicePrincipals"
	testApplicationID         = "11111111-2222-3333-4444-aaaaaaaaaaaa"
)

// workspaceTestRuntime returns a runtime connected to a workspace served by
// mux.
func workspaceTestRuntime(t *testing.T, mux *http.ServeMux) *plugin.Runtime {
	t.Helper()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Options: map[string]string{
			connection.OptionPlane:       connection.PlaneWorkspace,
			connection.OptionHost:        srv.URL,
			connection.OptionWorkspaceID: "42",
			connection.OptionAuthType:    "pat",
		},
		Credentials: []*vault.Credential{{
			Type:   vault.CredentialType_password,
			User:   connection.CredentialToken,
			Secret: []byte("placeholder-token"),
		}},
	}
	conn, err := connection.NewDatabricksConnection(1, &inventory.Asset{Connections: []*inventory.Config{conf}}, conf)
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// scimPage serves body as the first page of a SCIM listing and an empty page
// after it, which is how the SDK learns that the listing ended.
func scimPage(calls *int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("startIndex") != "1" {
			_, _ = w.Write([]byte(`{"Resources":[]}`))
			return
		}
		*calls++
		_, _ = w.Write([]byte(body))
	}
}

func TestPrincipalKindOfName(t *testing.T) {
	// Synthetic: the two forms the API documents, plus the empty string and
	// near misses of a UUID.
	assert.Equal(t, principalKindUser, principalKindOfName("ada@example.com"))
	assert.Equal(t, principalKindServicePrincipal, principalKindOfName(testApplicationID))
	assert.Equal(t, principalKindServicePrincipal, principalKindOfName("11111111-2222-3333-4444-AAAAAAAAAAAA"))
	assert.Equal(t, principalKindUser, principalKindOfName(testApplicationID+"@example.com"))
	assert.Equal(t, "", principalKindOfName(""))
}

func TestIndexesSkipUnnamedIdentities(t *testing.T) {
	// Synthetic: an identity with no name must not answer for an empty string.
	assert.NotContains(t, usersByName([]iam.User{{Id: "1"}}), "")
	assert.NotContains(t, servicePrincipalsByApplicationID([]iam.ServicePrincipal{{Id: "1"}}), "")
}

func TestWorkspaceIdentityResolution(t *testing.T) {
	// Synthetic: a fake SCIM API; no live workspace was read.
	var userCalls, spCalls int
	mux := http.NewServeMux()
	mux.HandleFunc(testUsersPath, scimPage(&userCalls,
		`{"startIndex":1,"Resources":[{"id":"7","userName":"Ada@example.com","active":true}]}`))
	mux.HandleFunc(testServicePrincipalsPath, scimPage(&spCalls,
		`{"startIndex":1,"Resources":[{"id":"8","applicationId":"`+testApplicationID+`","displayName":"etl"}]}`))
	runtime := workspaceTestRuntime(t, mux)

	job := &mqlDatabricksJob{MqlRuntime: runtime}
	job.CreatorUserName.Data = "ada@EXAMPLE.com"
	user, err := job.createdByUser()
	require.NoError(t, err)
	require.NotNil(t, user, "user names match without regard to case")
	assert.Equal(t, "7", user.Id.Data)

	sp, err := job.createdByServicePrincipal()
	require.NoError(t, err)
	assert.Nil(t, sp)
	assert.True(t, job.CreatedByServicePrincipal.IsNull())
	assert.Zero(t, spCalls, "a user name needs no service principal listing")

	pipeline := &mqlDatabricksPipeline{MqlRuntime: runtime}
	pipeline.RunAs.Data = testApplicationID
	sp, err = pipeline.runAsServicePrincipal()
	require.NoError(t, err)
	require.NotNil(t, sp)
	assert.Equal(t, "etl", sp.DisplayName.Data)
	user, err = pipeline.runAsUser()
	require.NoError(t, err)
	assert.Nil(t, user)
	assert.True(t, pipeline.RunAsUser.IsNull())

	// A creator who has left the workspace.
	pipeline.CreatorUserName.Data = "gone@example.com"
	user, err = pipeline.createdByUser()
	require.NoError(t, err)
	assert.Nil(t, user)
	assert.True(t, pipeline.CreatedByUser.IsNull())

	assert.Equal(t, 1, userCalls, "users are listed once per scan")
	assert.Equal(t, 1, spCalls, "service principals are listed once per scan")
}

func TestWorkspaceIdentityRefused(t *testing.T) {
	// Synthetic: a refused listing must not read as "no such user".
	refuse := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error_code":"PERMISSION_DENIED","message":"admins only"}`))
	}
	mux := http.NewServeMux()
	mux.HandleFunc(testUsersPath, refuse)
	mux.HandleFunc(testServicePrincipalsPath, refuse)
	runtime := workspaceTestRuntime(t, mux)

	app := &mqlDatabricksApp{MqlRuntime: runtime}
	app.Creator.Data = "ada@example.com"
	_, err := app.createdByUser()
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.False(t, app.CreatedByUser.IsNull())

	endpoint := &mqlDatabricksServingEndpoint{MqlRuntime: runtime}
	endpoint.Creator.Data = testApplicationID
	_, err = endpoint.createdByServicePrincipal()
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.False(t, endpoint.CreatedByServicePrincipal.IsNull())
}

const testGroupsPath = "/api/2.0/preview/scim/v2/Groups"

// Synthetic: a fake SCIM API; no live workspace was read.
func TestWorkspaceAdmins(t *testing.T) {
	const members = `"members":[
		{"display":"Jane","value":"1","$ref":"Users/1"},
		{"display":"etl","value":"2","$ref":"https://ws.example.com/api/2.0/scim/v2/ServicePrincipals/2"},
		{"display":"platform","value":"3","$ref":"Groups/3"},
		{"value":"4"}]`

	check := func(t *testing.T, admins []any) {
		t.Helper()
		require.Len(t, admins, 4)
		want := []struct{ name, kind string }{
			{"Jane", principalKindUser},
			{"etl", principalKindServicePrincipal},
			{"platform", principalKindGroup},
		}
		for i, w := range want {
			a := admins[i].(*mqlDatabricksWorkspaceAdmin)
			assert.Equal(t, w.name, a.DisplayName.Data)
			assert.Equal(t, w.kind, a.PrincipalType.Data)
		}
		bare := admins[3].(*mqlDatabricksWorkspaceAdmin)
		assert.Equal(t, "4", bare.Id.Data)
		assert.True(t, bare.DisplayName.IsNull())
		assert.True(t, bare.PrincipalType.IsNull())
	}

	t.Run("members in the listing", func(t *testing.T) {
		var calls int
		mux := http.NewServeMux()
		mux.HandleFunc(testGroupsPath, scimPage(&calls,
			`{"startIndex":1,"Resources":[{"id":"5","displayName":"admins-emea","members":[{"value":"9"}]},{"id":"7","displayName":"admins",`+members+`}]}`))
		admins, err := (&mqlDatabricks{MqlRuntime: workspaceTestRuntime(t, mux)}).workspaceAdmins()
		require.NoError(t, err)
		check(t, admins)
	})

	t.Run("listing leaves the members out", func(t *testing.T) {
		var calls int
		mux := http.NewServeMux()
		mux.HandleFunc(testGroupsPath, scimPage(&calls, `{"startIndex":1,"Resources":[{"id":"7","displayName":"admins"}]}`))
		mux.HandleFunc(testGroupsPath+"/7", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"7","displayName":"admins",` + members + `}`))
		})
		admins, err := (&mqlDatabricks{MqlRuntime: workspaceTestRuntime(t, mux)}).workspaceAdmins()
		require.NoError(t, err)
		check(t, admins)
	})

	t.Run("no admins group is an error, not an empty list", func(t *testing.T) {
		var calls int
		mux := http.NewServeMux()
		mux.HandleFunc(testGroupsPath, scimPage(&calls, `{"startIndex":1,"Resources":[]}`))
		_, err := (&mqlDatabricks{MqlRuntime: workspaceTestRuntime(t, mux)}).workspaceAdmins()
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_NOT_FOUND, llx.KindOf(err))
	})

	t.Run("refused", func(t *testing.T) {
		mux := http.NewServeMux()
		mux.HandleFunc(testGroupsPath, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error_code":"PERMISSION_DENIED","message":"no"}`))
		})
		_, err := (&mqlDatabricks{MqlRuntime: workspaceTestRuntime(t, mux)}).workspaceAdmins()
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	})
}
