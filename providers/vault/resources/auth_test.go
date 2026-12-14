// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/vault/connection"
)

func ptr[T any](v T) *T { return &v }

// Measured: approle role "open" of Vault 2.2.2, 2026-12-01, which has no
// secret ID networks and whose answer leaves out secret_id_bound_cidrs.
func TestAuthRoleTypeFieldsAppRole(t *testing.T) {
	rec := &connection.AuthRole{
		BindSecretID:    ptr(true),
		SecretIDTTL:     ptr(connection.Seconds(0)),
		SecretIDNumUses: ptr(int64(0)),
	}
	f := authRoleTypeFields("approle", rec)

	assert.Equal(t, []any{}, f["secretIdBoundCidrs"].Value, "left out by the server is empty, not null")
	assert.Equal(t, true, f["bindSecretId"].Value)
	assert.Equal(t, int64(0), f["secretIdTtlSeconds"].Value)
	for _, k := range []string{"boundServiceAccountNames", "roleType", "boundAudiences", "boundClaims", "userClaim"} {
		assert.Equal(t, llx.NilData, f[k], "%s belongs to another method type", k)
	}
}

// Synthetic: a server that leaves out bind_secret_id keeps its default.
func TestAuthRoleTypeFieldsAppRoleDefaults(t *testing.T) {
	f := authRoleTypeFields("approle", &connection.AuthRole{})
	assert.Equal(t, true, f["bindSecretId"].Value)
}

// Measured: kubernetes role "app" and jwt role "gh" of Vault 2.2.2,
// 2026-12-01.
func TestAuthRoleTypeFieldsKubernetesAndJWT(t *testing.T) {
	k8s := authRoleTypeFields("kubernetes", &connection.AuthRole{
		BoundServiceAccountNames:      ptr([]string{"app"}),
		BoundServiceAccountNamespaces: ptr([]string{"default"}),
	})
	assert.Equal(t, []any{"app"}, k8s["boundServiceAccountNames"].Value)
	assert.Equal(t, llx.NilData, k8s["bindSecretId"])
	assert.Equal(t, llx.NilData, k8s["roleType"])

	jwt := authRoleTypeFields("jwt", &connection.AuthRole{
		RoleType:       ptr("jwt"),
		BoundAudiences: ptr([]string{"vault"}),
		BoundSubject:   ptr(""),
		BoundClaims:    map[string]any{"repository": "org/repo"},
		UserClaim:      ptr("sub"),
	})
	assert.Equal(t, "jwt", jwt["roleType"].Value)
	assert.Equal(t, map[string]any{"repository": "org/repo"}, jwt["boundClaims"].Value)
	assert.Equal(t, []any{}, jwt["allowedRedirectUris"].Value, "sent as null by the server")
	assert.Equal(t, llx.NilData, jwt["boundServiceAccountNames"])
}

// Synthetic: an oidc method shares the fields of jwt, and a jwt role without
// bound claims has an empty dict, not a null one.
func TestAuthRoleTypeFieldsOIDC(t *testing.T) {
	f := authRoleTypeFields("oidc", &connection.AuthRole{RoleType: ptr("oidc")})
	assert.Equal(t, "oidc", f["roleType"].Value)
	assert.Equal(t, map[string]any{}, f["boundClaims"].Value)

	other := authRoleTypeFields("userpass", &connection.AuthRole{RoleType: ptr("jwt")})
	assert.Equal(t, llx.NilData, other["roleType"], "the method type decides, not the record")
}

// Measured: token roles "deploy" and "ci" of Vault 2.2.2, 2026-12-02.
func TestAuthRoleTypeFieldsToken(t *testing.T) {
	deploy := authRoleTypeFields("token", &connection.AuthRole{
		AllowedPolicies:        ptr([]string{}),
		AllowedPoliciesGlob:    ptr([]string{"app-*"}),
		DisallowedPolicies:     ptr([]string{"root"}),
		DisallowedPoliciesGlob: ptr([]string{"admin-*"}),
		AllowedEntityAliases:   ptr([]string{"svc-*"}),
		Orphan:                 ptr(false),
		Renewable:              ptr(false),
	})
	assert.Equal(t, []any{"app-*"}, deploy["allowedPoliciesGlob"].Value)
	assert.Equal(t, []any{"root"}, deploy["disallowedPolicies"].Value)
	assert.Equal(t, []any{"admin-*"}, deploy["disallowedPoliciesGlob"].Value)
	assert.Equal(t, []any{"svc-*"}, deploy["allowedEntityAliases"].Value)
	assert.Equal(t, false, deploy["orphan"].Value)
	assert.Equal(t, false, deploy["renewable"].Value)
	assert.Equal(t, llx.NilData, deploy["bindSecretId"])
	assert.Equal(t, llx.NilData, deploy["roleType"])

	ci := authRoleTypeFields("token", &connection.AuthRole{
		AllowedPolicies: ptr([]string{"default"}),
		Orphan:          ptr(true),
		Renewable:       ptr(true),
	})
	assert.Equal(t, []any{}, ci["allowedEntityAliases"].Value, "sent as null, read as empty")
	assert.Equal(t, true, ci["orphan"].Value)
}

// Synthetic: a server that leaves out renewable keeps its default, and the
// token fields are null on the roles of other methods.
func TestAuthRoleTypeFieldsTokenDefaults(t *testing.T) {
	f := authRoleTypeFields("token", &connection.AuthRole{})
	assert.Equal(t, true, f["renewable"].Value)
	assert.Equal(t, false, f["orphan"].Value)

	other := authRoleTypeFields("approle", &connection.AuthRole{Orphan: ptr(true)})
	for _, k := range []string{"allowedPolicies", "allowedPoliciesGlob", "disallowedPolicies", "disallowedPoliciesGlob", "allowedEntityAliases", "orphan", "renewable"} {
		assert.Equal(t, llx.NilData, other[k], "%s belongs to the token method", k)
	}
}

// Synthetic: two methods with a role of the same name.
func TestAuthRoleID(t *testing.T) {
	a := authRoleID("approle/", "ci")
	b := authRoleID("approle-prod/", "ci")
	require.NotEqual(t, a, b)
	assert.Equal(t, "vault.authMethod/approle/role/ci", a)
}

// Measured: cert roles web and pq of Vault 2.2.2, 2026-12-09. pq has no
// allowed common names, which the server sends as null.
func TestAuthRoleTypeFieldsCert(t *testing.T) {
	web := authRoleTypeFields("cert", &connection.AuthRole{
		AllowedCommonNames: ptr([]string{"a.example.com", "b.example.com"}),
		OCSPEnabled:        ptr(true),
	})
	assert.Equal(t, []any{"a.example.com", "b.example.com"}, web["allowedCommonNames"].Value)
	assert.Equal(t, true, web["ocspEnabled"].Value)
	assert.Equal(t, llx.NilData, web["roleType"])
	assert.Equal(t, llx.NilData, web["bindSecretId"])

	pq := authRoleTypeFields("cert", &connection.AuthRole{OCSPEnabled: ptr(false)})
	assert.Equal(t, []any{}, pq["allowedCommonNames"].Value, "null from the server is empty, not null")
	assert.Equal(t, false, pq["ocspEnabled"].Value)

	approle := authRoleTypeFields("approle", &connection.AuthRole{})
	assert.Equal(t, llx.NilData, approle["allowedCommonNames"])
	assert.Equal(t, llx.NilData, approle["ocspEnabled"])
}

// authMethodWithConfig is an auth method of methodType on a server that
// answers its config with status and body, and counts those requests.
func authMethodWithConfig(t *testing.T, methodType string, status int, body string) (*mqlVaultAuthMethod, *atomic.Int32) {
	t.Helper()
	var configReads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/sys/health":
			_, _ = w.Write([]byte(`{"initialized":true,"sealed":false,"version":"2.2.2"}`))
		case "/v1/auth/token/lookup-self":
			_, _ = w.Write([]byte(`{"data":{"display_name":"root"}}`))
		case "/v1/auth/" + methodType + "/config":
			configReads.Add(1)
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		default:
			t.Errorf("unexpected request %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	conf := &inventory.Config{
		Options:     map[string]string{connection.OptionAddress: srv.URL},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "t")},
	}
	conn, err := connection.NewVaultConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	return &mqlVaultAuthMethod{
		MqlRuntime: &plugin.Runtime{Connection: conn},
		Path:       plugin.TValue[string]{Data: methodType + "/", State: plugin.StateIsSet},
		Type:       plugin.TValue[string]{Data: methodType, State: plugin.StateIsSet},
	}, &configReads
}

// Measured: Vault 2.2.2 in dev mode, 2026-12-09. A jwt or oidc method that was
// enabled but never configured answers 404 with {"errors":[]} for its config;
// every jwt field is null, from one request.
func TestAuthMethodJWTNotConfigured(t *testing.T) {
	for _, methodType := range []string{"jwt", "oidc"} {
		t.Run(methodType, func(t *testing.T) {
			m, reads := authMethodWithConfig(t, methodType, http.StatusNotFound, `{"errors":[]}`)
			null := plugin.StateIsSet | plugin.StateIsNull

			_, err := m.jwtBoundIssuer()
			require.NoError(t, err)
			assert.Equal(t, null, m.JwtBoundIssuer.State)
			_, err = m.jwtJwksUrl()
			require.NoError(t, err)
			assert.Equal(t, null, m.JwtJwksUrl.State)
			_, err = m.jwtOidcDiscoveryUrl()
			require.NoError(t, err)
			assert.Equal(t, null, m.JwtOidcDiscoveryUrl.State)
			_, err = m.jwtValidationPublicKeys()
			require.NoError(t, err)
			assert.Equal(t, null, m.JwtValidationPublicKeys.State)
			algs, err := m.jwtSupportedAlgorithms()
			require.NoError(t, err)
			assert.Nil(t, algs)
			assert.Equal(t, null, m.JwtSupportedAlgorithms.State)
			_, err = m.jwtDefaultRole()
			require.NoError(t, err)
			assert.Equal(t, null, m.JwtDefaultRole.State)
			certs, err := m.jwtJwksCaCertificates()
			require.NoError(t, err)
			assert.Nil(t, certs)
			assert.Equal(t, null, m.JwtJwksCaCertificates.State)
			certs, err = m.jwtOidcDiscoveryCaCertificates()
			require.NoError(t, err)
			assert.Nil(t, certs)
			assert.Equal(t, null, m.JwtOidcDiscoveryCaCertificates.State)

			assert.Equal(t, int32(1), reads.Load(), "one config read feeds every field")
		})
	}
}

// Measured: Vault 2.2.2 in dev mode, 2026-12-09. An unconfigured kubernetes
// method answers its config the same way.
func TestAuthMethodKubernetesNotConfigured(t *testing.T) {
	m, _ := authMethodWithConfig(t, "kubernetes", http.StatusNotFound, `{"errors":[]}`)
	_, err := m.kubernetesHost()
	require.NoError(t, err)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, m.KubernetesHost.State)
}

// Synthetic: a token whose policy does not cover the config gets a Forbidden
// error on every jwt field, not a null.
func TestAuthMethodJWTConfigForbidden(t *testing.T) {
	m, reads := authMethodWithConfig(t, "jwt", http.StatusForbidden, `{"errors":["1 error occurred:\n\t* permission denied\n\n"]}`)

	_, err := m.jwtBoundIssuer()
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	_, err = m.jwtDefaultRole()
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
	assert.Equal(t, int32(2), reads.Load(), "a refusal is not kept, the next field asks again")
}

// Measured: Vault 2.2.2 in dev mode, 2026-12-09, jwt method jwt_set/ with a
// JWKS URL, bound issuer and default role.
func TestAuthMethodJWTConfigured(t *testing.T) {
	m, reads := authMethodWithConfig(t, "jwt", http.StatusOK,
		`{"data":{"bound_issuer":"https://accounts.google.com","default_role":"dev","jwks_ca_pem":"","jwks_pairs":[],"jwks_url":"https://www.googleapis.com/oauth2/v3/certs","jwt_supported_algs":[],"jwt_validation_pubkeys":[],"oidc_discovery_ca_pem":"","oidc_discovery_url":""}}`)

	issuer, err := m.jwtBoundIssuer()
	require.NoError(t, err)
	assert.Equal(t, "https://accounts.google.com", issuer)
	role, err := m.jwtDefaultRole()
	require.NoError(t, err)
	assert.Equal(t, "dev", role)
	url, err := m.jwtJwksUrl()
	require.NoError(t, err)
	assert.Equal(t, "https://www.googleapis.com/oauth2/v3/certs", url)
	assert.Equal(t, int32(1), reads.Load())
}
