// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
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

// Synthetic: two methods with a role of the same name.
func TestAuthRoleID(t *testing.T) {
	a := authRoleID("approle/", "ci")
	b := authRoleID("approle-prod/", "ci")
	require.NotEqual(t, a, b)
	assert.Equal(t, "vault.authMethod/approle/role/ci", a)
}
