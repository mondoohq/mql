// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Measured: Vault 2.2.2 in dev mode, 2026-12-01.
func TestAuthRolesAppRole(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	names, err := client.AuthRoleNames(ctx, "approle/", "approle")
	require.NoError(t, err)
	assert.Equal(t, []string{"ci", "open"}, names)

	ci, err := client.AuthRole(ctx, "approle/", "approle", "ci")
	require.NoError(t, err)
	assert.Equal(t, Seconds(1200), ci.TokenTTL)
	assert.Equal(t, Seconds(3600), ci.TokenMaxTTL)
	assert.Equal(t, []string{"default"}, ci.TokenPolicies)
	assert.Equal(t, []string{"10.0.0.0/8"}, ci.TokenBoundCIDRs)
	require.NotNil(t, ci.BindSecretID)
	assert.True(t, *ci.BindSecretID)
	require.NotNil(t, ci.SecretIDTTL)
	assert.Equal(t, Seconds(3600), *ci.SecretIDTTL)
	require.NotNil(t, ci.SecretIDBoundCIDRs)
	assert.Equal(t, []string{"10.0.0.0/8"}, *ci.SecretIDBoundCIDRs)
	assert.Nil(t, ci.RoleType, "an approle role has no jwt settings")
	assert.Nil(t, ci.BoundServiceAccountNames)

	open, err := client.AuthRole(ctx, "approle/", "approle", "open")
	require.NoError(t, err)
	assert.Nil(t, open.SecretIDBoundCIDRs, "the server leaves out an empty secret_id_bound_cidrs")
	assert.Equal(t, []string{}, open.TokenBoundCIDRs)
}

// Measured: token roles of Vault 2.2.2 in dev mode, 2026-12-02. Their roles
// live at auth/token/roles, not auth/token/role.
func TestAuthRolesToken(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	names, err := client.AuthRoleNames(ctx, "token/", "token")
	require.NoError(t, err)
	assert.Equal(t, []string{"ci", "deploy", "ops"}, names)

	ci, err := client.AuthRole(ctx, "token/", "token", "ci")
	require.NoError(t, err)
	require.NotNil(t, ci.Orphan)
	assert.True(t, *ci.Orphan)
	require.NotNil(t, ci.AllowedPolicies)
	assert.Equal(t, []string{"default"}, *ci.AllowedPolicies)
	assert.Nil(t, ci.AllowedEntityAliases, "sent as null when unset")
	assert.Equal(t, "default-service", ci.TokenType)

	ops, err := client.AuthRole(ctx, "token/", "token", "ops")
	require.NoError(t, err)
	assert.Equal(t, Seconds(86400), ops.TokenPeriod, "token_period, not the legacy period that stays 0")

	deploy, err := client.AuthRole(ctx, "token/", "token", "deploy")
	require.NoError(t, err)
	assert.Equal(t, Seconds(28800), deploy.TokenExplicitMaxTTL)
	assert.Equal(t, []string{"app-*"}, *deploy.AllowedPoliciesGlob)
	assert.Equal(t, []string{"root"}, *deploy.DisallowedPolicies)
	assert.Equal(t, []string{"admin-*"}, *deploy.DisallowedPoliciesGlob)
	assert.Equal(t, []string{"svc-*"}, *deploy.AllowedEntityAliases)
	require.NotNil(t, deploy.Renewable)
	assert.False(t, *deploy.Renewable)
	assert.True(t, deploy.TokenNoDefaultPolicy)
	assert.Equal(t, []string{"10.0.0.0/8"}, deploy.TokenBoundCIDRs)
	assert.Nil(t, deploy.BindSecretID, "a token role has no approle settings")
}

// Measured: Vault 2.2.2 in dev mode, 2026-12-01.
func TestAuthRolesKubernetesAndJWT(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	app, err := client.AuthRole(ctx, "kubernetes/", "kubernetes", "app")
	require.NoError(t, err)
	require.NotNil(t, app.BoundServiceAccountNames)
	assert.Equal(t, []string{"app"}, *app.BoundServiceAccountNames)
	require.NotNil(t, app.BoundServiceAccountNamespaces)
	assert.Equal(t, []string{"default"}, *app.BoundServiceAccountNamespaces)
	assert.Equal(t, Seconds(3600), app.TokenTTL)
	assert.Nil(t, app.BindSecretID)

	names, err := client.AuthRoleNames(ctx, "jwt/", "jwt")
	require.NoError(t, err)
	assert.Equal(t, []string{"gh"}, names)

	gh, err := client.AuthRole(ctx, "jwt/", "jwt", "gh")
	require.NoError(t, err)
	require.NotNil(t, gh.RoleType)
	assert.Equal(t, "jwt", *gh.RoleType)
	require.NotNil(t, gh.BoundAudiences)
	assert.Equal(t, []string{"vault"}, *gh.BoundAudiences)
	assert.Equal(t, map[string]any{"repository": "org/repo"}, gh.BoundClaims)
	require.NotNil(t, gh.UserClaim)
	assert.Equal(t, "sub", *gh.UserClaim)
	assert.Nil(t, gh.AllowedRedirectURIs, "a jwt role sends allowed_redirect_uris as null")
	assert.Equal(t, Seconds(600), gh.TokenTTL)
}

// Measured: Vault 2.2.2 in dev mode, 2026-12-01.
func TestAuthConfig(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	k8s, err := client.AuthConfig(ctx, "kubernetes/")
	require.NoError(t, err)
	assert.Equal(t, "https://10.0.0.1:443", k8s.KubernetesHost)
	assert.True(t, k8s.DisableISSValidation)
	assert.True(t, k8s.DisableLocalCAJWT)

	jwt, err := client.AuthConfig(ctx, "jwt/")
	require.NoError(t, err)
	assert.Equal(t, "https://accounts.google.com", jwt.BoundIssuer)
	assert.Equal(t, "https://www.googleapis.com/oauth2/v3/certs", jwt.JWKSURL)
	assert.Empty(t, jwt.JWTValidationPubkeys)
	assert.Empty(t, jwt.JWTSupportedAlgs)
}

// Measured: Vault 2.2.2 in dev mode, 2026-12-09. A jwt, oidc or kubernetes
// method that was enabled but never configured answers 404 with
// {"errors":[]} for its config.
func TestAuthConfigNotConfigured(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	for _, path := range []string{"jwt_new/", "oidc/", "kubernetes_new/"} {
		c, err := client.AuthConfig(ctx, path)
		require.NoError(t, err, path)
		assert.Nil(t, c, path)
	}
}

// Measured: Vault 2.0.0, a token whose policy does not cover the path. A
// refused config is an error, not an unconfigured method.
func TestAuthConfigForbidden(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(readFixture(t, "forbidden.json"))
	}))
	defer srv.Close()
	client, err := NewClient(ClientOptions{Address: srv.URL, Token: "t"})
	require.NoError(t, err)

	c, err := client.AuthConfig(context.Background(), "jwt/")
	require.Error(t, err)
	assert.Nil(t, c)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(err))
}

// Synthetic: the path of an auth method with and without its slashes.
func TestAuthMount(t *testing.T) {
	assert.Equal(t, "auth/approle", authMount("approle/"))
	assert.Equal(t, "auth/team/k8s", authMount("/team/k8s/"))
}

// Measured: the cert method of Vault 2.2.2 in dev mode, 2026-12-09. Role web
// trusts the EC root of pki_pq/, accepts two common names and checks OCSP
// with the ML-DSA root as OCSP CA; role pq trusts the ML-DSA root only.
func TestAuthRolesCert(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	names, err := client.AuthRoleNames(ctx, "cert/", "cert")
	require.NoError(t, err)
	assert.Equal(t, []string{"pq", "web"}, names, "cert roles are listed at auth/cert/certs")

	web, err := client.AuthRole(ctx, "cert/", "cert", "web")
	require.NoError(t, err)
	require.NotNil(t, web.Certificate)
	assert.Equal(t, 1, strings.Count(*web.Certificate, "-----BEGIN CERTIFICATE-----"))
	require.NotNil(t, web.AllowedCommonNames)
	assert.Equal(t, []string{"a.example.com", "b.example.com"}, *web.AllowedCommonNames)
	require.NotNil(t, web.OCSPEnabled)
	assert.True(t, *web.OCSPEnabled)
	require.NotNil(t, web.OCSPCACertificates)
	assert.Equal(t, 1, strings.Count(*web.OCSPCACertificates, "-----BEGIN CERTIFICATE-----"))
	assert.Equal(t, Seconds(3600), web.TokenTTL)

	pq, err := client.AuthRole(ctx, "cert/", "cert", "pq")
	require.NoError(t, err)
	assert.Nil(t, pq.AllowedCommonNames, "the server sends null for unset names")
	require.NotNil(t, pq.OCSPEnabled)
	assert.False(t, *pq.OCSPEnabled)
	assert.Equal(t, "", *pq.OCSPCACertificates)
}

// Measured: Vault 2.2.2 in dev mode, 2026-12-09. kubernetes_ca/ has the
// ML-DSA root of pki_pq/ as CA, jwt_ca/ the EC root as JWKS CA, and
// jwt_pairs/ two JWKS URLs of which only the first has a CA.
func TestAuthConfigCACertificates(t *testing.T) {
	client := newFixtureClient(t)
	ctx := context.Background()

	k8s, err := client.AuthConfig(ctx, "kubernetes_ca/")
	require.NoError(t, err)
	assert.Equal(t, 1, strings.Count(k8s.KubernetesCACert, "-----BEGIN CERTIFICATE-----"))

	jwt, err := client.AuthConfig(ctx, "jwt_ca/")
	require.NoError(t, err)
	assert.Len(t, jwt.JWKSCAPEMs(), 1)
	assert.Empty(t, jwt.OIDCDiscoveryCAPEM)

	pairs, err := client.AuthConfig(ctx, "jwt_pairs/")
	require.NoError(t, err)
	assert.Empty(t, pairs.JWKSCAPEM)
	require.Len(t, pairs.JWKSPairs, 2)
	assert.Len(t, pairs.JWKSCAPEMs(), 1, "the pair without a CA is left out")

	google, err := client.AuthConfig(ctx, "jwt/")
	require.NoError(t, err)
	assert.Empty(t, google.JWKSCAPEMs())
}
