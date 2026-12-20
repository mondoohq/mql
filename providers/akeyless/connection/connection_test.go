// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func clearEnv(t *testing.T) {
	t.Helper()
	for _, v := range []string{AKEYLESS_ACCESS_ID_VAR, AKEYLESS_ACCESS_KEY_VAR, AKEYLESS_TOKEN_VAR, AKEYLESS_GATEWAY_URL_VAR} {
		t.Setenv(v, "")
	}
}

func TestResolveCredentials(t *testing.T) {
	clearEnv(t)

	// Synthetic: nothing configured is an error that names every option.
	_, err := resolveCredentials(&inventory.Config{Options: map[string]string{}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--access-id")

	// Synthetic: an access ID without a key is not enough.
	_, err = resolveCredentials(&inventory.Config{Options: map[string]string{OPTION_ACCESS_ID: "p-1"}})
	require.Error(t, err)

	// Synthetic: flags.
	c, err := resolveCredentials(&inventory.Config{
		Options:     map[string]string{OPTION_ACCESS_ID: "p-1"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "k")},
	})
	require.NoError(t, err)
	assert.Equal(t, credentials{login: Login{AccessType: AccessTypeAccessKey, AccessID: "p-1", AccessKey: "k"}}, c)

	// Synthetic: a token alone is enough.
	c, err = resolveCredentials(&inventory.Config{
		Options:     map[string]string{},
		Credentials: []*vault.Credential{{Type: vault.CredentialType_bearer, Secret: []byte("t-1")}},
	})
	require.NoError(t, err)
	assert.Equal(t, "t-1", c.token)

	// Synthetic: environment variables fill what the flags leave out, and a
	// flag wins over the environment.
	t.Setenv(AKEYLESS_ACCESS_ID_VAR, "p-env")
	t.Setenv(AKEYLESS_ACCESS_KEY_VAR, "k-env")
	c, err = resolveCredentials(&inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	assert.Equal(t, credentials{login: Login{AccessType: AccessTypeAccessKey, AccessID: "p-env", AccessKey: "k-env"}}, c)
	c, err = resolveCredentials(&inventory.Config{Options: map[string]string{OPTION_ACCESS_ID: "p-flag"}})
	require.NoError(t, err)
	assert.Equal(t, "p-flag", c.login.AccessID)
}

func TestResolveCredentialsIdentityToken(t *testing.T) {
	clearEnv(t)
	opts := func(kv ...string) *inventory.Config {
		o := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			o[kv[i]] = kv[i+1]
		}
		return &inventory.Config{Options: o}
	}

	// Synthetic: jwt with an access ID and a token file.
	c, err := resolveCredentials(opts(OPTION_ACCESS_TYPE, "jwt", OPTION_ACCESS_ID, "p-1", OPTION_IDENTITY_TOKEN_FILE, "/run/oidc"))
	require.NoError(t, err)
	assert.Equal(t, credentials{login: Login{AccessType: AccessTypeJWT, AccessID: "p-1", IdentityTokenFile: "/run/oidc"}}, c)

	// Synthetic: the access type is case-insensitive.
	c, err = resolveCredentials(opts(OPTION_ACCESS_TYPE, "JWT", OPTION_ACCESS_ID, "p-1", OPTION_IDENTITY_TOKEN_FILE, "/run/oidc"))
	require.NoError(t, err)
	assert.Equal(t, AccessTypeJWT, c.login.AccessType)

	// Synthetic: jwt without a token file, or without an access ID.
	_, err = resolveCredentials(opts(OPTION_ACCESS_TYPE, "jwt", OPTION_ACCESS_ID, "p-1"))
	require.ErrorContains(t, err, "--identity-token-file")
	_, err = resolveCredentials(opts(OPTION_ACCESS_TYPE, "jwt", OPTION_IDENTITY_TOKEN_FILE, "/run/oidc"))
	require.ErrorContains(t, err, "--access-id")

	// Synthetic: k8s reads the pod's mounted token unless told otherwise,
	// and needs the auth config name.
	c, err = resolveCredentials(opts(OPTION_ACCESS_TYPE, "k8s", OPTION_ACCESS_ID, "p-1", OPTION_K8S_AUTH_CONFIG_NAME, "k8s-conf"))
	require.NoError(t, err)
	assert.Equal(t, credentials{login: Login{AccessType: AccessTypeK8s, AccessID: "p-1",
		IdentityTokenFile: DefaultK8sServiceAccountTokenFile, K8sAuthConfigName: "k8s-conf"}}, c)
	_, err = resolveCredentials(opts(OPTION_ACCESS_TYPE, "k8s", OPTION_ACCESS_ID, "p-1"))
	require.ErrorContains(t, err, "--k8s-auth-config-name")
	_, err = resolveCredentials(opts(OPTION_ACCESS_TYPE, "jwt", OPTION_ACCESS_ID, "p-1",
		OPTION_IDENTITY_TOKEN_FILE, "/run/oidc", OPTION_K8S_AUTH_CONFIG_NAME, "k8s-conf"))
	require.ErrorContains(t, err, "--access-type k8s")

	// Synthetic: identity token flags without an access type that uses them.
	_, err = resolveCredentials(opts(OPTION_ACCESS_ID, "p-1", OPTION_IDENTITY_TOKEN_FILE, "/run/oidc"))
	require.ErrorContains(t, err, "--access-type")

	// Synthetic: a cloud identity type is not supported.
	_, err = resolveCredentials(opts(OPTION_ACCESS_TYPE, "aws_iam", OPTION_ACCESS_ID, "p-1"))
	require.ErrorContains(t, err, "unsupported")

	// Synthetic: an access key or token flag next to an identity token is
	// an error.
	for _, cred := range []*vault.Credential{
		vault.NewPasswordCredential("", "k"),
		{Type: vault.CredentialType_bearer, Secret: []byte("t-1")},
	} {
		conf := opts(OPTION_ACCESS_TYPE, "jwt", OPTION_ACCESS_ID, "p-1", OPTION_IDENTITY_TOKEN_FILE, "/run/oidc")
		conf.Credentials = []*vault.Credential{cred}
		_, err = resolveCredentials(conf)
		require.ErrorContains(t, err, "cannot be combined")
	}

	// Synthetic: a key or token in the environment does not conflict, and
	// the access ID still comes from the environment.
	t.Setenv(AKEYLESS_ACCESS_ID_VAR, "p-env")
	t.Setenv(AKEYLESS_ACCESS_KEY_VAR, "k-env")
	t.Setenv(AKEYLESS_TOKEN_VAR, "t-env")
	c, err = resolveCredentials(opts(OPTION_ACCESS_TYPE, "jwt", OPTION_IDENTITY_TOKEN_FILE, "/run/oidc"))
	require.NoError(t, err)
	assert.Equal(t, credentials{login: Login{AccessType: AccessTypeJWT, AccessID: "p-env", IdentityTokenFile: "/run/oidc"}}, c)
}

func TestNewConnectionK8sNeedsGateway(t *testing.T) {
	clearEnv(t)
	// Synthetic: the Kubernetes auth method is checked by a gateway, so the
	// SaaS API address is refused before any token is sent.
	_, err := NewAkeylessConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{
		OPTION_ACCESS_TYPE: "k8s", OPTION_ACCESS_ID: "p-1", OPTION_K8S_AUTH_CONFIG_NAME: "k8s-conf",
	}})
	require.ErrorContains(t, err, "--gateway-url")
}

func TestResolveGatewayURL(t *testing.T) {
	clearEnv(t)

	u, err := resolveGatewayURL(&inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	assert.Equal(t, DefaultGatewayURL, u)

	// Synthetic: a customer gateway with a trailing slash.
	u, err = resolveGatewayURL(&inventory.Config{Options: map[string]string{OPTION_GATEWAY_URL: "https://gw.example.com:8081/"}})
	require.NoError(t, err)
	assert.Equal(t, "https://gw.example.com:8081", u)

	t.Setenv(AKEYLESS_GATEWAY_URL_VAR, "https://env.example.com")
	u, err = resolveGatewayURL(&inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	assert.Equal(t, "https://env.example.com", u)

	// Synthetic: a host without a scheme is rejected rather than misread.
	_, err = resolveGatewayURL(&inventory.Config{Options: map[string]string{OPTION_GATEWAY_URL: "gw.example.com"}})
	require.Error(t, err)
}

func TestCachedKeepsRefusalNotTransientError(t *testing.T) {
	calls := 0
	fail := func(err error) func() ([]Role, error) {
		return func() ([]Role, error) { calls++; return nil, err }
	}
	ok := func() ([]Role, error) { calls++; return []Role{{Name: "r"}}, nil }

	// Synthetic: a 503 and a transport error are asked again on the next read.
	for _, transient := range []error{
		&APIError{StatusCode: http.StatusServiceUnavailable},
		&APIError{StatusCode: http.StatusTooManyRequests},
		errors.New("dial tcp: connection refused"),
	} {
		var c cached[[]Role]
		calls = 0
		_, err := c.get(fail(transient))
		require.Error(t, err)
		got, err := c.get(ok)
		require.NoError(t, err, "%v", transient)
		assert.Len(t, got, 1)
		assert.Equal(t, 2, calls)
	}

	// Synthetic: a 403 is kept, asking again gets the same answer.
	var c cached[[]Role]
	calls = 0
	_, err := c.get(fail(&APIError{StatusCode: http.StatusForbidden}))
	require.Error(t, err)
	_, err = c.get(ok)
	require.Error(t, err)
	assert.Equal(t, 1, calls)
}
