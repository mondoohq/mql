// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestNormalizeBaseURL(t *testing.T) {
	cases := map[string]string{
		"https://sentry.io":                  "https://sentry.io",
		"de.sentry.io":                       "https://de.sentry.io",
		"https://sentry.example.com/":        "https://sentry.example.com",
		"https://sentry.example.com/api/0/":  "https://sentry.example.com",
		"http://localhost:9000/sentry/api/0": "http://localhost:9000/sentry",
		" https://us.sentry.io?x=1#y ":       "https://us.sentry.io",
	}
	for in, want := range cases {
		got, err := NormalizeBaseURL(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}

	for _, bad := range []string{"", "ftp://sentry.io", "https://user:pass@sentry.io", "https://"} {
		_, err := NormalizeBaseURL(bad)
		assert.Error(t, err, bad)
	}
}

func TestNewSentryConnection(t *testing.T) {
	t.Setenv(EnvAuthToken, "")
	t.Setenv(EnvOrganization, "")
	t.Setenv(EnvURL, "")

	conf := &inventory.Config{
		Options:     map[string]string{OptionOrganization: "acme", OptionURL: "https://de.sentry.io/"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "tok")},
	}
	conn, err := NewSentryConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	assert.Equal(t, "https://de.sentry.io", conn.BaseURL())
	assert.Equal(t, "acme", conn.Organization())
	assert.Equal(t, "tok", conn.Client().token)

	// The URL defaults to sentry.io.
	conf.Options[OptionURL] = ""
	conn, err = NewSentryConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	assert.Equal(t, DefaultURL, conn.BaseURL())

	// An organization and a token are required.
	_, err = NewSentryConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{}, Credentials: conf.Credentials})
	assert.ErrorContains(t, err, "organization")
	_, err = NewSentryConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OptionOrganization: "acme"}})
	assert.ErrorContains(t, err, "auth token")

	// The environment fills in what the config leaves out.
	t.Setenv(EnvAuthToken, "env-tok")
	t.Setenv(EnvOrganization, "env-org")
	conn, err = NewSentryConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	assert.Equal(t, "env-org", conn.Organization())
	assert.Equal(t, "env-tok", conn.Client().token)
}

func TestSameOriginRedirects(t *testing.T) {
	req := func(raw string) *http.Request {
		u, err := url.Parse(raw)
		require.NoError(t, err)
		return &http.Request{URL: u}
	}
	via := []*http.Request{req("https://sentry.example.com/api/0/organizations/acme/")}
	assert.NoError(t, sameOriginRedirects(req("https://sentry.example.com/api/0/organizations/acme/?x"), via))
	assert.Error(t, sameOriginRedirects(req("https://other.example.com/api/0/organizations/acme/"), via))
	assert.Error(t, sameOriginRedirects(req("http://sentry.example.com/api/0/organizations/acme/"), via))
}
