// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/go-tfe"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestAddress(t *testing.T) {
	// Synthetic: hostname flag shapes.
	assert.Equal(t, "https://app.terraform.io", Address("app.terraform.io"))
	assert.Equal(t, "https://tfe.example.com", Address(" tfe.example.com/ "))
	assert.Equal(t, "https://tfe.example.com", Address("https://tfe.example.com/"))
	assert.Equal(t, "http://localhost:8080", Address("http://localhost:8080"))
}

func TestHostname(t *testing.T) {
	// Synthetic: hostname flag shapes.
	assert.Equal(t, "app.terraform.io", Hostname("app.terraform.io"))
	assert.Equal(t, "tfe.example.com", Hostname("https://tfe.example.com/"))
	assert.Equal(t, "localhost:8080", Hostname("http://localhost:8080"))
}

func TestAPIToken(t *testing.T) {
	// Synthetic: credential lists as ParseCLI builds them.
	assert.Equal(t, "", apiToken(&inventory.Config{}))
	conf := &inventory.Config{Credentials: []*vault.Credential{
		{Type: vault.CredentialType_private_key, Secret: []byte("not-a-token")},
		vault.NewPasswordCredential("", "first"),
		vault.NewPasswordCredential("", "second"),
	}}
	assert.Equal(t, "second", apiToken(conf), "the last password credential wins")
}

func TestMemoRunsOnceAndRetriesErrors(t *testing.T) {
	// Synthetic: memo semantics.
	c := NewTestConnection(nil, "app.terraform.io", "", nil)
	calls := 0
	failing := func() (any, error) { calls++; return nil, errors.New("boom") }
	_, err := c.Memo("k", failing)
	require.Error(t, err)
	_, err = c.Memo("k", failing)
	require.Error(t, err)
	assert.Equal(t, 2, calls, "a failed call is retried")

	ok := func() (any, error) { calls++; return "v", nil }
	v, err := c.Memo("k", ok)
	require.NoError(t, err)
	assert.Equal(t, "v", v)
	v, err = c.Memo("k", ok)
	require.NoError(t, err)
	assert.Equal(t, "v", v)
	assert.Equal(t, 3, calls, "a successful value is reused")
}

func TestOrganizationPlatform(t *testing.T) {
	// Synthetic: platform built from the catalog entry.
	pf := NewOrganizationPlatform("acme")
	assert.Equal(t, PlatformOrganization, pf.Name)
	assert.Equal(t, []string{"tfe"}, pf.Family)
	assert.Equal(t, "api", pf.Kind)
	assert.Equal(t, "tfe", pf.Runtime)
	assert.Equal(t, []string{"saas", "tfe", "acme"}, pf.TechnologyUrlSegments)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/tfe/hostname/app.terraform.io/organization/org-abc",
		NewOrganizationPlatformID("app.terraform.io", "org-abc"))
}

// retryServer answers /api/v2/ping and serves the organization "acme" with
// the given answers in turn, the last one repeating.
type retryAnswer struct {
	status int
	reset  string
}

func retryServer(t *testing.T, answers ...retryAnswer) (*tfe.Client, func() int) {
	t.Helper()
	var mu sync.Mutex
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v2/ping" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		mu.Lock()
		a := answers[min(calls, len(answers)-1)]
		calls++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/vnd.api+json")
		if a.reset != "" {
			w.Header().Set(headerRateLimitReset, a.reset)
		}
		if a.status != http.StatusOK {
			w.WriteHeader(a.status)
			_, _ = w.Write([]byte(`{"errors":[{"status":"error"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"data":{"id":"acme","type":"organizations","attributes":{"name":"acme"}}}`))
	}))
	t.Cleanup(srv.Close)
	client, err := NewClient(srv.URL, "test-token", srv.Client())
	require.NoError(t, err)
	return client, func() int { mu.Lock(); defer mu.Unlock(); return calls }
}

func TestClientRetriesRateLimitAfterReset(t *testing.T) {
	// Synthetic: a 429 with X-RateLimit-Reset, then success.
	client, calls := retryServer(t, retryAnswer{status: 429, reset: "0.3"}, retryAnswer{status: http.StatusOK})
	start := time.Now()
	org, err := client.Organizations.Read(context.Background(), "acme")
	require.NoError(t, err)
	assert.Equal(t, "acme", org.Name)
	assert.Equal(t, 2, calls())
	assert.GreaterOrEqual(t, time.Since(start), 300*time.Millisecond, "the wait follows X-RateLimit-Reset")
}

func TestClientRetriesServerErrors(t *testing.T) {
	// Synthetic: a 503 and a 502, then success.
	client, calls := retryServer(t, retryAnswer{status: 503}, retryAnswer{status: 502}, retryAnswer{status: http.StatusOK})
	org, err := client.Organizations.Read(context.Background(), "acme")
	require.NoError(t, err)
	assert.Equal(t, "acme", org.Name)
	assert.Equal(t, 3, calls())
}

func TestClientDoesNotRetryNotFound(t *testing.T) {
	// Synthetic: a 404 is an answer, not a transient failure.
	client, calls := retryServer(t, retryAnswer{status: 404})
	_, err := client.Organizations.Read(context.Background(), "acme")
	require.ErrorIs(t, err, tfe.ErrResourceNotFound)
	assert.Equal(t, 1, calls())
}

func TestClientSurvivesMalformedRateLimitReset(t *testing.T) {
	// Synthetic: go-tfe exits the process on a reset header that does not
	// parse; the transport drops it, so the retry uses the default wait.
	client, calls := retryServer(t, retryAnswer{status: 429, reset: "soon"}, retryAnswer{status: http.StatusOK})
	_, err := client.Organizations.Read(context.Background(), "acme")
	require.NoError(t, err)
	assert.Equal(t, 2, calls())
}

func TestClientCapsRateLimitReset(t *testing.T) {
	// Synthetic: an hour-long reset is capped, so one request cannot hang.
	client, calls := retryServer(t, retryAnswer{status: 429, reset: "3600"}, retryAnswer{status: http.StatusOK})
	start := time.Now()
	_, err := client.Organizations.Read(context.Background(), "acme")
	require.NoError(t, err)
	assert.Equal(t, 2, calls())
	assert.Less(t, time.Since(start), maxRateLimitReset+2*time.Second)
}

func TestSanitizeRateLimitReset(t *testing.T) {
	// Synthetic: header shapes.
	cases := map[string]string{
		"":     "",
		"0.25": "0.25",
		"2":    "2",
		"3600": "2",
		"+Inf": "2",
		"-1":   "",
		"NaN":  "",
		"soon": "",
	}
	for in, want := range cases {
		h := http.Header{}
		if in != "" {
			h.Set(headerRateLimitReset, in)
		}
		sanitizeRateLimitReset(h)
		assert.Equal(t, want, h.Get(headerRateLimitReset), "reset %q", in)
	}
}

func TestTerraformTokenEnvMatches(t *testing.T) {
	cases := []struct {
		name     string
		envName  string
		hostname string
		want     bool
	}{
		// Synthetic: the encodings the Terraform CLI docs and its
		// credentials.go accept; no live host showed these.
		{"default host", "TF_TOKEN_app_terraform_io", "app.terraform.io", true},
		{"hyphen as double underscore", "TF_TOKEN_my__tfe_example_com", "my-tfe.example.com", true},
		{"literal dots and hyphens", "TF_TOKEN_my-tfe.example.com", "my-tfe.example.com", true},
		{"case is ignored", "TF_TOKEN_APP_TERRAFORM_IO", "app.terraform.io", true},
		{"punycode, encoded", "TF_TOKEN_xn____caf__dma_fr", "café.fr", true},
		{"punycode, literal", "TF_TOKEN_xn--caf-dma_fr", "café.fr", true},
		{"utf-8 name", "TF_TOKEN_café_fr", "xn--caf-dma.fr", true},
		{"other host", "TF_TOKEN_tfe_example_com", "app.terraform.io", false},
		{"underscore is not a hyphen", "TF_TOKEN_my_tfe_example_com", "my-tfe.example.com", false},
		{"subdomain of the host", "TF_TOKEN_x_app_terraform_io", "app.terraform.io", false},
		{"no host", "TF_TOKEN_", "app.terraform.io", false},
		{"other prefix", "TFE_TOKEN", "app.terraform.io", false},
		{"invalid host", "TF_TOKEN_a__", "app.terraform.io", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, terraformTokenEnvMatches(tc.envName, tc.hostname))
		})
	}
}

func TestResolveToken(t *testing.T) {
	// Synthetic: environment combinations.
	env := []string{
		"TF_TOKEN_tfe_example_com=other-host",
		"TF_TOKEN_app_terraform_io=cli",
		"TFE_TOKEN=tfe",
	}
	addr := func(hostname string) *url.URL {
		u, err := url.Parse(Address(hostname))
		require.NoError(t, err)
		return u
	}

	token, source := resolveToken("flag", addr("app.terraform.io"), env)
	assert.Equal(t, "flag", token)
	assert.Equal(t, "--token", source)

	token, source = resolveToken("", addr("app.terraform.io"), env)
	assert.Equal(t, "tfe", token, "TFE_TOKEN wins over TF_TOKEN_<host>, as in the Terraform provider")
	assert.Equal(t, "TFE_TOKEN", source)

	token, source = resolveToken("", addr("app.terraform.io"), env[:2])
	assert.Equal(t, "cli", token)
	assert.Equal(t, "TF_TOKEN_app_terraform_io", source)

	token, _ = resolveToken("", addr("https://app.terraform.io/"), env[:2])
	assert.Equal(t, "cli", token, "scheme and trailing slash on the flag")

	token, _ = resolveToken("", addr("tfe.example.com"), env[:2])
	assert.Equal(t, "other-host", token)

	token, _ = resolveToken("", addr("http://tfe.example.com"), env[:2])
	assert.Equal(t, "", token, "a TF_TOKEN_ variable is never sent over http")

	token, _ = resolveToken("", addr("http://tfe.example.com"), env)
	assert.Equal(t, "tfe", token, "TFE_TOKEN is still used over http, as given")

	token, _ = resolveToken("", addr("app.terraform.io"), []string{"TFE_TOKEN=", "TF_TOKEN_app_terraform_io="})
	assert.Equal(t, "", token, "empty values are not tokens")

	token, _ = resolveToken("", addr("unknown.example.com"), env[:2])
	assert.Equal(t, "", token)
}
