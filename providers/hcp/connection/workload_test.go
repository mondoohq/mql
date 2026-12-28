// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	hcpconf "github.com/hashicorp/hcp-sdk-go/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"golang.org/x/oauth2"
)

// Synthetic: resource name in the shape the HCP SDK tests and docs use.
const testProviderName = "iam/project/00000000-0000-0000-0000-000000000000/service-principal/ci/workload-identity-provider/github"

func randomToken(t *testing.T) string {
	t.Helper()
	b := make([]byte, 24)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte(content), 0o600))
	return p
}

// fakeHCP serves the workload identity exchange and one API path. It records
// the identity tokens it was sent and hands out a new access token each time.
type fakeHCP struct {
	t *testing.T

	mu             sync.Mutex
	exchangePaths  []string
	identityTokens []string
	issued         []string
	apiAuth        []string
	exchangeStatus int // non-zero: answer the exchange with this status
	expiresIn      int
	reject         map[string]bool // access tokens the API answers 401 to
}

func (f *fakeHCP) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if strings.HasSuffix(r.URL.Path, "/exchange-token") {
		assert.Equal(f.t, http.MethodPost, r.Method)
		assert.Equal(f.t, "application/json", r.Header.Get("Content-Type"))
		var body map[string]any
		require.NoError(f.t, json.NewDecoder(r.Body).Decode(&body))
		f.exchangePaths = append(f.exchangePaths, r.URL.Path)
		jwt, _ := body["jwt_token"].(string)
		f.identityTokens = append(f.identityTokens, jwt)
		if f.exchangeStatus != 0 {
			w.WriteHeader(f.exchangeStatus)
			_, _ = io.WriteString(w, `{"code":16,"message":"identity token rejected"}`)
			return
		}
		access := fmt.Sprintf("access-%d", len(f.issued)+1)
		f.issued = append(f.issued, access)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "expires_in": f.expiresIn})
		return
	}

	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.apiAuth = append(f.apiAuth, got)
	if f.reject[got] {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_, _ = io.WriteString(w, "{}")
}

func newFakeHCP(t *testing.T) (*fakeHCP, *httptest.Server) {
	f := &fakeHCP{t: t, expiresIn: 3600, reject: map[string]bool{}}
	srv := httptest.NewTLSServer(http.HandlerFunc(f.handler))
	t.Cleanup(srv.Close)
	return f, srv
}

// withFakeAPI points the SDK at the fake server and trusts its certificate.
func withFakeAPI(srv *httptest.Server) hcpconf.HCPConfigOption {
	tlsConf := srv.Client().Transport.(*http.Transport).TLSClientConfig
	return hcpconf.WithAPI(strings.TrimPrefix(srv.URL, "https://"), tlsConf)
}

func apiGet(t *testing.T, rt http.RoundTripper, srv *httptest.Server) (*http.Response, error) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/resource-manager/2019-12-10/organizations", nil)
	require.NoError(t, err)
	resp, err := rt.RoundTrip(req)
	if resp != nil {
		resp.Body.Close()
	}
	return resp, err
}

func TestAuthFromConf(t *testing.T) {
	secret := randomToken(t)
	token := randomToken(t)
	tests := []struct {
		name    string
		options map[string]string
		secret  string
		mode    authMode
		wantErr string
		token   string
	}{
		{"client credentials", map[string]string{OptionClientID: "id"}, secret, authClientCredentials, "", ""},
		{"nothing", map[string]string{}, "", 0, "HCP credentials required", ""},
		{"client id without secret", map[string]string{OptionClientID: "id"}, "", 0, "HCP credentials required", ""},
		{"credential file", map[string]string{OptionCredentialFile: "/tmp/cred_file.json"}, "", authCredentialFile, "", ""},
		{"workload identity", map[string]string{OptionWorkloadIdentityProvider: testProviderName, OptionIdentityTokenFile: "/tmp/token"}, "", authWorkloadIdentity, "", ""},
		{"client id is ignored with workload identity", map[string]string{OptionClientID: "id", OptionWorkloadIdentityProvider: testProviderName, OptionIdentityTokenFile: "/tmp/token"}, "", authWorkloadIdentity, "", ""},
		{"secret and credential file", map[string]string{OptionClientID: "id", OptionCredentialFile: "/tmp/cred_file.json"}, secret, 0, "--client-secret cannot be combined", ""},
		{"secret and token file", map[string]string{OptionClientID: "id", OptionWorkloadIdentityProvider: testProviderName, OptionIdentityTokenFile: "/tmp/token"}, secret, 0, "--client-secret cannot be combined", ""},
		{"credential file and provider", map[string]string{OptionCredentialFile: "/tmp/cred_file.json", OptionWorkloadIdentityProvider: testProviderName}, "", 0, "--credential-file cannot be combined", ""},
		{"provider without token file", map[string]string{OptionWorkloadIdentityProvider: testProviderName}, "", 0, "needs both", ""},
		{"token file without provider", map[string]string{OptionIdentityTokenFile: "/tmp/token"}, "", 0, "needs both", ""},
		{"provider id instead of resource name", map[string]string{OptionWorkloadIdentityProvider: "github", OptionIdentityTokenFile: "/tmp/token"}, "", 0, "must be a resource name", ""},
		{"access token", map[string]string{}, "", authAccessToken, "", token},
		{"client id is ignored with an access token", map[string]string{OptionClientID: "id"}, "", authAccessToken, "", token},
		{"access token and secret", map[string]string{OptionClientID: "id"}, secret, 0, "--access-token cannot be combined", token},
		{"access token and credential file", map[string]string{OptionCredentialFile: "/tmp/cred_file.json"}, "", 0, "--access-token cannot be combined", token},
		{"access token and workload identity", map[string]string{OptionWorkloadIdentityProvider: testProviderName, OptionIdentityTokenFile: "/tmp/token"}, "", 0, "--access-token cannot be combined", token},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := authFromConf(tt.options, tt.secret, tt.token)
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.mode, s.mode)
		})
	}
}

func TestWorkloadExchangeRequestAndTokenFileReread(t *testing.T) {
	fake, srv := newFakeHCP(t)
	dir := t.TempDir()
	first := randomToken(t)
	tokenFile := writeFile(t, dir, "token", "  "+first+"\n")

	rt, err := newTransport(authSettings{mode: authWorkloadIdentity, providerName: testProviderName, tokenFile: tokenFile}, withFakeAPI(srv))
	require.NoError(t, err)

	resp, err := apiGet(t, rt.Transport, srv)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// The exchange is a POST to the provider's own exchange-token path with
	// the trimmed identity token as jwt_token.
	require.Len(t, fake.identityTokens, 1)
	assert.Equal(t, "/2019-12-10/"+testProviderName+"/exchange-token", fake.exchangePaths[0])
	assert.Equal(t, first, fake.identityTokens[0])
	assert.Equal(t, []string{"access-1"}, fake.apiAuth)

	// The token is cached: a second call does not exchange again.
	_, err = apiGet(t, rt.Transport, srv)
	require.NoError(t, err)
	assert.Len(t, fake.identityTokens, 1)

	// The API rejects the access token; the transport exchanges again,
	// reading the rotated identity token, and retries once.
	second := randomToken(t)
	writeFile(t, dir, "token", second)
	fake.reject["access-1"] = true
	resp, err = apiGet(t, rt.Transport, srv)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, []string{first, second}, fake.identityTokens)
	assert.Equal(t, []string{"access-1", "access-1", "access-1", "access-2"}, fake.apiAuth)
}

func TestWorkloadRetryOnlyOnce(t *testing.T) {
	fake, srv := newFakeHCP(t)
	tokenFile := writeFile(t, t.TempDir(), "token", randomToken(t))
	rt, err := newTransport(authSettings{mode: authWorkloadIdentity, providerName: testProviderName, tokenFile: tokenFile}, withFakeAPI(srv))
	require.NoError(t, err)

	fake.reject["access-1"] = true
	fake.reject["access-2"] = true
	resp, err := apiGet(t, rt.Transport, srv)
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Len(t, fake.identityTokens, 2)
	assert.Equal(t, []string{"access-1", "access-2"}, fake.apiAuth)
}

func TestWorkloadCredentialFile(t *testing.T) {
	fake, srv := newFakeHCP(t)
	dir := t.TempDir()
	identity := randomToken(t)
	tokenFile := writeFile(t, dir, "token", identity)
	// Synthetic: the cred_file.json shape of the HCP SDK (auth.CredentialFile)
	// with a file token source.
	credFile := writeFile(t, dir, "cred_file.json", fmt.Sprintf(`{
  "scheme": "workload",
  "workload": {
    "provider_resource_name": %q,
    "file": {"path": %q}
  }
}`, testProviderName, tokenFile))

	s, err := authFromConf(map[string]string{OptionCredentialFile: credFile}, "", "")
	require.NoError(t, err)
	rt, err := newTransport(s, withFakeAPI(srv))
	require.NoError(t, err)

	_, err = apiGet(t, rt.Transport, srv)
	require.NoError(t, err)
	assert.Equal(t, []string{identity}, fake.identityTokens)
	assert.Equal(t, "/2019-12-10/"+testProviderName+"/exchange-token", fake.exchangePaths[0])
}

func TestAccessTokenIsSentAsIs(t *testing.T) {
	// Synthetic: a fake API; no HCP organization was used.
	fake, srv := newFakeHCP(t)
	token := randomToken(t)
	s, err := authFromConf(map[string]string{}, "", token)
	require.NoError(t, err)
	rt, err := newTransport(s, withFakeAPI(srv))
	require.NoError(t, err)

	resp, err := apiGet(t, rt.Transport, srv)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	// A rejected token cannot be renewed: the 401 reaches the caller after
	// one request, and nothing is exchanged.
	fake.reject[token] = true
	resp, err = apiGet(t, rt.Transport, srv)
	require.NoError(t, err)
	assert.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Equal(t, []string{token, token}, fake.apiAuth)
	assert.Empty(t, fake.identityTokens)
}

func TestCredentialFileInvalid(t *testing.T) {
	dir := t.TempDir()
	// Synthetic: workload scheme without a token source.
	credFile := writeFile(t, dir, "cred_file.json", fmt.Sprintf(`{"scheme":"workload","workload":{"provider_resource_name":%q}}`, testProviderName))
	_, err := newTransport(authSettings{mode: authCredentialFile, credentialFile: credFile})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "credential source")

	_, err = newTransport(authSettings{mode: authCredentialFile, credentialFile: filepath.Join(dir, "missing.json")})
	require.Error(t, err)
}

func TestWorkloadExchangeErrorKinds(t *testing.T) {
	tests := []struct {
		status int
		kind   llx.ErrorKind
	}{
		{http.StatusUnauthorized, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusForbidden, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusInternalServerError, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tt := range tests {
		t.Run(http.StatusText(tt.status), func(t *testing.T) {
			fake, srv := newFakeHCP(t)
			fake.exchangeStatus = tt.status
			tokenFile := writeFile(t, t.TempDir(), "token", randomToken(t))
			rt, err := newTransport(authSettings{mode: authWorkloadIdentity, providerName: testProviderName, tokenFile: tokenFile}, withFakeAPI(srv))
			require.NoError(t, err)

			_, err = apiGet(t, rt.Transport, srv)
			require.Error(t, err)
			assert.Equal(t, tt.kind, llx.KindOf(err))
			assert.Contains(t, err.Error(), "identity token rejected", "the vendor's message is kept")
			assert.Empty(t, fake.apiAuth, "no API call without a token")
		})
	}
}

func TestWorkloadMissingTokenFileIsUnclassified(t *testing.T) {
	_, srv := newFakeHCP(t)
	rt, err := newTransport(authSettings{mode: authWorkloadIdentity, providerName: testProviderName, tokenFile: filepath.Join(t.TempDir(), "absent")}, withFakeAPI(srv))
	require.NoError(t, err)
	_, err = apiGet(t, rt.Transport, srv)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
}

func TestWorkloadTokenSourceRefreshesBeforeExpiry(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	calls := 0
	src := newWorkloadTokenSource(testProviderName, func() (*oauth2.Token, error) {
		calls++
		return &oauth2.Token{AccessToken: fmt.Sprintf("access-%d", calls), Expiry: now.Add(10 * time.Minute)}, nil
	})
	src.now = func() time.Time { return now }

	tok, err := src.Token()
	require.NoError(t, err)
	assert.Equal(t, "access-1", tok.AccessToken)

	// Outside the refresh margin: cached.
	now = now.Add(7 * time.Minute)
	tok, err = src.Token()
	require.NoError(t, err)
	assert.Equal(t, "access-1", tok.AccessToken)

	// Inside the margin: exchanged again.
	now = now.Add(2 * time.Minute)
	tok, err = src.Token()
	require.NoError(t, err)
	assert.Equal(t, "access-2", tok.AccessToken)

	// Invalidating a token that was already replaced keeps the current one.
	src.invalidate("access-1")
	tok, err = src.Token()
	require.NoError(t, err)
	assert.Equal(t, "access-2", tok.AccessToken)
	assert.Equal(t, 2, calls)
}

func TestClassifyExchangeError(t *testing.T) {
	// Synthetic: messages in the format of the SDK's workload.Provider.Token.
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED,
		llx.KindOf(classifyExchangeError(testProviderName, errors.New(`exchange token status code 401: {"message":"bad token"}`))))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN,
		llx.KindOf(classifyExchangeError(testProviderName, errors.New(`exchange token status code 403: {"message":"denied"}`))))
	// A transport error mentioning 401 elsewhere must not be classified.
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED,
		llx.KindOf(classifyExchangeError(testProviderName, errors.New("invalid response from exchange token endpoint: dial tcp 10.0.0.1:401: connection refused"))))
}

func TestGeographyFrom(t *testing.T) {
	// Synthetic: option and environment combinations; the values are the
	// geographies hcp-sdk-go v0.176.0 knows.
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == EnvGeography {
				return v
			}
			return ""
		}
	}
	tests := []struct {
		name    string
		options map[string]string
		env     string
		want    string
		wantErr string
	}{
		{"default", map[string]string{}, "", "", ""},
		{"option", map[string]string{OptionGeography: "eu"}, "", "eu", ""},
		{"env", map[string]string{}, "eu", "eu", ""},
		{"option wins over env", map[string]string{OptionGeography: "us"}, "eu", "us", ""},
		{"empty option falls back to env", map[string]string{OptionGeography: " "}, "eu", "eu", ""},
		{"case and spaces", map[string]string{OptionGeography: " EU "}, "", "eu", ""},
		{"unknown option", map[string]string{OptionGeography: "ap"}, "eu", "", "--geography \"ap\" is not an HCP geography"},
		{"unknown env", map[string]string{}, "europe", "", "HCP_GEOGRAPHY \"europe\" is not an HCP geography"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := geographyFrom(tt.options, env(tt.env))
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestHcpConfigForGeography(t *testing.T) {
	// Hosts from hcp-sdk-go v0.176.0 config/geography (NewConfigUS, NewConfigEU).
	// WithGeography sets the auth, API and portal hosts from one geography
	// config, so the public API and portal hosts prove which geography was
	// applied; the auth host is not exposed and is not read here.
	tests := []struct {
		geography string
		api       string
		portal    string
	}{
		{"", "api.cloud.hashicorp.com:443", "portal.cloud.hashicorp.com"},
		{"us", "api.cloud.hashicorp.com:443", "portal.cloud.hashicorp.com"},
		{"eu", "api.cloud.eu.hashicorp.com", "portal.cloud.eu.hashicorp.com"},
	}
	for _, tt := range tests {
		t.Run("geography="+tt.geography, func(t *testing.T) {
			s := authSettings{
				mode:         authClientCredentials,
				clientID:     "id",
				clientSecret: randomToken(t),
				geography:    tt.geography,
			}
			cfg, _, err := hcpConfigFor(s)
			require.NoError(t, err)
			assert.Equal(t, tt.api, cfg.APIAddress())
			assert.Equal(t, tt.portal, cfg.PortalURL().Host)
		})
	}
}

func TestAuthFromConfReadsGeography(t *testing.T) {
	// Synthetic: the geography option travels into the auth settings, and an
	// unknown one stops the connection before any request.
	t.Setenv(EnvGeography, "")
	s, err := authFromConf(map[string]string{OptionClientID: "id", OptionGeography: "eu"}, randomToken(t), "")
	require.NoError(t, err)
	assert.Equal(t, "eu", s.geography)

	t.Setenv(EnvGeography, "eu")
	s, err = authFromConf(map[string]string{OptionClientID: "id"}, randomToken(t), "")
	require.NoError(t, err)
	assert.Equal(t, "eu", s.geography)

	_, err = authFromConf(map[string]string{OptionClientID: "id", OptionGeography: "mars"}, randomToken(t), "")
	require.Error(t, err)
}
