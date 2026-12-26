// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadog"
	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func orgItem(publicId string) datadogV2.UserResponseIncludedItem {
	attrs := datadogV2.NewOrganizationAttributes()
	if publicId != "" {
		attrs.SetPublicId(publicId)
	}
	org := datadogV2.NewOrganization(datadogV2.ORGANIZATIONSTYPE_ORGS)
	org.SetAttributes(*attrs)
	return datadogV2.UserResponseIncludedItem{Organization: org}
}

func roleItem() datadogV2.UserResponseIncludedItem {
	return datadogV2.UserResponseIncludedItem{
		Role: datadogV2.NewRole(datadogV2.ROLESTYPE_ROLES),
	}
}

func TestOrgPublicIdFromUser(t *testing.T) {
	tests := []struct {
		name     string
		included []datadogV2.UserResponseIncludedItem
		want     string
	}{
		{
			name: "organization is the only included item",
			included: []datadogV2.UserResponseIncludedItem{
				orgItem("abc123"),
			},
			want: "abc123",
		},
		{
			// The included array is a union; roles and permissions come back
			// alongside the organization and must not stop the search.
			name: "organization follows other union arms",
			included: []datadogV2.UserResponseIncludedItem{
				roleItem(),
				{Permission: datadogV2.NewPermission(datadogV2.PERMISSIONSTYPE_PERMISSIONS)},
				orgItem("def456"),
			},
			want: "def456",
		},
		{
			name:     "no included items",
			included: nil,
			want:     "",
		},
		{
			name:     "no organization among the included items",
			included: []datadogV2.UserResponseIncludedItem{roleItem()},
			want:     "",
		},
		{
			// A present organization carrying no public ID must not be
			// mistaken for a usable identity.
			name:     "organization without a public id",
			included: []datadogV2.UserResponseIncludedItem{orgItem("")},
			want:     "",
		},
		{
			name: "organization without a public id followed by one with",
			included: []datadogV2.UserResponseIncludedItem{
				orgItem(""),
				orgItem("ghi789"),
			},
			want: "ghi789",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp := datadogV2.UserResponse{}
			if tt.included != nil {
				resp.SetIncluded(tt.included)
			}
			if got := orgPublicIdFromUser(resp); got != tt.want {
				t.Fatalf("expected %q, got %q", tt.want, got)
			}
		})
	}
}

func TestOrgPublicIdFromUser_NilAttributes(t *testing.T) {
	// Organization.Attributes is optional, so an included organization can
	// arrive with no attributes at all. The generated getters guard a nil
	// receiver, so this must return empty rather than panic.
	resp := datadogV2.UserResponse{}
	resp.SetIncluded([]datadogV2.UserResponseIncludedItem{
		{Organization: datadogV2.NewOrganization(datadogV2.ORGANIZATIONSTYPE_ORGS)},
	})

	if got := orgPublicIdFromUser(resp); got != "" {
		t.Fatalf("expected empty string, got %q", got)
	}
}

func TestUnstableOperationsAreRecognized(t *testing.T) {
	// SetUnstableOperationEnabled reports false for a name the SDK does not
	// know, and changes nothing. A typo here would leave the operation disabled,
	// so the resource would report an error on every organization instead of
	// data, with nothing in the build to say why.
	cfg := datadog.NewConfiguration()
	for _, op := range unstableOperations {
		if !cfg.SetUnstableOperationEnabled(op, true) {
			t.Errorf("%q is not an unstable operation in this SDK version", op)
			continue
		}
		if !cfg.IsUnstableOperationEnabled(op) {
			t.Errorf("%q was not enabled", op)
		}
	}
}

func passwordCred(user, secret string) *vault.Credential {
	return vault.NewPasswordCredential(user, secret)
}

func noEnv(string) string { return "" }

func envOf(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestResolveAuth(t *testing.T) {
	// Synthetic: credential shapes; the values are placeholders, not tokens a
	// Datadog org issued.
	tests := []struct {
		name    string
		conf    *inventory.Config
		env     func(string) string
		want    authConfig
		wantErr string
	}{
		{
			name: "access token alone",
			conf: &inventory.Config{Credentials: []*vault.Credential{passwordCred(CredentialAccessToken, "tok")}},
			env:  noEnv,
			want: authConfig{accessToken: "tok"},
		},
		{
			name: "access token wins over the key pair in credentials, options and env",
			conf: &inventory.Config{
				Credentials: []*vault.Credential{
					passwordCred("", "api"),
					passwordCred(CredentialAppKey, "app"),
					passwordCred(CredentialAccessToken, "tok"),
				},
				Options: map[string]string{OptionAppKey: "app-opt", OptionSite: "datadoghq.eu"},
			},
			env:  envOf(map[string]string{"DD_API_KEY": "env-api", "DD_APP_KEY": "env-app"}),
			want: authConfig{accessToken: "tok", site: "datadoghq.eu"},
		},
		{
			name: "access token from the environment alone",
			conf: &inventory.Config{},
			env:  envOf(map[string]string{EnvAccessToken: "env-tok", "DD_SITE": "datadoghq.eu"}),
			want: authConfig{accessToken: "env-tok", site: "datadoghq.eu"},
		},
		{
			name: "access token from the environment wins over key pair from the environment",
			conf: &inventory.Config{},
			env:  envOf(map[string]string{EnvAccessToken: "env-tok", "DD_API_KEY": "env-api", "DD_APP_KEY": "env-app"}),
			want: authConfig{accessToken: "env-tok"},
		},
		{
			name: "an explicit key pair wins over an access token in the environment",
			conf: &inventory.Config{Credentials: []*vault.Credential{
				passwordCred("", "api"),
				passwordCred(CredentialAppKey, "app"),
			}},
			env:  envOf(map[string]string{EnvAccessToken: "env-tok"}),
			want: authConfig{apiKey: "api", appKey: "app"},
		},
		{
			name: "an explicit API key with the application key from the environment wins over an access token in the environment",
			conf: &inventory.Config{Credentials: []*vault.Credential{passwordCred("", "api")}},
			env:  envOf(map[string]string{EnvAccessToken: "env-tok", "DD_APP_KEY": "env-app"}),
			want: authConfig{apiKey: "api", appKey: "env-app"},
		},
		{
			name: "an explicit access token wins over one in the environment",
			conf: &inventory.Config{Credentials: []*vault.Credential{passwordCred(CredentialAccessToken, "tok")}},
			env:  envOf(map[string]string{EnvAccessToken: "env-tok"}),
			want: authConfig{accessToken: "tok"},
		},
		{
			name: "key pair from credentials",
			conf: &inventory.Config{Credentials: []*vault.Credential{
				passwordCred("", "api"),
				passwordCred(CredentialAppKey, "app"),
			}},
			env:  noEnv,
			want: authConfig{apiKey: "api", appKey: "app"},
		},
		{
			name: "application key from the option of an older inventory",
			conf: &inventory.Config{
				Credentials: []*vault.Credential{passwordCred("", "api")},
				Options:     map[string]string{OptionAppKey: "app-opt"},
			},
			env:  noEnv,
			want: authConfig{apiKey: "api", appKey: "app-opt"},
		},
		{
			name: "key pair from env",
			conf: &inventory.Config{},
			env:  envOf(map[string]string{"DD_API_KEY": "env-api", "DD_APP_KEY": "env-app", "DD_SITE": "us5.datadoghq.com"}),
			want: authConfig{apiKey: "env-api", appKey: "env-app", site: "us5.datadoghq.com"},
		},
		{
			name: "an empty access token is ignored",
			conf: &inventory.Config{Credentials: []*vault.Credential{
				passwordCred(CredentialAccessToken, ""),
				passwordCred("", "api"),
				passwordCred(CredentialAppKey, "app"),
			}},
			env:  noEnv,
			want: authConfig{apiKey: "api", appKey: "app"},
		},
		{
			name: "a nil credential is ignored",
			conf: &inventory.Config{Credentials: []*vault.Credential{nil, passwordCred(CredentialAccessToken, "tok")}},
			env:  noEnv,
			want: authConfig{accessToken: "tok"},
		},
		{
			name:    "nothing at all",
			conf:    &inventory.Config{},
			env:     noEnv,
			wantErr: "access token",
		},
		{
			name:    "an API key without an application key",
			conf:    &inventory.Config{Credentials: []*vault.Credential{passwordCred("", "api")}},
			env:     noEnv,
			wantErr: "application key",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := resolveAuth(tt.conf, tt.env)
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

// redirectTransport sends every request to the test server, whatever host the
// client resolved from the Datadog site.
type redirectTransport struct{ target *url.URL }

func (rt redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme = rt.target.Scheme
	req.URL.Host = rt.target.Host
	return http.DefaultTransport.RoundTrip(req)
}

func captureAuthHeaders(t *testing.T, auth authConfig) http.Header {
	t.Helper()
	var got http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"type":"users","id":"u1"}}`))
	}))
	t.Cleanup(srv.Close)
	target, err := url.Parse(srv.URL)
	require.NoError(t, err)

	client, ctx := newAPIClient(auth, &http.Client{Transport: redirectTransport{target: target}})
	_, _, err = datadogV2.NewUsersApi(client).GetCurrentUser(ctx)
	require.NoError(t, err)
	require.NotNil(t, got, "the request never reached the test server")
	return got
}

func TestNewAPIClient_AccessTokenSendsBearerOnly(t *testing.T) {
	// Synthetic: placeholder secrets, generated per run.
	token := "ddpat_" + t.Name()
	got := captureAuthHeaders(t, authConfig{accessToken: token})

	assert.Equal(t, "Bearer "+token, got.Get("Authorization"))
	assert.Empty(t, got.Values("Dd-Api-Key"))
	assert.Empty(t, got.Values("Dd-Application-Key"))
}

func TestNewAPIClient_KeyPairSendsKeyHeaders(t *testing.T) {
	// Synthetic: placeholder secrets, generated per run.
	got := captureAuthHeaders(t, authConfig{apiKey: "api-" + t.Name(), appKey: "app-" + t.Name()})

	assert.Equal(t, "api-"+t.Name(), got.Get("Dd-Api-Key"))
	assert.Equal(t, "app-"+t.Name(), got.Get("Dd-Application-Key"))
	assert.Empty(t, got.Values("Authorization"))
}
