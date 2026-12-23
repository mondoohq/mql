// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	dropboxsdk "github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox"
	"github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox/team"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// clearAuthEnv keeps the developer's own Dropbox variables out of the tests.
func clearAuthEnv(t *testing.T) {
	t.Helper()
	for _, v := range []string{DROPBOX_TEAM_TOKEN_VAR, DROPBOX_REFRESH_TOKEN_VAR, DROPBOX_APP_KEY_VAR, DROPBOX_APP_SECRET_VAR} {
		t.Setenv(v, "")
	}
}

func TestResolveAuth(t *testing.T) {
	clearAuthEnv(t)

	tests := []struct {
		name    string
		conf    *inventory.Config
		want    authConfig
		wantErr string
	}{
		{
			// Synthetic: the access-token shape that predates refresh tokens.
			name: "access token only",
			conf: &inventory.Config{Credentials: []*vault.Credential{vault.NewPasswordCredential("", "at")}},
			want: authConfig{accessToken: "at"},
		},
		{
			// Synthetic: a confidential app's refresh grant.
			name: "refresh token with app key and secret",
			conf: &inventory.Config{
				Options: map[string]string{OPTION_APP_KEY: "key"},
				Credentials: []*vault.Credential{
					vault.NewPasswordCredential(CredentialRefreshToken, "rt"),
					vault.NewPasswordCredential(CredentialAppSecret, "secret"),
				},
			},
			want: authConfig{refreshToken: "rt", appKey: "key", appSecret: "secret"},
		},
		{
			// Synthetic: a PKCE grant carries no app secret.
			name: "refresh token with app key, no secret",
			conf: &inventory.Config{
				Options:     map[string]string{OPTION_APP_KEY: "key"},
				Credentials: []*vault.Credential{vault.NewPasswordCredential(CredentialRefreshToken, "rt")},
			},
			want: authConfig{refreshToken: "rt", appKey: "key"},
		},
		{
			// Synthetic: both kinds supplied; the refresh grant wins, the token is kept unused.
			name: "refresh token and access token",
			conf: &inventory.Config{
				Options: map[string]string{OPTION_APP_KEY: "key"},
				Credentials: []*vault.Credential{
					vault.NewPasswordCredential("", "at"),
					vault.NewPasswordCredential(CredentialRefreshToken, "rt"),
				},
			},
			want: authConfig{accessToken: "at", refreshToken: "rt", appKey: "key"},
		},
		{
			// Synthetic: the refresh call cannot name the app without its key.
			name: "refresh token without app key",
			conf: &inventory.Config{
				Credentials: []*vault.Credential{
					vault.NewPasswordCredential(CredentialRefreshToken, "rt"),
					vault.NewPasswordCredential(CredentialAppSecret, "secret"),
				},
			},
			wantErr: "--app-key",
		},
		{
			// Synthetic: an unknown tag is no access token.
			name:    "unknown credential tag",
			conf:    &inventory.Config{Credentials: []*vault.Credential{vault.NewPasswordCredential("other", "x")}},
			wantErr: "access token or refresh token is required",
		},
		{
			// Synthetic: nothing supplied.
			name:    "no credentials",
			conf:    &inventory.Config{},
			wantErr: "access token or refresh token is required",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveAuth(tc.conf)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestResolveAuthEnv(t *testing.T) {
	clearAuthEnv(t)
	// Synthetic: the refresh grant read from the environment.
	t.Setenv(DROPBOX_REFRESH_TOKEN_VAR, "rt-env")
	t.Setenv(DROPBOX_APP_KEY_VAR, "key-env")
	t.Setenv(DROPBOX_APP_SECRET_VAR, "secret-env")

	got, err := resolveAuth(&inventory.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if want := (authConfig{refreshToken: "rt-env", appKey: "key-env", appSecret: "secret-env"}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}

	// A supplied credential and option override the environment.
	got, err = resolveAuth(&inventory.Config{
		Options:     map[string]string{OPTION_APP_KEY: "key"},
		Credentials: []*vault.Credential{vault.NewPasswordCredential(CredentialRefreshToken, "rt")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := (authConfig{refreshToken: "rt", appKey: "key", appSecret: "secret-env"}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

// fakeTokenEndpoint serves the Dropbox token endpoint. Each request answers
// with the next response in line; the last one repeats.
type fakeTokenEndpoint struct {
	mu        sync.Mutex
	responses []string
	statuses  []int
	forms     []map[string]string
}

func (f *fakeTokenEndpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	form := map[string]string{}
	for k := range r.PostForm {
		form[k] = r.PostForm.Get(k)
	}
	if _, _, ok := r.BasicAuth(); ok {
		form["<basic-auth>"] = "set"
	}
	f.forms = append(f.forms, form)
	i := min(len(f.forms)-1, len(f.responses)-1)
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(f.statuses[i])
	fmt.Fprint(w, f.responses[i])
}

func (f *fakeTokenEndpoint) requests() []map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]string(nil), f.forms...)
}

func TestRefreshTokenSource(t *testing.T) {
	// Synthetic: response shape from the Dropbox refresh_token grant
	// (access_token, token_type, expires_in); no refresh_token is returned.
	// The first token expires within oauth2's 10 second early-refresh window,
	// so the second Token() call must refresh; the second token is reused.
	endpoint := &fakeTokenEndpoint{
		responses: []string{
			`{"access_token":"at-1","token_type":"bearer","expires_in":5}`,
			`{"access_token":"at-2","token_type":"bearer","expires_in":14400}`,
		},
		statuses: []int{http.StatusOK, http.StatusOK},
	}
	srv := httptest.NewServer(endpoint)
	defer srv.Close()

	ts := newRefreshTokenSource(context.Background(), srv.URL, authConfig{refreshToken: "rt", appKey: "key", appSecret: "secret"})

	want := []string{"at-1", "at-2", "at-2"}
	for i, w := range want {
		tok, err := ts.Token()
		if err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
		if tok.AccessToken != w {
			t.Fatalf("call %d: got access token %q, want %q", i, tok.AccessToken, w)
		}
	}

	reqs := endpoint.requests()
	if len(reqs) != 2 {
		t.Fatalf("want 2 token requests (first token, one refresh), got %d", len(reqs))
	}
	for i, form := range reqs {
		wantForm := map[string]string{
			"grant_type":    "refresh_token",
			"refresh_token": "rt",
			"client_id":     "key",
			"client_secret": "secret",
		}
		assertForm(t, i, form, wantForm)
	}
}

// assertForm names each wrong or missing field, and each field the request
// should not carry: a token request must not send anything beyond what it
// was asked to, a second copy of a secret included.
func assertForm(t *testing.T, i int, got, want map[string]string) {
	t.Helper()
	for k, v := range want {
		if g, ok := got[k]; !ok {
			t.Errorf("request %d: form[%q] missing, want %q", i, k, v)
		} else if g != v {
			t.Errorf("request %d: form[%q] = %q, want %q", i, k, g, v)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("request %d: unexpected form field %q", i, k)
		}
	}
}

func TestRefreshTokenSourcePKCE(t *testing.T) {
	// Synthetic: a PKCE grant refreshes with client_id only, as in the
	// "PKCE refresh token request" example of the Dropbox authorization guide.
	endpoint := &fakeTokenEndpoint{
		responses: []string{`{"access_token":"at-1","token_type":"bearer","expires_in":14400}`},
		statuses:  []int{http.StatusOK},
	}
	srv := httptest.NewServer(endpoint)
	defer srv.Close()

	ts := newRefreshTokenSource(context.Background(), srv.URL, authConfig{refreshToken: "rt", appKey: "key"})
	if _, err := ts.Token(); err != nil {
		t.Fatal(err)
	}
	reqs := endpoint.requests()
	if len(reqs) != 1 {
		t.Fatalf("want 1 request, got %d", len(reqs))
	}
	if _, ok := reqs[0]["client_secret"]; ok {
		t.Fatal("client_secret sent for a PKCE grant")
	}
	if _, ok := reqs[0]["<basic-auth>"]; ok {
		t.Fatal("basic auth sent for a PKCE grant")
	}
	if reqs[0]["client_id"] != "key" {
		t.Fatalf("got client_id %q, want key", reqs[0]["client_id"])
	}
}

func TestRefreshTokenSourceRefused(t *testing.T) {
	tests := []struct {
		name           string
		status         int
		body           string
		wantKind       error // nil means unclassified
		wantAssetScope bool
	}{
		{
			// Synthetic: error shape of a revoked refresh token, per RFC 6749 §5.2.
			name:           "revoked grant",
			status:         http.StatusBadRequest,
			body:           `{"error":"invalid_grant","error_description":"refresh token has been revoked"}`,
			wantKind:       llx.ErrUnauthenticated,
			wantAssetScope: true,
		},
		{
			// Measured: api.dropboxapi.com/oauth2/token, 2026-12-23, refresh_token
			// grant with an unknown app key and secret.
			name:           "wrong app credentials, Dropbox shape",
			status:         http.StatusBadRequest,
			body:           `{"error": "invalid_client: Invalid client_id or client_secret"}`,
			wantKind:       llx.ErrUnauthenticated,
			wantAssetScope: true,
		},
		{
			// Synthetic: wrong app key or secret, per RFC 6749 §5.2.
			name:           "wrong app credentials",
			status:         http.StatusBadRequest,
			body:           `{"error":"invalid_client","error_description":"Invalid client_id or client_secret"}`,
			wantKind:       llx.ErrUnauthenticated,
			wantAssetScope: true,
		},
		{
			// Synthetic: a 401 without an RFC 6749 error code.
			name:           "unauthorized",
			status:         http.StatusUnauthorized,
			body:           `{}`,
			wantKind:       llx.ErrUnauthenticated,
			wantAssetScope: true,
		},
		{
			// Synthetic: rate limited.
			name:     "rate limited",
			status:   http.StatusTooManyRequests,
			body:     `{}`,
			wantKind: llx.ErrTooManyRequests,
		},
		{
			// Synthetic: token endpoint outage.
			name:     "server error",
			status:   http.StatusServiceUnavailable,
			body:     `{}`,
			wantKind: llx.ErrTargetUnavailable,
		},
		{
			// Synthetic: a malformed request is not a refusal of the credentials.
			name:   "invalid request",
			status: http.StatusBadRequest,
			body:   `{"error":"invalid_request","error_description":"missing grant_type"}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			endpoint := &fakeTokenEndpoint{responses: []string{tc.body}, statuses: []int{tc.status}}
			srv := httptest.NewServer(endpoint)
			defer srv.Close()

			ts := newRefreshTokenSource(context.Background(), srv.URL, authConfig{refreshToken: "rt", appKey: "key", appSecret: "secret"})
			_, err := ts.Token()
			if err == nil {
				t.Fatal("want an error")
			}

			var lerr *llx.Error
			classified := errors.As(err, &lerr)
			if tc.wantKind == nil {
				if classified {
					t.Fatalf("want unclassified error, got kind %v", lerr.Kind)
				}
				return
			}
			if !errors.Is(err, tc.wantKind) {
				t.Fatalf("want %v, got %v", tc.wantKind, err)
			}
			if gotAsset := lerr.Scope == llx.ErrorScope_ERROR_SCOPE_ASSET; gotAsset != tc.wantAssetScope {
				t.Fatalf("asset scope: got %v, want %v", gotAsset, tc.wantAssetScope)
			}
		})
	}
}

func TestRefreshTokenSourceTransportError(t *testing.T) {
	// Synthetic: a closed listener is a transport failure, not a refusal.
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()

	ts := newRefreshTokenSource(context.Background(), url, authConfig{refreshToken: "rt", appKey: "key"})
	_, err := ts.Token()
	if err == nil {
		t.Fatal("want an error")
	}
	var lerr *llx.Error
	if errors.As(err, &lerr) {
		t.Fatalf("transport error classified as %v", lerr.Kind)
	}
}

func TestRefreshTokenSourceThroughSDK(t *testing.T) {
	// Synthetic: the SDK client sends the refreshed token as the bearer token
	// and surfaces a refused refresh as an unauthenticated error.
	tokens := &fakeTokenEndpoint{
		responses: []string{`{"access_token":"at-1","token_type":"bearer","expires_in":14400}`},
		statuses:  []int{http.StatusOK},
	}
	tokenSrv := httptest.NewServer(tokens)
	defer tokenSrv.Close()

	var gotAuth string
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"name":"Example Team","team_id":"dbtid:1","num_licensed_users":1,"num_provisioned_users":1,"num_used_licenses":1,"policies":{"sharing":{"shared_folder_member_policy":{".tag":"team"},"shared_folder_join_policy":{".tag":"from_anyone"},"shared_link_create_policy":{".tag":"default_public"}},"emm_state":{".tag":"disabled"},"office_addin":{".tag":"disabled"}}}`)
	}))
	defer api.Close()

	newClient := func(tokenURL string) team.Client {
		return team.New(dropboxsdk.Config{
			LogLevel:     dropboxsdk.LogOff,
			TokenSource:  newRefreshTokenSource(context.Background(), tokenURL, authConfig{refreshToken: "rt", appKey: "key", appSecret: "secret"}),
			URLGenerator: func(_, namespace, route string) string { return api.URL + "/2/" + namespace + "/" + route },
		})
	}

	info, err := newClient(tokenSrv.URL).GetInfo()
	if err != nil {
		t.Fatal(err)
	}
	if info.TeamId != "dbtid:1" {
		t.Fatalf("got team id %q", info.TeamId)
	}
	if gotAuth != "Bearer at-1" {
		t.Fatalf("got Authorization %q, want the refreshed token", gotAuth)
	}

	revoked := httptest.NewServer(&fakeTokenEndpoint{
		responses: []string{`{"error":"invalid_grant","error_description":"refresh token has been revoked"}`},
		statuses:  []int{http.StatusBadRequest},
	})
	defer revoked.Close()
	_, err = newClient(revoked.URL).GetInfo()
	if !errors.Is(err, llx.ErrUnauthenticated) {
		t.Fatalf("want unauthenticated, got %v", err)
	}
}
