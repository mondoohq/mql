// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Synthetic: every case below runs against an httptest server that follows the
// exchange documented at
// https://tailscale.com/docs/features/workload-identity-federation
// (form fields client_id and jwt). No live tailnet was used.

// randomHex returns n random bytes, hex encoded, so no secret-shaped literal
// lives in the test source.
func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

// fakeIDToken builds an unsigned-looking JWT with a future exp claim. The SDK
// only decodes the exp claim, Tailscale verifies the signature.
func fakeIDToken(t *testing.T) string {
	t.Helper()
	enc := base64.RawURLEncoding
	header := enc.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	claims, err := json.Marshal(map[string]any{
		"exp": time.Now().Add(time.Hour).Unix(),
		"sub": "repo:example/example:ref:refs/heads/main",
		"jti": randomHex(t, 8),
	})
	require.NoError(t, err)
	return header + "." + enc.EncodeToString(claims) + "." + enc.EncodeToString([]byte(randomHex(t, 32)))
}

func writeTokenFile(t *testing.T, path, token string) {
	t.Helper()
	// Trailing newline, as `echo` and most CI helpers write it.
	require.NoError(t, os.WriteFile(path, []byte(token+"\n"), 0o600))
}

// clearTailscaleEnv keeps credentials of the machine running the tests out of
// the connection.
func clearTailscaleEnv(t *testing.T) {
	for _, v := range []string{
		TAILSCALE_API_KEY_VAR, TAILSCALE_OAUTH_CLIENT_ID_VAR, TAILSCALE_OAUTH_CLIENT_SECRET_VAR,
		TAILSCALE_TAILNET_VAR, TAILSCALE_BASE_URL_VAR,
	} {
		t.Setenv(v, "")
	}
}

type exchangeRecord struct {
	method      string
	contentType string
	clientID    string
	jwt         string
}

// fakeTailscale serves the token exchange and the device endpoint used by
// Verify. deviceStatus decides how the device endpoint answers each call.
type fakeTailscale struct {
	mu            sync.Mutex
	exchanges     []exchangeRecord
	exchangeCode  int
	exchangeBody  string
	expiresIn     int
	accessTokens  []string
	deviceAuth    []string
	deviceStatus  func(call int) int
	deviceCallCnt int
}

func (f *fakeTailscale) handler(t *testing.T) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(tokenExchangePath, func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, r.ParseForm())
		f.mu.Lock()
		defer f.mu.Unlock()
		f.exchanges = append(f.exchanges, exchangeRecord{
			method:      r.Method,
			contentType: r.Header.Get("Content-Type"),
			clientID:    r.PostForm.Get("client_id"),
			jwt:         r.PostForm.Get("jwt"),
		})
		if f.exchangeCode != 0 {
			w.WriteHeader(f.exchangeCode)
			_, _ = w.Write([]byte(f.exchangeBody))
			return
		}
		access := randomHex(t, 16)
		f.accessTokens = append(f.accessTokens, access)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": access,
			"token_type":   "Bearer",
			"expires_in":   f.expiresIn,
		})
	})
	mux.HandleFunc("/api/v2/device/m0nd00", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.deviceAuth = append(f.deviceAuth, r.Header.Get("Authorization"))
		call := f.deviceCallCnt
		f.deviceCallCnt++
		f.mu.Unlock()
		status := http.StatusOK
		if f.deviceStatus != nil {
			status = f.deviceStatus(call)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = w.Write([]byte(`{"id":"m0nd00"}`))
			return
		}
		_, _ = w.Write([]byte(`{"message":"unauthorized"}`))
	})
	return mux
}

func newFederatedConnection(t *testing.T, serverURL, clientID, tokenFile string) *TailscaleConnection {
	t.Helper()
	conn, err := NewTailscaleConnection(1, &inventory.Asset{}, &inventory.Config{
		Options: map[string]string{
			OPTION_BASE_URL:            serverURL,
			OPTION_CLIENT_ID:           clientID,
			OPTION_IDENTITY_TOKEN_FILE: tokenFile,
		},
	})
	require.NoError(t, err)
	return conn
}

func TestIdentityFederation_ExchangeRequestShape(t *testing.T) {
	clearTailscaleEnv(t)
	fake := &fakeTailscale{expiresIn: 3600}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	idToken := fakeIDToken(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenFile, idToken)
	clientID := "k" + randomHex(t, 6)

	conn := newFederatedConnection(t, srv.URL, clientID, tokenFile)
	require.NoError(t, conn.Verify())

	require.Len(t, fake.exchanges, 1)
	ex := fake.exchanges[0]
	assert.Equal(t, http.MethodPost, ex.method)
	assert.Equal(t, "application/x-www-form-urlencoded", ex.contentType)
	assert.Equal(t, clientID, ex.clientID)
	// The file content is trimmed before it is sent.
	assert.Equal(t, idToken, ex.jwt)

	// The API call carries the exchanged token, never the identity token.
	require.Len(t, fake.deviceAuth, 1)
	assert.Equal(t, "Bearer "+fake.accessTokens[0], fake.deviceAuth[0])
}

func TestIdentityFederation_ReusesTokenUntilExpiry(t *testing.T) {
	clearTailscaleEnv(t)
	fake := &fakeTailscale{expiresIn: 3600}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	tokenFile := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenFile, fakeIDToken(t))
	conn := newFederatedConnection(t, srv.URL, "client", tokenFile)

	require.NoError(t, conn.Verify())
	require.NoError(t, conn.Verify())
	assert.Len(t, fake.exchanges, 1, "a valid API token is reused")
}

func TestIdentityFederation_RefreshesExpiredToken(t *testing.T) {
	clearTailscaleEnv(t)
	// An API token that lives 1s is inside the oauth2 expiry margin, so every
	// request must exchange again.
	fake := &fakeTailscale{expiresIn: 1}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	tokenFile := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenFile, fakeIDToken(t))
	conn := newFederatedConnection(t, srv.URL, "client", tokenFile)

	require.NoError(t, conn.Verify())
	require.NoError(t, conn.Verify())
	require.Len(t, fake.exchanges, 2)
	require.Len(t, fake.deviceAuth, 2)
	assert.Equal(t, "Bearer "+fake.accessTokens[1], fake.deviceAuth[1])
}

func TestIdentityFederation_RetriesOnceOn401WithRereadTokenFile(t *testing.T) {
	clearTailscaleEnv(t)
	fake := &fakeTailscale{
		expiresIn: 3600,
		deviceStatus: func(call int) int {
			if call == 1 {
				return http.StatusUnauthorized
			}
			return http.StatusOK
		},
	}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	tokenFile := filepath.Join(t.TempDir(), "token")
	first := fakeIDToken(t)
	writeTokenFile(t, tokenFile, first)
	conn := newFederatedConnection(t, srv.URL, "client", tokenFile)
	require.NoError(t, conn.Verify())

	// The CI system rotates the file; the API then revokes the old token.
	second := fakeIDToken(t)
	writeTokenFile(t, tokenFile, second)
	_, err := conn.Client().Devices().Get(context.Background(), "m0nd00")
	require.NoError(t, err, "the 401 is retried with a fresh exchange")

	require.Len(t, fake.exchanges, 2)
	assert.Equal(t, first, fake.exchanges[0].jwt)
	assert.Equal(t, second, fake.exchanges[1].jwt, "the token file is read again")
	require.Len(t, fake.deviceAuth, 3)
	assert.Equal(t, "Bearer "+fake.accessTokens[1], fake.deviceAuth[2])
}

func TestIdentityFederation_RetriesOn401OnlyOnce(t *testing.T) {
	clearTailscaleEnv(t)
	fake := &fakeTailscale{
		expiresIn:    3600,
		deviceStatus: func(int) int { return http.StatusUnauthorized },
	}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	tokenFile := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenFile, fakeIDToken(t))
	conn := newFederatedConnection(t, srv.URL, "client", tokenFile)

	_, err := conn.Client().Devices().Get(context.Background(), "m0nd00")
	require.Error(t, err)
	assert.Equal(t, 401, APIStatusCode(err))
	assert.Len(t, fake.deviceAuth, 2)
	assert.Len(t, fake.exchanges, 2)
}

func TestIdentityFederation_ExchangeErrorClassification(t *testing.T) {
	tests := []struct {
		name     string
		status   int
		wantKind llx.ErrorKind
	}{
		{name: "rejected identity token", status: http.StatusUnauthorized, wantKind: llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{name: "policy refusal", status: http.StatusForbidden, wantKind: llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{name: "server error stays unclassified", status: http.StatusInternalServerError, wantKind: llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearTailscaleEnv(t)
			fake := &fakeTailscale{
				exchangeCode: tc.status,
				exchangeBody: `{"message":"Unauthorized. Visit the admin console for details"}`,
			}
			srv := httptest.NewServer(fake.handler(t))
			defer srv.Close()

			tokenFile := filepath.Join(t.TempDir(), "token")
			writeTokenFile(t, tokenFile, fakeIDToken(t))
			conn := newFederatedConnection(t, srv.URL, "client", tokenFile)

			_, err := conn.Client().Devices().Get(context.Background(), "m0nd00")
			require.Error(t, err)
			assert.Equal(t, tc.wantKind, llx.KindOf(err))
			assert.Contains(t, err.Error(), "Visit the admin console for details")
			assert.Empty(t, fake.deviceAuth, "no API call without a token")
		})
	}
}

func TestIdentityFederation_VerifyReportsRejectedToken(t *testing.T) {
	clearTailscaleEnv(t)
	fake := &fakeTailscale{exchangeCode: http.StatusUnauthorized, exchangeBody: `{"message":"Unauthorized"}`}
	srv := httptest.NewServer(fake.handler(t))
	defer srv.Close()

	tokenFile := filepath.Join(t.TempDir(), "token")
	writeTokenFile(t, tokenFile, fakeIDToken(t))
	conn := newFederatedConnection(t, srv.URL, "client", tokenFile)

	err := conn.Verify()
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrUnauthenticated)
}

func TestReadIdentityTokenFile(t *testing.T) {
	dir := t.TempDir()

	t.Run("missing file", func(t *testing.T) {
		_, err := readIdentityTokenFile(filepath.Join(dir, "missing"))()
		assert.Error(t, err)
	})
	t.Run("whitespace only", func(t *testing.T) {
		path := filepath.Join(dir, "blank")
		require.NoError(t, os.WriteFile(path, []byte(" \n\t\n"), 0o600))
		_, err := readIdentityTokenFile(path)()
		assert.Error(t, err)
	})
	t.Run("trims and rereads", func(t *testing.T) {
		path := filepath.Join(dir, "token")
		read := readIdentityTokenFile(path)
		a, b := randomHex(t, 8), randomHex(t, 8)
		require.NoError(t, os.WriteFile(path, []byte("  "+a+"\n"), 0o600))
		got, err := read()
		require.NoError(t, err)
		assert.Equal(t, a, got)
		require.NoError(t, os.WriteFile(path, []byte(b), 0o600))
		got, err = read()
		require.NoError(t, err)
		assert.Equal(t, b, got)
	})
}

func TestNewIdentityFederationAuth_MutualExclusion(t *testing.T) {
	tokenFile := filepath.Join(t.TempDir(), "token")

	tests := []struct {
		name    string
		conf    *inventory.Config
		env     map[string]string
		wantErr string
	}{
		{
			name: "client id and token file",
			conf: &inventory.Config{Options: map[string]string{
				OPTION_CLIENT_ID: "client", OPTION_IDENTITY_TOKEN_FILE: tokenFile,
			}},
		},
		{
			name: "client id from environment",
			conf: &inventory.Config{Options: map[string]string{OPTION_IDENTITY_TOKEN_FILE: tokenFile}},
			env:  map[string]string{TAILSCALE_OAUTH_CLIENT_ID_VAR: "client"},
		},
		{
			name:    "missing client id",
			conf:    &inventory.Config{Options: map[string]string{OPTION_IDENTITY_TOKEN_FILE: tokenFile}},
			wantErr: "missing client id",
		},
		{
			name: "client secret flag",
			conf: &inventory.Config{Options: map[string]string{
				OPTION_CLIENT_ID: "client", OPTION_CLIENT_SECRET: "x", OPTION_IDENTITY_TOKEN_FILE: tokenFile,
			}},
			wantErr: "cannot be combined",
		},
		{
			name: "token flag (password credential)",
			conf: &inventory.Config{
				Options:     map[string]string{OPTION_CLIENT_ID: "client", OPTION_IDENTITY_TOKEN_FILE: tokenFile},
				Credentials: []*vault.Credential{vault.NewPasswordCredential("", "x")},
			},
			wantErr: "cannot be combined",
		},
		{
			name:    "token flag without client id",
			conf:    &inventory.Config{Options: map[string]string{OPTION_IDENTITY_TOKEN_FILE: tokenFile}, Credentials: []*vault.Credential{vault.NewPasswordCredential("", "x")}},
			wantErr: "cannot be combined",
		},
		{
			name: "api key environment variable",
			conf: &inventory.Config{Options: map[string]string{
				OPTION_CLIENT_ID: "client", OPTION_IDENTITY_TOKEN_FILE: tokenFile,
			}},
			env:     map[string]string{TAILSCALE_API_KEY_VAR: "x"},
			wantErr: "cannot be combined",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clearTailscaleEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			assert.Equal(t, IdentityFederationMethod, AuthenticationMethod(tc.conf))
			_, err := NewTailscaleConnection(1, &inventory.Asset{}, tc.conf)
			if tc.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}
