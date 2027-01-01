// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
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
)

// randomToken returns a fake token made at run time.
func randomToken(t *testing.T) string {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return hex.EncodeToString(b)
}

// fakeDoppler is a Doppler API that answers the OIDC exchange with tokens it
// makes up and accepts /v3/me only with a token it handed out.
type fakeDoppler struct {
	t *testing.T

	mu         sync.Mutex
	exchanges  []oidcAuthRequest
	issued     []string
	expiresAt  string
	exchangeFn func(w http.ResponseWriter) bool // answers instead when it returns true
	rejectMe   func(token string) bool          // answers /v3/me with 401 when true
	meTokens   []string
}

func (f *fakeDoppler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case OIDCAuthPath:
		assert.Equal(f.t, http.MethodPost, r.Method)
		assert.Equal(f.t, "application/json", r.Header.Get("Content-Type"))
		assert.Empty(f.t, r.Header.Get("Authorization"), "the exchange carries no bearer")
		var req oidcAuthRequest
		assert.NoError(f.t, json.NewDecoder(r.Body).Decode(&req))
		f.exchanges = append(f.exchanges, req)
		if f.exchangeFn != nil && f.exchangeFn(w) {
			return
		}
		tok := randomToken(f.t)
		f.issued = append(f.issued, tok)
		_ = json.NewEncoder(w).Encode(map[string]string{"token": tok, "expires_at": f.expiresAt})
	case "/v3/me":
		tok := r.Header.Get("Authorization")
		if len(tok) > len("Bearer ") {
			tok = tok[len("Bearer "):]
		}
		f.meTokens = append(f.meTokens, tok)
		if f.rejectMe != nil && f.rejectMe(tok) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"messages":["Invalid Auth token"],"success":false}`)
			return
		}
		_, _ = io.WriteString(w, `{"slug":"sa","type":"service_account","workplace":{"slug":"wp","name":"WP"}}`)
	default:
		f.t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		w.WriteHeader(http.StatusNotFound)
	}
}

// wifConn returns a connection that exchanges the token in a temporary file
// for identity id against the fake API, and the path of that file.
func wifConn(t *testing.T, f *fakeDoppler, id string) (*DopplerConnection, string) {
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	file := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(file, []byte(randomToken(t)), 0o600))
	conf := &inventory.Config{Options: map[string]string{
		OptionAPIURL:            srv.URL,
		OptionIdentity:          id,
		OptionIdentityTokenFile: file,
	}}
	t.Setenv(TokenEnvVar, "")
	conn, err := NewDopplerConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	conn.client = srv.Client()
	conn.sleepFn = func(context.Context, time.Duration) error { return nil }
	return conn, file
}

func (f *fakeDoppler) counts() (exchanges, me int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.exchanges), len(f.meTokens)
}

// Synthetic: request and response fields as documented on
// https://docs.doppler.com/docs/service-account-identities (identity and
// token in, token and expires_at out); no live account was used.
func TestIdentityExchangeRequest(t *testing.T) {
	f := &fakeDoppler{t: t, expiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
	id := randomToken(t)
	conn, file := wifConn(t, f, id)
	oidc := randomToken(t)
	require.NoError(t, os.WriteFile(file, []byte("  "+oidc+"\n"), 0o600))

	_, err := conn.Me(context.Background())
	require.NoError(t, err)

	require.Len(t, f.exchanges, 1)
	assert.Equal(t, oidcAuthRequest{Identity: id, Token: oidc}, f.exchanges[0], "the file content is sent trimmed")
	require.Len(t, f.meTokens, 1)
	assert.Equal(t, f.issued[0], f.meTokens[0], "requests carry the exchanged token")
}

// Synthetic: a token that is not due yet is reused; past its refresh time it
// is exchanged again with the file read anew.
func TestIdentityExchangeRefreshesBeforeExpiry(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	f := &fakeDoppler{t: t, expiresAt: now.Add(10 * time.Minute).Format(time.RFC3339)}
	conn, file := wifConn(t, f, "identity")
	conn.wif.now = func() time.Time { return now }

	tok1, err := conn.accessToken(context.Background())
	require.NoError(t, err)
	now = now.Add(8 * time.Minute)
	tok2, err := conn.accessToken(context.Background())
	require.NoError(t, err)
	assert.Equal(t, tok1, tok2, "a token two minutes from expiry is reused")
	ex, _ := f.counts()
	assert.Equal(t, 1, ex)

	rotated := randomToken(t)
	require.NoError(t, os.WriteFile(file, []byte(rotated), 0o600))
	now = now.Add(90 * time.Second) // 30 seconds before expiry
	tok3, err := conn.accessToken(context.Background())
	require.NoError(t, err)
	assert.NotEqual(t, tok1, tok3)
	require.Len(t, f.exchanges, 2)
	assert.Equal(t, rotated, f.exchanges[1].Token, "the token file is read on every exchange")
}

// Synthetic: the API refuses the exchanged token once (revoked or expired
// early); the request is repeated after one new exchange.
func TestIdentityExchangeRetriesOnceOn401(t *testing.T) {
	f := &fakeDoppler{t: t}
	f.rejectMe = func(tok string) bool { return tok == f.issued[0] }
	conn, _ := wifConn(t, f, "identity")

	me, err := conn.Me(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "wp", me.Workplace.Slug)
	ex, calls := f.counts()
	assert.Equal(t, 2, ex)
	assert.Equal(t, 2, calls)
	assert.Equal(t, f.issued[1], f.meTokens[1])
}

// Synthetic: a refusal that persists after the new exchange is returned as
// Unauthenticated, with no third exchange.
func TestIdentityExchangeRetriesOnlyOnce(t *testing.T) {
	f := &fakeDoppler{t: t, rejectMe: func(string) bool { return true }}
	conn, _ := wifConn(t, f, "identity")

	_, err := conn.Me(context.Background())
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.KindOf(err))
	ex, calls := f.counts()
	assert.Equal(t, 2, ex)
	assert.Equal(t, 2, calls)
}

// Synthetic: a static token gets no exchange and no repeat on 401.
func TestStaticTokenNoRetryOn401(t *testing.T) {
	f := &fakeDoppler{t: t, rejectMe: func(string) bool { return true }}
	srv := httptest.NewServer(f)
	defer srv.Close()
	conn := testConn(srv)

	_, err := conn.Me(context.Background())
	require.Error(t, err)
	ex, calls := f.counts()
	assert.Equal(t, 0, ex)
	assert.Equal(t, 1, calls)
}

// Synthetic: status codes of a failed exchange and their error kinds. The
// Doppler docs list no error responses for /v3/auth/oidc.
func TestIdentityExchangeErrorKinds(t *testing.T) {
	cases := []struct {
		status int
		kind   llx.ErrorKind
	}{
		{http.StatusUnauthorized, llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED},
		{http.StatusForbidden, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
		{http.StatusNotFound, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{http.StatusBadRequest, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{http.StatusInternalServerError, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{http.StatusServiceUnavailable, llx.ErrorKind_ERROR_KIND_UNAVAILABLE},
	}
	for _, tc := range cases {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			f := &fakeDoppler{t: t, exchangeFn: func(w http.ResponseWriter) bool {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, `{"messages":["Identity rejected the token"],"success":false}`)
				return true
			}}
			conn, _ := wifConn(t, f, "identity")
			_, err := conn.Me(context.Background())
			require.Error(t, err)
			assert.Equal(t, tc.kind, llx.KindOf(err))
			assert.Contains(t, err.Error(), "Identity rejected the token", "the vendor message is kept")
			_, calls := f.counts()
			assert.Equal(t, 0, calls, "no API request without a token")
		})
	}
}

// Synthetic: a token file that cannot be read fails unclassified, before any
// request.
func TestIdentityExchangeMissingTokenFile(t *testing.T) {
	f := &fakeDoppler{t: t}
	conn, file := wifConn(t, f, "identity")
	require.NoError(t, os.Remove(file))

	_, err := conn.Me(context.Background())
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(err))
	assert.True(t, errors.Is(err, os.ErrNotExist))
	ex, _ := f.counts()
	assert.Equal(t, 0, ex)
}

// Synthetic: an empty token file is an error, not an exchange with an empty
// token.
func TestReadIdentityTokenEmpty(t *testing.T) {
	file := filepath.Join(t.TempDir(), "token")
	require.NoError(t, os.WriteFile(file, []byte(" \n"), 0o600))
	_, err := readIdentityToken(file)
	assert.Error(t, err)
}

// Synthetic: an answer without a token is malformed.
func TestIdentityExchangeNoToken(t *testing.T) {
	f := &fakeDoppler{t: t, exchangeFn: func(w http.ResponseWriter) bool {
		_, _ = io.WriteString(w, `{"expires_at":"2026-01-01T00:00:00Z"}`)
		return true
	}}
	conn, _ := wifConn(t, f, "identity")
	_, err := conn.accessToken(context.Background())
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

func TestRefreshTime(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	w := &identityExchange{now: func() time.Time { return now }}

	// Synthetic: a long-lived token is replaced a minute before expiry.
	assert.Equal(t, now.Add(59*time.Minute), w.refreshTime(now.Add(time.Hour).Format(time.RFC3339)))
	// Synthetic: a short-lived token is replaced after half its lifetime.
	assert.Equal(t, now.Add(30*time.Second), w.refreshTime(now.Add(time.Minute).Format(time.RFC3339)))
	// Synthetic: fractional seconds, as RFC 3339 allows.
	assert.Equal(t, now.Add(59*time.Minute).Add(500*time.Millisecond), w.refreshTime(now.Add(time.Hour).Add(500*time.Millisecond).Format(time.RFC3339Nano)))
	// Synthetic: an expiry in the past means refresh now.
	assert.Equal(t, now.Add(-time.Minute), w.refreshTime(now.Add(-time.Minute).Format(time.RFC3339)))
	// Synthetic: no expiry or one in an unknown format keeps the token until
	// a 401.
	assert.True(t, w.refreshTime("").IsZero())
	assert.True(t, w.refreshTime("next tuesday").IsZero())
}
