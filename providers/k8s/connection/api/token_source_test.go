// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
	"k8s.io/client-go/rest"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

// countingMint mints tok-1, tok-2, ... each valid for lifetime from clock().
func countingMint(clock func() time.Time, lifetime time.Duration) (func() (*oauth2.Token, error), *int) {
	n := 0
	return func() (*oauth2.Token, error) {
		n++
		return &oauth2.Token{AccessToken: fmt.Sprintf("tok-%d", n), Expiry: clock().Add(lifetime)}, nil
	}, &n
}

func TestMintedTokenRenewsBeforeExpiry(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	mint, calls := countingMint(clock, 14*time.Minute)
	first, err := mint()
	require.NoError(t, err)
	m := &mintedToken{mint: mint, now: clock, tok: first, minted: now}

	tok, err := m.Token()
	require.NoError(t, err)
	assert.Equal(t, "tok-1", tok.AccessToken, "a fresh token is reused")

	now = now.Add(12 * time.Minute)
	tok, err = m.Token()
	require.NoError(t, err)
	assert.Equal(t, "tok-1", tok.AccessToken, "still outside the renew margin")

	now = now.Add(90 * time.Second) // 13m30s: within a minute of expiry
	tok, err = m.Token()
	require.NoError(t, err)
	assert.Equal(t, "tok-2", tok.AccessToken, "renewed before it expires")
	assert.Equal(t, 2, *calls)
}

func TestMintedTokenWithoutExpiryIsKept(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	m := &mintedToken{
		mint:   func() (*oauth2.Token, error) { return nil, errors.New("must not mint") },
		now:    func() time.Time { return now.Add(24 * time.Hour) },
		tok:    &oauth2.Token{AccessToken: "static"},
		minted: now,
	}
	tok, err := m.Token()
	require.NoError(t, err)
	assert.Equal(t, "static", tok.AccessToken)
}

func TestMintedTokenMintError(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	wanted := errors.New("sts unavailable")
	m := &mintedToken{
		mint:   func() (*oauth2.Token, error) { return nil, wanted },
		now:    func() time.Time { return now },
		tok:    &oauth2.Token{AccessToken: "old", Expiry: now.Add(-time.Minute)},
		minted: now.Add(-15 * time.Minute),
	}
	_, err := m.Token()
	assert.ErrorIs(t, err, wanted)
}

// A 401 for a request sent after the token was minted means that token was
// rejected; a 401 for a request sent before the current token was minted
// says nothing about it.
func TestMintedTokenResetTokenOlderThan(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	mint, calls := countingMint(clock, time.Hour)
	first, _ := mint()
	m := &mintedToken{mint: mint, now: clock, tok: first, minted: now}

	m.ResetTokenOlderThan(now.Add(-time.Second))
	tok, _ := m.Token()
	assert.Equal(t, "tok-1", tok.AccessToken)

	m.ResetTokenOlderThan(now.Add(time.Second))
	tok, _ = m.Token()
	assert.Equal(t, "tok-2", tok.AccessToken)
	assert.Equal(t, 2, *calls)
}

type recordingTransport struct {
	auth   []string
	status []int
}

func (r *recordingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r.auth = append(r.auth, req.Header.Get("Authorization"))
	status := http.StatusOK
	if len(r.status) > 0 {
		status, r.status = r.status[0], r.status[1:]
	}
	return &http.Response{StatusCode: status, Body: http.NoBody, Request: req}, nil
}

// useMintedToken replaces the credential plugin and static token, and the
// client-go transport it installs sends the minted token and mints a new one
// after the API server rejects it.
func TestUseMintedToken(t *testing.T) {
	config := &rest.Config{
		Host:            "https://example.invalid",
		BearerToken:     "static",
		BearerTokenFile: "/var/run/token",
		ExecProvider:    &clientcmdapi.ExecConfig{Command: "aws"},
	}
	now := time.Now()
	mint, _ := countingMint(time.Now, time.Hour)
	first, _ := mint()
	useMintedToken(config, &mintedToken{mint: mint, now: time.Now, tok: first, minted: now.Add(-time.Second)})

	assert.Empty(t, config.BearerToken)
	assert.Empty(t, config.BearerTokenFile)
	assert.Nil(t, config.ExecProvider)
	require.NotNil(t, config.WrapTransport)

	base := &recordingTransport{status: []int{http.StatusUnauthorized}}
	rt := config.WrapTransport(base)
	for range 2 {
		req, _ := http.NewRequest(http.MethodGet, "https://example.invalid/api", nil)
		resp, err := rt.RoundTrip(req)
		require.NoError(t, err)
		resp.Body.Close()
	}
	assert.Equal(t, []string{"Bearer tok-1", "Bearer tok-2"}, base.auth)
}
