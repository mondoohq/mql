// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"sync"
	"time"

	"golang.org/x/oauth2"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/transport"
)

// tokenRenewMargin is how long before its expiry a token is replaced, so a
// request never leaves with a token that lapses on the way.
const tokenRenewMargin = time.Minute

// mintedToken is a bearer token the provider mints itself in place of a
// kubeconfig credential plugin (aws eks get-token, gke-gcloud-auth-plugin,
// kubelogin). It mints a new token when the current one is about to expire,
// and after the API server rejects it, so a scan that outlives one token keeps
// working instead of failing with 401 from then on.
type mintedToken struct {
	mint func() (*oauth2.Token, error)
	now  func() time.Time

	mu      sync.Mutex
	tok     *oauth2.Token
	minted  time.Time
	expired bool
}

func newMintedToken(first *oauth2.Token, mint func() (*oauth2.Token, error)) *mintedToken {
	return &mintedToken{mint: mint, now: time.Now, tok: first, minted: time.Now()}
}

// Token returns the current token, minting a new one when it is within
// tokenRenewMargin of expiry or was rejected. A token without an expiry is
// kept until rejected.
func (m *mintedToken) Token() (*oauth2.Token, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tok != nil && !m.expired && (m.tok.Expiry.IsZero() || m.now().Before(m.tok.Expiry.Add(-tokenRenewMargin))) {
		return m.tok, nil
	}
	tok, err := m.mint()
	if err != nil {
		return nil, err
	}
	m.tok, m.minted, m.expired = tok, m.now(), false
	return tok, nil
}

// ResetTokenOlderThan is called by the transport after a 401 for a request
// sent at t. A token minted before t is the one that was rejected.
func (m *mintedToken) ResetTokenOlderThan(t time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.minted.Before(t) {
		m.expired = true
	}
}

// useMintedToken authenticates config with tok in place of its credential
// plugin and static token.
func useMintedToken(config *rest.Config, tok *mintedToken) {
	config.BearerToken = ""
	config.BearerTokenFile = ""
	config.ExecProvider = nil
	config.Wrap(transport.ResettableTokenSourceWrapTransport(tok))
}
