// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/url"
	"sync"
)

// peerCapture keeps the certificate chain the server presented on the first
// TLS response the connection received.
type peerCapture struct {
	mu       sync.Mutex
	captured bool
	chain    []*x509.Certificate
}

func (p *peerCapture) record(resp *http.Response) {
	if resp == nil || resp.TLS == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.captured {
		return
	}
	p.chain = resp.TLS.PeerCertificates
	p.captured = true
}

func (p *peerCapture) get() ([]*x509.Certificate, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.chain, p.captured
}

// capturingTransport passes every request to the underlying transport and
// records the server's certificate chain from the response.
type capturingTransport struct {
	base    http.RoundTripper
	capture *peerCapture
}

func (t *capturingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if err == nil {
		t.capture.record(resp)
	}
	return resp, err
}

// IsHTTPS reports whether the connection reaches the server over HTTPS.
func (c *KeycloakConnection) IsHTTPS() bool {
	u, err := url.Parse(c.baseURL)
	return err == nil && u.Scheme == "https"
}

// PeerCertificates returns the certificate chain the server presented, leaf
// first. It is empty for a server reached over plain HTTP. When the connection
// has not yet talked to the server, the token endpoint is called, which every
// scan does first anyway.
func (c *KeycloakConnection) PeerCertificates(ctx context.Context) ([]*x509.Certificate, error) {
	if !c.IsHTTPS() {
		return nil, nil
	}
	if chain, ok := c.peer.get(); ok {
		return chain, nil
	}
	if _, err := c.tokens.Token(ctx); err != nil {
		return nil, err
	}
	chain, _ := c.peer.get()
	return chain, nil
}
