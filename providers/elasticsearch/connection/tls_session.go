// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import "crypto/tls"

// recordTLS keeps the TLS state of the latest response. net/http sets it on
// every response received over TLS and leaves it nil over plain HTTP.
func (c *ElasticsearchConnection) recordTLS(state *tls.ConnectionState) {
	c.tlsMu.Lock()
	defer c.tlsMu.Unlock()
	c.tlsObserved = true
	c.tlsState = state
}

func (c *ElasticsearchConnection) observedTLS() (*tls.ConnectionState, bool) {
	c.tlsMu.Lock()
	defer c.tlsMu.Unlock()
	return c.tlsState, c.tlsObserved
}

// TLSVersion returns the protocol version of the scan's connection to the HTTP
// API, for example "TLS 1.3", or "" over plain HTTP. The cluster info request
// every scan starts with records it; when no request has been sent yet, it
// sends that one.
func (c *ElasticsearchConnection) TLSVersion() (string, error) {
	state, observed := c.observedTLS()
	if !observed {
		// A refusal still completes the handshake and records it, so only
		// another failure is an error here.
		if err := c.Get("/", nil); err != nil && !IsPermissionError(err) {
			return "", err
		}
		state, _ = c.observedTLS()
	}
	if state == nil {
		return "", nil
	}
	return tls.VersionName(state.Version), nil
}
