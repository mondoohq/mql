// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/tls"
	"crypto/x509"
)

// TLSSession describes the TLS session of the scan's connection to the
// cluster's REST endpoint.
type TLSSession struct {
	// Version is the negotiated protocol version, e.g. "TLS 1.3".
	Version string
	// CipherSuite is the IANA name of the negotiated cipher suite.
	CipherSuite string
	// KeyExchangeGroup is the IANA name of the negotiated named group. Empty
	// when the session used no named group (TLS 1.2 RSA key exchange).
	KeyExchangeGroup string
	// Certificates is the chain the endpoint presented, leaf first.
	Certificates []*x509.Certificate
}

// recordTLS keeps the TLS state of the latest response. net/http sets it on
// every response received over TLS and leaves it nil over plain HTTP.
func (c *OpensearchConnection) recordTLS(state *tls.ConnectionState) {
	c.tlsMu.Lock()
	defer c.tlsMu.Unlock()
	c.tlsObserved = true
	c.tlsState = state
}

func (c *OpensearchConnection) observedTLS() (*tls.ConnectionState, bool) {
	c.tlsMu.Lock()
	defer c.tlsMu.Unlock()
	return c.tlsState, c.tlsObserved
}

// TLSSession returns the TLS session of the scan's connection to the REST
// endpoint. The second result is false when the connection is plain HTTP. The
// cluster info request every scan starts with records the session; when no
// request has been sent yet, it sends that one.
func (c *OpensearchConnection) TLSSession() (TLSSession, bool, error) {
	state, observed := c.observedTLS()
	if !observed {
		// A refusal still completes the handshake and records it, so only a
		// transport failure is an error here.
		if err := c.Get("/", nil); err != nil && !IsPermissionError(err) {
			return TLSSession{}, false, err
		}
		state, _ = c.observedTLS()
	}
	session, ok := tlsSessionFromState(state)
	return session, ok, nil
}

// tlsSessionFromState reads the session of a completed handshake. A nil state
// is a plain HTTP connection.
func tlsSessionFromState(state *tls.ConnectionState) (TLSSession, bool) {
	if state == nil || !state.HandshakeComplete {
		return TLSSession{}, false
	}
	return TLSSession{
		Version:          tls.VersionName(state.Version),
		CipherSuite:      tls.CipherSuiteName(state.CipherSuite),
		KeyExchangeGroup: keyExchangeGroupName(state.CurveID),
		Certificates:     state.PeerCertificates,
	}, true
}

// keyExchangeGroupName returns the IANA TLS Supported Groups registry name of
// a named group. Go names the NIST curves CurveP256 and so on, which matches
// neither the registry nor what servers and other tools report.
func keyExchangeGroupName(id tls.CurveID) string {
	switch id {
	case 0:
		return ""
	case tls.CurveP256:
		return "secp256r1"
	case tls.CurveP384:
		return "secp384r1"
	case tls.CurveP521:
		return "secp521r1"
	case tls.X25519:
		return "x25519"
	default:
		// The hybrid and ML-KEM groups already carry their registry names.
		return id.String()
	}
}
