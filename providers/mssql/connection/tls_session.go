// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/tls"
	"crypto/x509"
)

// TLSSession describes the TLS session of the scan's connection to the
// server.
type TLSSession struct {
	// Version is the negotiated protocol version, e.g. "TLS 1.2".
	Version string
	// CipherSuite is the IANA name of the negotiated cipher suite.
	CipherSuite string
	// KeyExchangeGroup is the IANA name of the negotiated named group. Empty
	// for TLS 1.2: its client runs VerifyConnection after the server
	// certificate and before ServerKeyExchange, so the group is not known yet.
	// TLS 1.3 sends the key share in the hellos, before the certificate.
	KeyExchangeGroup string
	// Certificates is the chain the server presented, leaf first.
	Certificates []*x509.Certificate
}

// recordTLSSession is the tls.Config VerifyConnection hook. The driver runs
// the handshake itself (wrapped in the TDS PRELOGIN exchange, or directly on
// the socket for encrypt=strict) and does not expose the TLS connection, so
// this is where the session parameters can be read. It runs after
// certificate verification, also with TrustServerCertificate, and never
// rejects the connection.
func (c *MssqlConnection) recordTLSSession(state tls.ConnectionState) error {
	session := tlsSessionFromState(state)
	c.tlsMu.Lock()
	c.tlsSession = &session
	c.tlsMu.Unlock()
	return nil
}

// TLSSession returns the TLS session of the most recent handshake with the
// server. The second result is false when no handshake was observed.
func (c *MssqlConnection) TLSSession() (TLSSession, bool) {
	c.tlsMu.Lock()
	defer c.tlsMu.Unlock()
	if c.tlsSession == nil {
		return TLSSession{}, false
	}
	return *c.tlsSession, true
}

// chainVerifyConnection runs an existing VerifyConnection hook before the
// recorder, so a check the driver set keeps rejecting the connection.
func chainVerifyConnection(existing, record func(tls.ConnectionState) error) func(tls.ConnectionState) error {
	if existing == nil {
		return record
	}
	return func(state tls.ConnectionState) error {
		if err := existing(state); err != nil {
			return err
		}
		return record(state)
	}
}

func tlsSessionFromState(state tls.ConnectionState) TLSSession {
	return TLSSession{
		Version:          tls.VersionName(state.Version),
		CipherSuite:      tls.CipherSuiteName(state.CipherSuite),
		KeyExchangeGroup: keyExchangeGroupName(state.CurveID),
		Certificates:     state.PeerCertificates,
	}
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
