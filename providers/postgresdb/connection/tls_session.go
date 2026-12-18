// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
)

// TLSSession describes the TLS session of the scan's connection to the
// server.
type TLSSession struct {
	// Version is the negotiated protocol version, e.g. "TLS 1.3".
	Version string
	// CipherSuite is the IANA name of the negotiated cipher suite.
	CipherSuite string
	// KeyExchangeGroup is the IANA name of the negotiated named group. Empty
	// when the session used no named group (TLS 1.2 RSA key exchange).
	KeyExchangeGroup string
	// Certificates is the chain the server presented, leaf first.
	Certificates []*x509.Certificate
}

// TLSSession returns the TLS session of the scan's connection to the
// server-level database. The second result is false when that connection is
// not encrypted: sslmode disable, or sslmode prefer or allow against a server
// that does not offer TLS. It is read once and shared.
func (c *PostgresdbConnection) TLSSession() (TLSSession, bool, error) {
	c.tlsOnce.Do(func() {
		pool, err := c.Client("")
		if err != nil {
			c.tlsErr = err
			return
		}
		conn, err := pool.Acquire(context.Background())
		if err != nil {
			c.tlsErr = err
			return
		}
		defer conn.Release()
		c.tlsSession, c.tlsOK = tlsSessionFromConn(conn.Conn().PgConn().Conn())
	})
	return c.tlsSession, c.tlsOK, c.tlsErr
}

// tlsSessionFromConn reads the session of a connection the driver has
// finished setting up. The driver replaces the socket with a *tls.Conn when it
// negotiates TLS, so any other net.Conn is a plain connection.
func tlsSessionFromConn(conn net.Conn) (TLSSession, bool) {
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return TLSSession{}, false
	}
	state := tlsConn.ConnectionState()
	if !state.HandshakeComplete {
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
