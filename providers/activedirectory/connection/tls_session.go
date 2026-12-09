// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/tls"
	"crypto/x509"

	"github.com/go-ldap/ldap/v3"
)

// TLSSession describes the TLS session that protects the LDAP connection to
// the domain controller.
type TLSSession struct {
	// Version is the negotiated protocol version, e.g. "TLS 1.3".
	Version string
	// CipherSuite is the IANA name of the negotiated cipher suite.
	CipherSuite string
	// KeyExchangeGroup is the IANA name of the negotiated named group. Empty
	// when the session used no named group (TLS 1.2 RSA key exchange).
	KeyExchangeGroup string
	// Certificates is the chain the domain controller presented, leaf first.
	Certificates []*x509.Certificate
}

// LDAPTLSSession returns the TLS session of the LDAP connection. The second
// result is false when the connection uses plain LDAP.
func (c *ActiveDirectoryConnection) LDAPTLSSession() (TLSSession, bool) {
	return tlsSessionFromConn(c.ldapConn)
}

func tlsSessionFromConn(conn *ldap.Conn) (TLSSession, bool) {
	if conn == nil {
		return TLSSession{}, false
	}
	state, ok := conn.TLSConnectionState()
	if !ok || !state.HandshakeComplete {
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
