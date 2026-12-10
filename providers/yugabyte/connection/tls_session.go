// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
)

// TLSSession describes a TLS session of one of the scan's connections.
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

// YSQLTLSSession returns the TLS session of the scan's YSQL connection to the
// tablet server on the host. The second result is false when that
// connection is not encrypted: sslmode disable, or sslmode prefer or allow
// against a server that does not offer TLS. It is read once and shared.
func (c *YugabyteConnection) YSQLTLSSession() (TLSSession, bool, error) {
	v, err := c.Memo("tls/ysql", func() (any, error) {
		pool, err := c.YSQL()
		if err != nil {
			return nil, err
		}
		conn, err := pool.Acquire(context.Background())
		if err != nil {
			return nil, err
		}
		defer conn.Release()
		session, ok := tlsSessionFromConn(conn.Conn().PgConn().Conn())
		return optionalSession{session, ok}, nil
	})
	if err != nil {
		return TLSSession{}, false, err
	}
	s := v.(optionalSession)
	return s.session, s.ok, nil
}

// YCQLCertificates returns the certificate chain the tablet server on the
// host presented to the scan's YCQL connection. The second result is false
// when that connection does not use TLS.
func (c *YugabyteConnection) YCQLCertificates() ([]*x509.Certificate, bool, error) {
	if !c.ycqlTLS {
		return nil, false, nil
	}
	if _, err := c.YCQL(); err != nil {
		return nil, false, err
	}
	c.ycqlTLSMu.Lock()
	defer c.ycqlTLSMu.Unlock()
	return c.ycqlCerts, len(c.ycqlCerts) > 0, nil
}

// recordYCQLCertificates keeps the chain of the first YCQL handshake. It runs
// as the tls.Config VerifyConnection callback, after the configured
// verification passed, so a refused server never gets here.
func (c *YugabyteConnection) recordYCQLCertificates(state tls.ConnectionState) error {
	c.ycqlTLSMu.Lock()
	defer c.ycqlTLSMu.Unlock()
	if c.ycqlCerts == nil && len(state.PeerCertificates) > 0 {
		c.ycqlCerts = state.PeerCertificates
	}
	return nil
}

// WebserverCertificates returns the certificate chain the web server at the
// HTTP address addr presented to the scan's HTTPS requests. The second result
// is false when the scan reads the HTTP APIs without TLS.
func (c *YugabyteConnection) WebserverCertificates(addr string) ([]*x509.Certificate, bool, error) {
	if !c.https {
		return nil, false, nil
	}
	if certs, ok := c.webserverCertificates(addr); ok {
		return certs, true, nil
	}
	// Nothing was read from this server yet; its flags are a request the
	// scan makes anyway.
	if _, err := c.Varz(addr); err != nil {
		return nil, false, err
	}
	certs, ok := c.webserverCertificates(addr)
	return certs, ok, nil
}

func (c *YugabyteConnection) webserverCertificates(addr string) ([]*x509.Certificate, bool) {
	c.webTLSMu.Lock()
	defer c.webTLSMu.Unlock()
	certs, ok := c.webTLS[addr]
	return certs, ok && len(certs) > 0
}

// recordWebserverCertificates keeps the chain the server at addr presented
// on a response the client accepted.
func (c *YugabyteConnection) recordWebserverCertificates(addr string, resp *http.Response) {
	if resp == nil || resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return
	}
	c.webTLSMu.Lock()
	defer c.webTLSMu.Unlock()
	if c.webTLS == nil {
		c.webTLS = map[string][]*x509.Certificate{}
	}
	if _, ok := c.webTLS[addr]; !ok {
		c.webTLS[addr] = resp.TLS.PeerCertificates
	}
}

type optionalSession struct {
	session TLSSession
	ok      bool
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
