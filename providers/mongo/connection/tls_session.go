// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"time"
)

// TLSSession describes the TLS session that protects a connection to the
// MongoDB server.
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

const tlsProbeTimeout = 15 * time.Second

// TLSSession returns the TLS session the server negotiates with this scan. The
// driver does not expose its connections' state, and a VerifyConnection hook
// runs before a TLS 1.2 server sends its key exchange, so the session comes
// from one handshake made with a copy of the driver's TLS configuration: it
// offers what the driver offers and gets what the driver gets.
//
// The second result is false when the connection does not use TLS, or when it
// can reach more than one server (a connection string naming several hosts,
// or a mongodb+srv record): the driver talks to every member, and no single
// session describes the asset.
func (c *MongoConnection) TLSSession() (TLSSession, bool, error) {
	if !c.reachesOneServer() {
		return TLSSession{}, false, nil
	}
	if _, err := c.Client(); err != nil {
		return TLSSession{}, false, err
	}
	if c.tlsProbeConfig == nil {
		return TLSSession{}, false, nil
	}
	c.tlsProbeOnce.Do(func() {
		c.tlsProbe, c.tlsProbeErr = probeTLS(c.ServerID(), c.tlsProbeConfig)
	})
	if c.tlsProbeErr != nil {
		return TLSSession{}, false, c.tlsProbeErr
	}
	return c.tlsProbe, true, nil
}

// probeTLS makes one TLS handshake with addr and returns its session. Like
// the driver, it sends the host name as SNI unless the configuration names
// one.
func probeTLS(addr string, base *tls.Config) (TLSSession, error) {
	cfg := base.Clone()
	if cfg.ServerName == "" {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			host = addr
		}
		cfg.ServerName = host
	}
	dialer := &net.Dialer{Timeout: tlsProbeTimeout}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, cfg)
	if err != nil {
		return TLSSession{}, err
	}
	defer conn.Close()
	return sessionFromState(conn.ConnectionState()), nil
}

// reachesOneServer reports whether the driver connects to exactly one TCP
// server: a bare host, or a mongodb:// connection string with a single host
// that is not a Unix domain socket.
func (c *MongoConnection) reachesOneServer() bool {
	p, ok := splitConnString(c.host)
	if !ok {
		return true
	}
	return p.scheme == schemeMongoDB && p.hosts != "" &&
		!strings.Contains(p.hosts, ",") && !strings.HasSuffix(strings.ToLower(p.hosts), ".sock")
}

func sessionFromState(cs tls.ConnectionState) TLSSession {
	return TLSSession{
		Version:          tls.VersionName(cs.Version),
		CipherSuite:      tls.CipherSuiteName(cs.CipherSuite),
		KeyExchangeGroup: keyExchangeGroupName(cs.CurveID),
		Certificates:     cs.PeerCertificates,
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
