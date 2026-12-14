// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net/http"
	"strings"
	"sync"
)

// TLSSession describes the TLS session that protected the HTTPS connection to
// the Ollama instance.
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
	// Verified is true when the handshake itself verified the chain, which it
	// does unless the connection was made with --insecure.
	Verified bool
}

// tlsRecorder sits under every transport of the connection and keeps the TLS
// state of the first completed HTTPS handshake. Every request goes to the same
// instance, so the first handshake describes all of them.
type tlsRecorder struct {
	base http.RoundTripper

	mu    sync.Mutex
	state *tls.ConnectionState
}

func (r *tlsRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	base := r.base
	if base == nil {
		base = http.DefaultTransport
	}
	resp, err := base.RoundTrip(req)
	if resp != nil {
		r.record(resp.TLS)
	}
	return resp, err
}

func (r *tlsRecorder) record(state *tls.ConnectionState) {
	if state == nil || !state.HandshakeComplete {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == nil {
		r.state = state
	}
}

func (r *tlsRecorder) current() *tls.ConnectionState {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.state
}

// TLSSession returns the TLS session of the connection to the instance. The
// second result is false when the instance is reached over plain HTTP. When no
// request has completed a handshake yet, it fetches the server version, which
// the version field and asset detection share, to complete one.
func (c *OllamaConnection) TLSSession(ctx context.Context) (TLSSession, bool, error) {
	if !c.TLS() {
		return TLSSession{}, false, nil
	}
	state := c.tlsRecorder.current()
	if state == nil {
		_, versionErr := c.Version(ctx)
		state = c.tlsRecorder.current()
		if state == nil {
			// The version call can fail after the handshake, on a refusal for
			// example; only a call that never completed one leaves no session.
			if versionErr != nil {
				return TLSSession{}, false, versionErr
			}
			return TLSSession{}, false, nil
		}
	}
	return tlsSessionFromState(state), true, nil
}

func tlsSessionFromState(state *tls.ConnectionState) TLSSession {
	return TLSSession{
		Version:          tls.VersionName(state.Version),
		CipherSuite:      tls.CipherSuiteName(state.CipherSuite),
		KeyExchangeGroup: keyExchangeGroupName(state.CurveID),
		Certificates:     state.PeerCertificates,
		Verified:         len(state.VerifiedChains) > 0,
	}
}

// CertificateTrusted reports whether the server's certificate chain validates
// against the system trust store for the configured host name. A chain the
// handshake already verified is trusted without a second check. The second
// result is false when the session has no certificate to judge.
func (c *OllamaConnection) CertificateTrusted(session TLSSession) (bool, bool) {
	if len(session.Certificates) == 0 {
		return false, false
	}
	if session.Verified {
		return true, true
	}
	return chainTrusted(session.Certificates, c.baseURL.Hostname(), nil), true
}

// chainTrusted verifies the leaf against roots (nil means the system pool),
// using the rest of the presented chain as intermediates, for host.
func chainTrusted(chain []*x509.Certificate, host string, roots *x509.CertPool) bool {
	if len(chain) == 0 || chain[0] == nil {
		return false
	}
	intermediates := x509.NewCertPool()
	for _, cert := range chain[1:] {
		if cert != nil {
			intermediates.AddCert(cert)
		}
	}
	_, err := chain[0].Verify(x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: intermediates,
	})
	return err == nil
}

// EncodeCertificatesPEM encodes a presented chain as a PEM bundle, in order.
func EncodeCertificatesPEM(chain []*x509.Certificate) (string, error) {
	var b strings.Builder
	for _, cert := range chain {
		if cert == nil {
			continue
		}
		if err := pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
			return "", err
		}
	}
	return b.String(), nil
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
