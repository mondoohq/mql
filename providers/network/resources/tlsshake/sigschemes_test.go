// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package tlsshake

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// selfSigned returns a TLS certificate for the key.
func selfSigned(t *testing.T, key crypto.Signer) tls.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// goTLSServer serves TLS 1.3 with the certificates using crypto/tls, which
// picks the certificate it signs with from the client's signature_algorithms
// and refuses with a handshake_failure alert when none fits.
func goTLSServer(t *testing.T, certs ...tls.Certificate) int {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: certs,
		MinVersion:   tls.VersionTLS13,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_ = conn.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestProbeSignatureSchemes(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	cases := []struct {
		name     string
		certs    []tls.Certificate
		accepted []string
	}{
		// Synthetic: crypto/tls with a P-256 ECDSA and an RSA certificate,
		// the pair github.com:443 served on 2026-12-09.
		{"ECDSA and RSA", []tls.Certificate{selfSigned(t, ecKey), selfSigned(t, rsaKey)},
			[]string{"ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256", "rsa_pss_rsae_sha384", "rsa_pss_rsae_sha512"}},
		// Synthetic: crypto/tls with only an Ed25519 certificate.
		{"Ed25519 only", []tls.Certificate{selfSigned(t, edKey)}, []string{"ed25519"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tester := New("tcp", "localhost", "127.0.0.1", goTLSServer(t, tc.certs...))
			tester.probeSignatureSchemes()

			assert.Empty(t, tester.Findings.Errors)
			require.Len(t, tester.Findings.SignatureSchemes, len(tls13SignatureSchemes))
			for _, id := range tls13SignatureSchemes {
				name := SIGNATURE_SCHEMES[id]
				want := false
				for _, a := range tc.accepted {
					want = want || a == name
				}
				assert.Equal(t, want, tester.Findings.SignatureSchemes[name], name)
			}
			assert.Empty(t, tester.Findings.Versions, "a signature scheme probe records no version")
			assert.Empty(t, tester.Findings.Groups, "a signature scheme probe records no group")
		})
	}

	t.Run("unreachable is unknown", func(t *testing.T) {
		// Synthetic: a probe that cannot connect records nothing.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		port := ln.Addr().(*net.TCPAddr).Port
		require.NoError(t, ln.Close())
		tester := New("tcp", "", "127.0.0.1", port)
		tester.probeSignatureSchemes()
		assert.Empty(t, tester.Findings.SignatureSchemes)
		assert.Len(t, tester.Findings.Errors, len(tls13SignatureSchemes))
	})
}

func TestSignatureHello(t *testing.T) {
	// Measured: openssl s_server, OpenSSL 4.1.1 (Homebrew), 2026-12-09, with
	// its default groups answered with a HelloRetryRequest for
	// X25519MLKEM768 when a ClientHello listed that group without a key share
	// (openssl s_client -groups x25519:X25519MLKEM768 -msg showed two
	// ServerHello messages). The probe lists only the groups it has a key
	// share for, and only the probed scheme.
	s := New("tcp", "example.com", "127.0.0.1", 443)
	msg, keys, err := s.signatureHello("\x09\x05")
	require.NoError(t, err)
	ext, ok := helloExtension(msg[5:], EXTENSION_SignatureAlgorithms)
	require.True(t, ok)
	assert.Equal(t, []byte{0x00, 0x02, 0x09, 0x05}, ext)
	assert.Equal(t, []string{"\x00\x1d", "\x00\x17"}, offeredGroups(msg[5:]))
	assert.Len(t, keys, 2)
	assert.Equal(t, []string{"\x13\x01", "\x13\x02", "\x13\x03"}, offeredCipherIDs(msg[5:]))

	// Measured: google.com:443, 2026-12-09, signed with its ECDSA
	// certificate (ecdsa_secp256r1_sha256) only once the ClientHello's
	// legacy_version was 0x0303; with 0x0304 it refused that scheme and
	// signed rsa_pss_rsae_sha256 offers only. openssl s_client -tls1_3
	// -sigalgs ecdsa_secp256r1_sha256 got ecdsa_secp256r1_sha256.
	assert.Equal(t, VERSIONS["tls1.2"], string(msg[9:11]), "legacy_version")
}

func TestHkdfExpandLabel(t *testing.T) {
	// Synthetic: the RFC 8448 section 3 test vector for the server handshake
	// traffic key and IV derived from its "s hs traffic" secret.
	secret := mustHex(t, "b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38")
	key, err := hkdfExpandLabel(tls13Suites["\x13\x01"].hash, secret, "key", nil, 16)
	require.NoError(t, err)
	assert.Equal(t, mustHex(t, "3fce516009c21727d0f2e4e86ee403bc"), key)
	iv, err := hkdfExpandLabel(tls13Suites["\x13\x01"].hash, secret, "iv", nil, 12)
	require.NoError(t, err)
	assert.Equal(t, mustHex(t, "5d313eb2671276ee13000b30"), iv)
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, ok := new(big.Int).SetString(s, 16)
	require.True(t, ok)
	return b.FillBytes(make([]byte, len(s)/2))
}

func TestReadCertificateVerify_Refusals(t *testing.T) {
	t.Run("plaintext alert", func(t *testing.T) {
		// Synthetic: crypto/tls and OpenSSL refuse a scheme they have no
		// certificate for with a handshake_failure alert before ServerHello.
		data := constructTLSMsg(CONTENT_TYPE_Alert, []byte{2, 0x28}, []byte(VERSIONS["tls1.2"]))
		got, err := readCertificateVerify(bytes.NewReader(data), nil, nil)
		require.NoError(t, err)
		assert.Equal(t, "", got)
	})

	t.Run("closed", func(t *testing.T) {
		// Synthetic: a server that closes the connection refuses too.
		got, err := readCertificateVerify(bytes.NewReader(nil), nil, nil)
		require.NoError(t, err)
		assert.Equal(t, "", got)
	})

	t.Run("HelloRetryRequest", func(t *testing.T) {
		// Synthetic: a retry request says nothing about the scheme.
		_, err := readCertificateVerify(bytes.NewReader(helloRetryRequest("\x11\xec")), nil, nil)
		assert.ErrorIs(t, err, errHelloRetry)
	})
}

func TestParseServerHello13_Malformed(t *testing.T) {
	// Synthetic: truncated and pre-1.3 ServerHello bodies are errors, never
	// panics.
	_, err := parseServerHello13(make([]byte, 10))
	assert.Error(t, err)

	tls12 := handshakeMsg(HANDSHAKE_TYPE_ServerHello, serverHello12("tls1.2", "\xc0\x2f"))
	_, err = parseServerHello13(append(tls12[4:], 0, 0))
	assert.Error(t, err)

	hrr := helloRetryRequest("\x11\xec")[9:]
	for i := 35; i < len(hrr); i++ {
		_, err := parseServerHello13(hrr[:i])
		assert.Error(t, err, "truncated at %d", i)
	}
}
