// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/shadowscatcher/shodan/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
)

// Synthetic: a host with TLS on TCP 443 and DTLS on UDP 443; no target showed
// this. Both banners share ip and port, so the transport must keep their tls
// and cert resources apart in the resource cache.
func TestBuildTlsResourceKeyedByTransport(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}

	tcp := &models.SSL{
		Versions: []string{"TLSv1.3", "-TLSv1.0"},
		Cipher:   models.SslCipher{Name: "TLS_AES_256_GCM_SHA384", Bits: 256, Version: "TLSv1.3"},
	}
	tcp.Cert.Subject.CN = "tcp.example.com"
	tcp.Cert.Fingerprint.SHA1 = "aaaa"

	udp := &models.SSL{
		Versions: []string{"DTLSv1.2"},
		Cipher:   models.SslCipher{Name: "ECDHE-RSA-AES128-GCM-SHA256", Bits: 128, Version: "DTLSv1.2"},
	}
	udp.Cert.Subject.CN = "udp.example.com"
	udp.Cert.Fingerprint.SHA1 = "bbbb"

	tcpRes, err := buildTlsResource(runtime, "192.0.2.1", 443, "tcp", tcp)
	require.NoError(t, err)
	udpRes, err := buildTlsResource(runtime, "192.0.2.1", 443, "udp", udp)
	require.NoError(t, err)

	assert.Equal(t, "TLS_AES_256_GCM_SHA384", tcpRes.CipherName.Data)
	assert.Equal(t, "ECDHE-RSA-AES128-GCM-SHA256", udpRes.CipherName.Data)
	assert.Equal(t, []any{"DTLSv1.2"}, udpRes.Versions.Data)
	assert.False(t, udpRes.Tlsv13.Data)

	require.NotNil(t, tcpRes.Cert.Data)
	require.NotNil(t, udpRes.Cert.Data)
	assert.Equal(t, "tcp.example.com", tcpRes.Cert.Data.SubjectCN.Data)
	assert.Equal(t, "udp.example.com", udpRes.Cert.Data.SubjectCN.Data)
}

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  string
	sha  string
}

// newTestCert issues a certificate for cn, signed by parent, or self-signed
// when parent is nil.
func newTestCert(t *testing.T, cn string, isCA bool, parent *testCert) testCert {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
	}
	signer, signerKey := tmpl, key
	if parent != nil {
		signer, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	sum := sha256.Sum256(der)
	return testCert{
		cert: cert,
		key:  key,
		pem:  string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		sha:  hex.EncodeToString(sum[:]),
	}
}

func TestChainCertificate(t *testing.T) {
	// Synthetic: certificates generated in the test; no Shodan token was
	// available to record a banner.
	ca := newTestCert(t, "Example Root CA", true, nil)
	leaf := newTestCert(t, "www.example.com", false, &ca)
	chain := []string{leaf.pem, ca.pem}

	t.Run("leaf by fingerprint", func(t *testing.T) {
		got, cert := chainCertificate(chain, leaf.sha)
		assert.Equal(t, leaf.pem, got)
		require.NotNil(t, cert)
		assert.Equal(t, "www.example.com", cert.Subject.CommonName)
	})

	t.Run("upper case fingerprint with colons", func(t *testing.T) {
		var parts []string
		for i := 0; i < len(ca.sha); i += 2 {
			parts = append(parts, strings.ToUpper(ca.sha[i:i+2]))
		}
		got, cert := chainCertificate(chain, strings.Join(parts, ":"))
		assert.Equal(t, ca.pem, got)
		require.NotNil(t, cert)
		assert.Equal(t, "Example Root CA", cert.Subject.CommonName)
	})

	t.Run("one entry holding the whole bundle", func(t *testing.T) {
		got, _ := chainCertificate([]string{leaf.pem + ca.pem}, ca.sha)
		assert.Equal(t, ca.pem, got)
	})

	t.Run("no matching entry", func(t *testing.T) {
		got, cert := chainCertificate([]string{ca.pem}, leaf.sha)
		assert.Empty(t, got)
		assert.Nil(t, cert)
	})

	t.Run("empty fingerprint", func(t *testing.T) {
		got, cert := chainCertificate(chain, "")
		assert.Empty(t, got)
		assert.Nil(t, cert)
	})

	t.Run("entries that are not PEM are skipped", func(t *testing.T) {
		got, _ := chainCertificate([]string{"not a certificate", leaf.pem}, leaf.sha)
		assert.Equal(t, leaf.pem, got)
	})

	t.Run("matching block that does not parse", func(t *testing.T) {
		der := []byte{0x30, 0x03, 0x02, 0x01, 0x01}
		sum := sha256.Sum256(der)
		bad := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		got, cert := chainCertificate([]string{bad}, hex.EncodeToString(sum[:]))
		assert.Equal(t, bad, got)
		assert.Nil(t, cert)
	})
}

func TestIsSelfSigned(t *testing.T) {
	// Synthetic: certificates generated in the test.
	self := newTestCert(t, "router.local", false, nil)
	assert.True(t, isSelfSigned(self.cert))

	ca := newTestCert(t, "Example Root CA", true, nil)
	leaf := newTestCert(t, "www.example.com", false, &ca)
	assert.True(t, isSelfSigned(ca.cert))
	assert.False(t, isSelfSigned(leaf.cert))

	// A leaf whose subject repeats its issuer's name but whose signature
	// comes from the issuer's key is not self-signed, though the CN
	// comparison says it is.
	device := newTestCert(t, "device", true, nil)
	sameName := newTestCert(t, "device", false, &device)
	assert.Equal(t, sameName.cert.RawSubject, sameName.cert.RawIssuer)
	assert.False(t, isSelfSigned(sameName.cert))

	// Synthetic: a signature algorithm Go parses but does not implement
	// (SLH-DSA, composite ML-DSA, Ed448) reaches CheckSignature as
	// UnknownSignatureAlgorithm, which returns ErrUnsupportedAlgorithm. The
	// test sets the field on generated certificates to take that path.
	unsupported := func(c testCert) *x509.Certificate {
		cp := *c.cert
		cp.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
		return &cp
	}
	// A self-signed root with an algorithm Go cannot verify is still
	// self-signed, from its names.
	assert.True(t, isSelfSigned(unsupported(ca)))
	// A same-name certificate issued by another key is not, because its
	// authority key identifier names the issuer's key, not its own. Go omits
	// the authority key identifier when subject and issuer names match, so
	// the identifiers other issuers write are set on the copy.
	other := unsupported(sameName)
	other.AuthorityKeyId = device.cert.SubjectKeyId
	other.SubjectKeyId = []byte{0x01, 0x02, 0x03}
	require.NotEmpty(t, other.AuthorityKeyId)
	assert.False(t, isSelfSigned(other))
	// With matching identifiers it is self-signed.
	own := unsupported(sameName)
	own.AuthorityKeyId = []byte{0x01, 0x02, 0x03}
	own.SubjectKeyId = []byte{0x01, 0x02, 0x03}
	assert.True(t, isSelfSigned(own))
}

func TestBuildCertResourceSelfSigned(t *testing.T) {
	// Synthetic: a CA-issued leaf whose subject CN repeats its issuer's CN.
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	device := newTestCert(t, "device", true, nil)
	leaf := newTestCert(t, "device", false, &device)

	ssl := &models.SSL{Chain: []string{leaf.pem, device.pem}}
	ssl.Cert.Subject.CN = "device"
	ssl.Cert.Issuer.CN = "device"
	ssl.Cert.Fingerprint.SHA256 = leaf.sha

	res, err := buildTlsResource(runtime, "192.0.2.2", 443, "tcp", ssl)
	require.NoError(t, err)
	assert.Equal(t, []any{leaf.pem, device.pem}, res.Chain.Data)
	require.NotNil(t, res.Cert.Data)
	assert.False(t, res.Cert.Data.SelfSigned.Data)
	assert.Equal(t, leaf.pem, res.Cert.Data.leafPEM)

	// Without the chain, only the names can be compared.
	noChain := &models.SSL{}
	noChain.Cert = ssl.Cert
	noChain.Cert.Fingerprint.SHA256 = "00"
	res, err = buildTlsResource(runtime, "192.0.2.3", 443, "tcp", noChain)
	require.NoError(t, err)
	assert.True(t, res.Cert.Data.SelfSigned.Data)
	assert.Empty(t, res.Cert.Data.leafPEM)
}

func TestJoinPEMChain(t *testing.T) {
	// Synthetic: chain entries with surrounding whitespace and blanks.
	got := joinPEMChain([]any{"\n-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n", "", "  ", "-----BEGIN CERTIFICATE-----\nBB\n-----END CERTIFICATE-----"})
	assert.Equal(t, "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nBB\n-----END CERTIFICATE-----\n", got)
	assert.Empty(t, joinPEMChain(nil))
}
