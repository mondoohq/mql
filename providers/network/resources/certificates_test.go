// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/network/resources/certificates"
)

func TestExtensionValueToReadableFormat(t *testing.T) {
	// ASN.1-encoded DNS name "example.com" for the SAN extension.
	sanValue, err := asn1.Marshal([]asn1.RawValue{
		{
			Tag:   asn1.TagIA5String, // TagIA5String is commonly used for DNS names
			Bytes: []byte("example.com"),
		},
	})
	if err != nil {
		t.Fatalf("Error marshaling test SAN value: %v", err)
	}

	testCases := []struct {
		name        string
		extension   pkix.Extension
		want        string
		expectError bool
	}{
		{
			name: "SubjectKeyIdentifier",
			extension: pkix.Extension{
				Id:    asn1.ObjectIdentifier{2, 5, 29, 14},
				Value: []byte{0x04, 0x04, 0xDE, 0xAD, 0xBE, 0xEF},
			},
			want:        "DE:AD:BE:EF",
			expectError: false,
		},
		{
			name: "SubjectAlternativeName",
			extension: pkix.Extension{
				Id:    asn1.ObjectIdentifier{2, 5, 29, 17},
				Value: sanValue,
			},
			want:        "example.com",
			expectError: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ExtensionValueToReadableFormat(tc.extension)
			if (err != nil) != tc.expectError {
				t.Errorf("ExtensionValueToReadableFormat() for test '%v' unexpected error = %v", tc.name, err)
				return
			}
			if got != tc.want {
				t.Errorf("ExtensionValueToReadableFormat() for test '%v' = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func certificatesResource(t *testing.T, pem string) *mqlCertificates {
	t.Helper()
	return &mqlCertificates{
		Pem: plugin.TValue[string]{Data: pem, State: plugin.StateIsSet},
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	return string(data)
}

// A bundle holding one certificate the parser rejects has to report that one
// skipped block instead of failing, otherwise a policy asserting on the trust
// store sees an error where 17 readable roots exist.
func TestCertificatesUnparseableCountsSkippedBlocks(t *testing.T) {
	good := readTestFile(t, "./certificates/testdata/ca-bundle.crt")
	bad := readTestFile(t, "./certificates/testdata/negative-serial.crt")

	c := certificatesResource(t, good+bad)
	skipped, err := c.unparseable()
	require.NoError(t, err)
	assert.Equal(t, int64(1), skipped)
}

// A clean bundle must report nothing skipped, so unparseable stays usable as
// the "the store was read completely" assertion.
func TestCertificatesUnparseableIsZeroForCleanBundle(t *testing.T) {
	c := certificatesResource(t, readTestFile(t, "./certificates/testdata/ca-bundle.crt"))

	skipped, err := c.unparseable()
	require.NoError(t, err)
	assert.Equal(t, int64(0), skipped)
}

// When nothing in the bundle parses, list must error rather than return an
// empty slice. An empty trust store reads as "no roots configured", which is a
// worse answer than a failure.
func TestCertificatesListErrorsWhenNothingParses(t *testing.T) {
	c := certificatesResource(t, readTestFile(t, "./certificates/testdata/negative-serial.crt"))

	list, err := c.list()
	require.Error(t, err)
	assert.Empty(t, list)

	skipped, err := c.unparseable()
	require.Error(t, err)
	assert.Equal(t, int64(0), skipped)
}

func TestPublicKeyBitSize(t *testing.T) {
	selfSigned := func(t *testing.T, pub, priv any) *x509.Certificate {
		t.Helper()
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1),
			Subject:      pkix.Name{CommonName: "bits.example.com"},
			NotBefore:    time.Unix(0, 0),
			NotAfter:     time.Unix(1<<31, 0),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	assert.Equal(t, int64(384), publicKeyBitSize(selfSigned(t, &ecKey.PublicKey, ecKey)))

	// Synthetic: ML-DSA certificates, which crypto/x509 parses from Go 1.27; no
	// target showed one. The size is the encoded public key, as for Ed25519.
	for _, tc := range []struct {
		params mldsa.Parameters
		bits   int64
	}{
		{mldsa.MLDSA44(), 10496},
		{mldsa.MLDSA65(), 15616},
		{mldsa.MLDSA87(), 20736},
	} {
		t.Run(tc.params.String(), func(t *testing.T) {
			key, err := mldsa.GenerateKey(tc.params)
			require.NoError(t, err)
			cert := selfSigned(t, key.Public(), key)
			assert.Equal(t, "ML-DSA", cert.PublicKeyAlgorithm.String())
			assert.Equal(t, tc.bits, publicKeyBitSize(cert))
		})
	}
}

func parseTestCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	certs, err := certificates.ParseCertsFromPEM(strings.NewReader(readTestFile(t, path)))
	require.NoError(t, err)
	require.Len(t, certs, 1)
	return certs[0]
}

// Measured: openssl 3.5.10 in alpine:3.22, 2026-12-03. The certificates under
// testdata/certificates were made there with `openssl req -x509` (the KEM and
// X25519 ones with `openssl x509 -new -force_pubkey`, signed by an ML-DSA-44
// CA). Algorithms and curves are what `openssl x509 -text -noout` printed. Bits
// for RSA and ECDSA are openssl's "Public-Key: (N bit)"; for the others they
// are the subjectPublicKey BIT STRING length `openssl asn1parse` printed, less
// the unused-bits byte, times 8.
func TestCertificateAlgorithms(t *testing.T) {
	for _, tc := range []struct {
		file      string
		algorithm string
		bits      int64
		curve     string
		signing   string
	}{
		{"ec-p256.pem", "ECDSA", 256, "P-256", "ECDSA-SHA256"},
		{"ec-p384.pem", "ECDSA", 384, "P-384", "ECDSA-SHA256"},
		{"ec-p521.pem", "ECDSA", 521, "P-521", "ECDSA-SHA256"},
		{"ed25519.pem", "Ed25519", 256, "Ed25519", "Ed25519"},
		{"ed448.pem", "Ed448", 456, "Ed448", "Ed448"},
		{"x25519.pem", "X25519", 256, "X25519", "ML-DSA-44"},
		{"mldsa65.pem", "ML-DSA", 15616, "", "ML-DSA-65"},
		{"mlkem512.pem", "ML-KEM-512", 6400, "", "ML-DSA-44"},
		{"mlkem768.pem", "ML-KEM-768", 9472, "", "ML-DSA-44"},
		{"mlkem1024.pem", "ML-KEM-1024", 12544, "", "ML-DSA-44"},
		{"slhdsa-sha2-128s.pem", "SLH-DSA-SHA2-128s", 256, "", "SLH-DSA-SHA2-128s"},
		{"slhdsa-shake-128f.pem", "SLH-DSA-SHAKE-128f", 256, "", "SLH-DSA-SHAKE-128f"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			cert := parseTestCert(t, "./testdata/certificates/"+tc.file)
			pub := publicKeyOf(cert)
			assert.Equal(t, tc.algorithm, pub.algorithm)
			assert.Equal(t, tc.bits, pub.bits)
			assert.Equal(t, tc.curve, pub.curve)
			assert.Equal(t, tc.signing, signingAlgorithmOf(cert))
		})
	}
}

// Measured: openssl 3.5.10 in alpine:3.22, 2026-12-03. crypto/x509 rejects
// brainpool curves, so such a certificate is skipped like any other block it
// cannot parse.
func TestCertificateBrainpoolIsUnparseable(t *testing.T) {
	_, err := certificates.ParseCertsFromPEM(strings.NewReader(readTestFile(t, "./testdata/certificates/brainpoolp256r1.pem")))
	require.Error(t, err)
}

// Measured: openssl 3.5.10 in alpine:3.22, 2026-12-03. The curve is null, not
// an empty string, for keys that have none.
func TestCertificatePublicKeyCurveNullState(t *testing.T) {
	for _, tc := range []struct {
		file  string
		curve string
	}{
		{"ec-p384.pem", "P-384"},
		{"mlkem768.pem", ""},
		{"slhdsa-sha2-128s.pem", ""},
	} {
		t.Run(tc.file, func(t *testing.T) {
			c := &mqlCertificate{
				Pem: plugin.TValue[string]{Data: readTestFile(t, "./testdata/certificates/"+tc.file), State: plugin.StateIsSet},
			}
			require.NoError(t, c.getGoCert())
			assert.Equal(t, tc.curve == "", c.PublicKeyCurve.State&plugin.StateIsNull != 0)
			assert.Equal(t, tc.curve, c.PublicKeyCurve.Data)
		})
	}
}

// syntheticCert builds an unsigned certificate whose subjectPublicKeyInfo and
// signatureAlgorithm carry the given OIDs, for algorithms openssl 3.5 cannot
// produce. crypto/x509 does not check the signature when parsing.
func syntheticCert(t *testing.T, keyOID, sigOID asn1.ObjectIdentifier, keyLen int) *x509.Certificate {
	t.Helper()
	name, err := asn1.Marshal(pkix.Name{CommonName: "synthetic.example.com"}.ToRDNSequence())
	require.NoError(t, err)
	sigAlg := pkix.AlgorithmIdentifier{Algorithm: sigOID}
	type validity struct{ NotBefore, NotAfter time.Time }
	type spki struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}
	tbs, err := asn1.Marshal(struct {
		Version   int `asn1:"optional,explicit,default:0,tag:0"`
		Serial    *big.Int
		SigAlg    pkix.AlgorithmIdentifier
		Issuer    asn1.RawValue
		Validity  validity
		Subject   asn1.RawValue
		PublicKey spki
	}{
		Version:  2,
		Serial:   big.NewInt(1),
		SigAlg:   sigAlg,
		Issuer:   asn1.RawValue{FullBytes: name},
		Validity: validity{time.Unix(0, 0).UTC(), time.Unix(1<<31-1, 0).UTC()},
		Subject:  asn1.RawValue{FullBytes: name},
		PublicKey: spki{
			Algorithm: pkix.AlgorithmIdentifier{Algorithm: keyOID},
			PublicKey: asn1.BitString{Bytes: make([]byte, keyLen), BitLength: keyLen * 8},
		},
	})
	require.NoError(t, err)
	der, err := asn1.Marshal(struct {
		TBS       asn1.RawValue
		SigAlg    pkix.AlgorithmIdentifier
		Signature asn1.BitString
	}{
		TBS:       asn1.RawValue{FullBytes: tbs},
		SigAlg:    sigAlg,
		Signature: asn1.BitString{Bytes: []byte{0}, BitLength: 8},
	})
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestCertificateAlgorithmsSynthetic(t *testing.T) {
	oid := func(s ...int) asn1.ObjectIdentifier { return asn1.ObjectIdentifier(s) }
	for _, tc := range []struct {
		name      string
		keyOID    asn1.ObjectIdentifier
		sigOID    asn1.ObjectIdentifier
		keyLen    int
		algorithm string
		bits      int64
		curve     string
		signing   string
	}{
		// Synthetic: composite ML-DSA (RFC 10073), which openssl 3.5 does not
		// implement; no target showed this. The key is ML-DSA-65 (1952 bytes)
		// followed by an uncompressed P-256 point (65 bytes).
		{
			name:      "composite MLDSA65-ECDSA-P256-SHA512",
			keyOID:    oid(1, 3, 6, 1, 5, 5, 7, 6, 45),
			sigOID:    oid(1, 3, 6, 1, 5, 5, 7, 6, 45),
			keyLen:    1952 + 65,
			algorithm: "MLDSA65-ECDSA-P256-SHA512",
			bits:      (1952 + 65) * 8,
			signing:   "MLDSA65-ECDSA-P256-SHA512",
		},
		// Synthetic: first and last composite ML-DSA OIDs of RFC 10073; no
		// target showed this.
		{
			name:      "composite MLDSA44-RSA2048-PSS-SHA256",
			keyOID:    oid(1, 3, 6, 1, 5, 5, 7, 6, 37),
			sigOID:    oid(1, 3, 6, 1, 5, 5, 7, 6, 37),
			keyLen:    1312 + 270,
			algorithm: "MLDSA44-RSA2048-PSS-SHA256",
			bits:      (1312 + 270) * 8,
			signing:   "MLDSA44-RSA2048-PSS-SHA256",
		},
		{
			name:      "composite MLDSA87-ECDSA-P521-SHA512",
			keyOID:    oid(1, 3, 6, 1, 5, 5, 7, 6, 54),
			sigOID:    oid(1, 3, 6, 1, 5, 5, 7, 6, 54),
			keyLen:    2592 + 133,
			algorithm: "MLDSA87-ECDSA-P521-SHA512",
			bits:      (2592 + 133) * 8,
			signing:   "MLDSA87-ECDSA-P521-SHA512",
		},
		// Synthetic: SLH-DSA-SHAKE-256f key (64 bytes) signed with
		// SLH-DSA-SHA2-192s, the last and a middle OID of RFC 9909; no target
		// showed this.
		{
			name:      "SLH-DSA-SHAKE-256f",
			keyOID:    oid(2, 16, 840, 1, 101, 3, 4, 3, 31),
			sigOID:    oid(2, 16, 840, 1, 101, 3, 4, 3, 22),
			keyLen:    64,
			algorithm: "SLH-DSA-SHAKE-256f",
			bits:      512,
			signing:   "SLH-DSA-SHA2-192s",
		},
		// Synthetic: X448 key (56 bytes, RFC 8410); no target showed this.
		{
			name:      "X448",
			keyOID:    oid(1, 3, 101, 111),
			sigOID:    oid(1, 3, 101, 113),
			keyLen:    56,
			algorithm: "X448",
			bits:      448,
			curve:     "X448",
			signing:   "Ed448",
		},
		// Synthetic: an algorithm nothing here recognizes reads as its OID,
		// not as crypto/x509's "0"; no target showed this.
		{
			name:      "unknown",
			keyOID:    oid(1, 2, 3, 4),
			sigOID:    oid(1, 2, 3, 5),
			keyLen:    16,
			algorithm: "1.2.3.4",
			bits:      0,
			signing:   "1.2.3.5",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := syntheticCert(t, tc.keyOID, tc.sigOID, tc.keyLen)
			pub := publicKeyOf(cert)
			assert.Equal(t, tc.algorithm, pub.algorithm)
			assert.Equal(t, tc.bits, pub.bits)
			assert.Equal(t, tc.curve, pub.curve)
			assert.Equal(t, tc.signing, signingAlgorithmOf(cert))
		})
	}
}

// Measured: OpenSSL 4.1.1, 2026-12-24, on the certificates in
// testdata/certificates:
// `openssl x509 -in <file> -pubkey -noout | openssl pkey -pubin -outform DER | sha256sum`.
// Fails if the digest is taken over anything but the subjectPublicKeyInfo
// bytes of the certificate (the whole certificate, the bare key bits, a
// re-encoding of the parsed key, which crypto/x509 cannot produce for ML-KEM,
// SLH-DSA, Ed448 or X25519 keys), or is not lowercase hex.
func TestCertificateSpkiSha256(t *testing.T) {
	for _, tc := range []struct {
		file string
		want string
	}{
		{"ec-p256.pem", "0992e156863a8da0820a01c56bc59a71305855a80c38c278342b339afa95472e"},
		{"ed25519.pem", "ee165d65d0f01136edbcb05ee5c2c0c72cd3f582803ff1e0db4d1f0e9ec762f3"},
		{"ed448.pem", "29fb4dbac4c89d67f56a3555ddf7d15053ee4c4e2ef7fb9eea63e72187b778e4"},
		{"x25519.pem", "4b7d489a4811e75c14056e34c74f4e9fde216b8d2ae63822768505341b553fc3"},
		{"mldsa65.pem", "2932ae8cb688b83e6d9ce4b8702d077828e03845126998df890ce5cb48ebc69e"},
		{"mlkem768.pem", "b9a4e8c892b17c6b2a6610c97f605a507d11b548d21a91b0b762b3cdd3c8c9af"},
		{"slhdsa-sha2-128s.pem", "5b719391489cf52c6b017c0678634f63fec6efd49d50b37af4864983601fb82f"},
	} {
		t.Run(tc.file, func(t *testing.T) {
			c := &mqlCertificate{
				Pem: plugin.TValue[string]{Data: readTestFile(t, "./testdata/certificates/"+tc.file), State: plugin.StateIsSet},
			}
			// the accessor fills the field the runtime reads
			_, err := c.spkiSha256()
			require.NoError(t, err)
			assert.Equal(t, tc.want, c.SpkiSha256.Data)
			assert.Zero(t, c.SpkiSha256.State&plugin.StateIsNull)
		})
	}
}

// Synthetic (generated): a renewed certificate that keeps its key has the
// same value, a certificate for another key does not, although the
// certificates' own fingerprints all differ.
func TestCertificateSpkiSha256IdentifiesTheKey(t *testing.T) {
	issue := func(key *ecdsa.PrivateKey, serial int64) *x509.Certificate {
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: "www.example.com"},
			NotBefore:    time.Unix(0, 0),
			NotAfter:     time.Unix(1<<31-1, 0),
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		require.NoError(t, err)
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		return cert
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	first, renewed, other := issue(key, 1), issue(key, 2), issue(otherKey, 3)
	assert.NotEqual(t, certificates.Fingerprints(first)["sha256"], certificates.Fingerprints(renewed)["sha256"])
	assert.Equal(t, certificates.SPKISha256(first), certificates.SPKISha256(renewed))
	assert.NotEqual(t, certificates.SPKISha256(first), certificates.SPKISha256(other))
	assert.NotEqual(t, certificates.Fingerprints(first)["sha256"], certificates.SPKISha256(first))
}
