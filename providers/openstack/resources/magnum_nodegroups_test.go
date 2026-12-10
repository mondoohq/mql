// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// csrBlockPEM is a PEM block that is not a certificate, used to check that the
// parser skips past one. Its body is not a real signing request; the parser
// never decodes a block it skips, and a well-formed one would only be a
// credential-shaped string for a scanner to flag.
const csrBlockPEM = "-----BEGIN CERTIFICATE REQUEST-----\nZm9v\n-----END CERTIFICATE REQUEST-----\n"

// testCertificatePEM builds a self-signed certificate and returns it PEM
// encoded, so the parser is exercised against a real certificate rather than a
// checked-in fixture that would eventually expire.
func testCertificatePEM(t *testing.T, subject string, notAfter time.Time) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: subject},
		NotBefore:    notAfter.Add(-24 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestParseCertificatePEM(t *testing.T) {
	expiry := time.Date(2030, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("single certificate", func(t *testing.T) {
		cert, err := parseCertificatePEM(testCertificatePEM(t, "kubernetes-ca", expiry))
		require.NoError(t, err)
		require.NotNil(t, cert)
		assert.Equal(t, "kubernetes-ca", cert.Subject.CommonName)
		assert.Equal(t, expiry.Unix(), cert.NotAfter.Unix())
	})

	// Magnum returns a signing request alongside the certificate, so a bundle
	// can lead with one. Its block type starts with "CERTIFICATE" without being
	// a certificate, which is what makes it the useful case to skip past: it
	// proves the block type is matched exactly rather than by prefix.
	t.Run("first certificate of a bundle", func(t *testing.T) {
		bundle := csrBlockPEM +
			testCertificatePEM(t, "kubernetes-ca", expiry) +
			testCertificatePEM(t, "intermediate", expiry.Add(24*time.Hour))
		cert, err := parseCertificatePEM(bundle)
		require.NoError(t, err)
		require.NotNil(t, cert)
		assert.Equal(t, "kubernetes-ca", cert.Subject.CommonName)
	})

	// A cluster whose authority is withheld reports nothing rather than failing
	// the whole query.
	t.Run("no certificate block", func(t *testing.T) {
		for _, raw := range []string{"", "not pem at all", csrBlockPEM} {
			cert, err := parseCertificatePEM(raw)
			require.NoError(t, err)
			assert.Nil(t, cert)
		}
	})

	// A block that claims to be a certificate but is not must be reported, not
	// silently treated as absent.
	t.Run("malformed certificate block", func(t *testing.T) {
		cert, err := parseCertificatePEM("-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n")
		require.Error(t, err)
		assert.Nil(t, cert)
	})
}

func TestCertificatePEM(t *testing.T) {
	// Synthetic: a bundle that leads with a signing request; only the
	// certificate block may reach the certificate resource.
	expiry := time.Date(2030, 6, 1, 12, 0, 0, 0, time.UTC)
	cert, err := parseCertificatePEM(csrBlockPEM + testCertificatePEM(t, "kubernetes-ca", expiry))
	require.NoError(t, err)
	require.NotNil(t, cert)

	out := certificatePEM(cert)
	assert.Equal(t, 1, strings.Count(out, "-----BEGIN "))
	assert.NotContains(t, out, "CERTIFICATE REQUEST")
	block, rest := pem.Decode([]byte(out))
	require.NotNil(t, block)
	assert.Equal(t, "CERTIFICATE", block.Type)
	assert.Equal(t, cert.Raw, block.Bytes)
	assert.Empty(t, rest)
}

func magnumClient(t *testing.T, handler http.HandlerFunc) *gophercloud.ServiceClient {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return &gophercloud.ServiceClient{
		ProviderClient: &gophercloud.ProviderClient{HTTPClient: *srv.Client()},
		Endpoint:       srv.URL + "/",
		Type:           "container-infra",
	}
}

func TestFetchCertificateAuthority(t *testing.T) {
	expiry := time.Date(2030, 6, 1, 12, 0, 0, 0, time.UTC)

	t.Run("returns the parsed authority", func(t *testing.T) {
		// Synthetic: body shaped like Magnum's GET /v1/certificates/{cluster}
		// response (cluster_uuid, bay_uuid, links, pem) with a generated CA.
		var gotPath string
		client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			body, _ := json.Marshal(map[string]any{
				"cluster_uuid": "c1",
				"bay_uuid":     "c1",
				"links":        []any{},
				"pem":          testCertificatePEM(t, "kubernetes-ca", expiry),
			})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(body)
		})
		cert, err := fetchCertificateAuthority(context.Background(), client, "c1")
		require.NoError(t, err)
		require.NotNil(t, cert)
		assert.Equal(t, "/certificates/c1", gotPath)
		assert.Equal(t, "kubernetes-ca", cert.Subject.CommonName)
		assert.Equal(t, x509.ECDSA, cert.PublicKeyAlgorithm)
	})

	// Synthetic: a caller without access to the cluster's credentials.
	t.Run("refused authority is null", func(t *testing.T) {
		client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
		})
		cert, err := fetchCertificateAuthority(context.Background(), client, "c1")
		require.NoError(t, err)
		assert.Nil(t, cert)
	})

	// Synthetic: a server fault must surface, not read as no authority.
	t.Run("server error is an error", func(t *testing.T) {
		client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		})
		cert, err := fetchCertificateAuthority(context.Background(), client, "c1")
		require.Error(t, err)
		assert.Nil(t, cert)
	})
}
