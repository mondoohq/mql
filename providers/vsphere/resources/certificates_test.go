// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"crypto/dsa" //nolint:staticcheck // DSA keys are only measured, never used
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vmware/govmomi/vapi/rest"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/soap"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// selfSignedCert issues a certificate for pub, signed by priv, and parses it
// back so the public key fields are what crypto/x509 decodes from the DER.
func selfSignedCert(t *testing.T, pub, priv any) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "vcenter.example.com"},
		NotBefore:    time.Unix(0, 0),
		NotAfter:     time.Unix(1<<31, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// Synthetic: certificates generated locally for each key type; no vCenter
// was available to read real ones from.
func TestCertPublicKey(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	require.NoError(t, err)
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	mlKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)

	tests := []struct {
		name string
		cert *x509.Certificate
		algo string
		bits int64
	}{
		{"RSA 3072", selfSignedCert(t, &rsaKey.PublicKey, rsaKey), "RSA", 3072},
		{"ECDSA P-256", selfSignedCert(t, &p256.PublicKey, p256), "ECDSA", 256},
		{"ECDSA P-384", selfSignedCert(t, &p384.PublicKey, p384), "ECDSA", 384},
		{"Ed25519", selfSignedCert(t, edPub, edPriv), "Ed25519", 256},
		{"ML-DSA-65", selfSignedCert(t, mlKey.Public(), mlKey), "ML-DSA", 15616},
		// crypto/x509 cannot issue a DSA certificate, so this one is built
		// directly with the fields a parsed DSA certificate carries.
		{"DSA 2048", &x509.Certificate{
			PublicKeyAlgorithm: x509.DSA,
			PublicKey:          &dsa.PublicKey{Parameters: dsa.Parameters{P: new(big.Int).Lsh(big.NewInt(1), 2047)}},
		}, "DSA", 2048},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			algo := certPublicKeyAlgorithm(tc.cert)
			require.NotNil(t, algo)
			assert.Equal(t, tc.algo, *algo)
			bits := certPublicKeyBits(tc.cert)
			require.NotNil(t, bits)
			assert.Equal(t, tc.bits, *bits)
		})
	}

	t.Run("unrecognized key is null", func(t *testing.T) {
		// What crypto/x509 leaves behind for a key algorithm it does not know.
		cert := &x509.Certificate{PublicKeyAlgorithm: x509.UnknownPublicKeyAlgorithm}
		assert.Nil(t, certPublicKeyAlgorithm(cert))
		assert.Nil(t, certPublicKeyBits(cert))
	})
}

// Synthetic: a certificate API that answers, refuses, lacks or fails single
// endpoints; no vCenter showed these.
func TestReadCertificates(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: selfSignedCert(t, key.Public(), key).Raw}))
	bodies := map[string]any{
		certPathTLS:                    map[string]any{"cert": cert},
		certPathSigning:                map[string]any{"active_cert_chain": map[string]any{"cert_chain": []string{cert}}},
		certPathTrustRoots:             []string{"root-1"},
		certPathTrustRoots + "/root-1": map[string]any{"cert_chain": map[string]any{"cert_chain": []string{cert}}},
	}
	// read serves bodies, with the given status in place of single endpoints.
	read := func(statuses map[string]int) ([]vcenterCertificate, error) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if status, ok := statuses[r.URL.Path]; ok {
				w.WriteHeader(status)
				return
			}
			assert.NoError(t, json.NewEncoder(w).Encode(bodies[r.URL.Path]))
		}))
		defer srv.Close()
		u, err := url.Parse(srv.URL)
		require.NoError(t, err)
		rc := rest.NewClient(&vim25.Client{Client: soap.NewClient(u, true)})
		return readCertificates(func(path string, out any) error { return restGet(context.Background(), rc, path, out) })
	}

	certs, err := read(nil)
	require.NoError(t, err)
	var types []string
	for _, c := range certs {
		types = append(types, c.certType)
	}
	assert.Equal(t, []string{"MACHINE_SSL_CERT", "SIGNING_CERT", "VMCA_ROOT"}, types)

	// One failing endpoint is enough: the list would be short without a sign.
	for path := range bodies {
		certs, err = read(map[string]int{path: http.StatusForbidden})
		assert.Nil(t, certs, path)
		assert.ErrorIs(t, err, llx.ErrForbidden, path)
		_, err = read(map[string]int{path: http.StatusInternalServerError})
		assert.Error(t, err, path)
	}

	certs, err = read(map[string]int{certPathSigning: http.StatusNotFound})
	require.NoError(t, err)
	assert.Len(t, certs, 2, "a vCenter without the signing endpoint")

	_, err = read(map[string]int{
		certPathTLS: http.StatusNotFound, certPathSigning: http.StatusNotFound, certPathTrustRoots: http.StatusNotFound,
	})
	assert.ErrorIs(t, err, llx.ErrNotApplicable)
}

func TestRefusedCertificates(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
	refusal := llx.Forbidden(errors.New("no"))

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
	var field plugin.TValue[[]any]
	_, err := refusedCertificates(refusal, &field)
	require.NoError(t, err)
	assert.True(t, field.IsNull(), "null, not an empty list")
	_, err = refusedCertificates(errors.New("connection reset"), &plugin.TValue[[]any]{})
	assert.Error(t, err)

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	_, err = refusedCertificates(refusal, &plugin.TValue[[]any]{})
	assert.ErrorIs(t, err, llx.ErrForbidden)
}
