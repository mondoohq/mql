// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testCertDER builds a self-signed certificate with the given common name.
func testCertDER(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

// pemCommonNames parses a PEM bundle and returns the common names in order.
func pemCommonNames(t *testing.T, bundle string) []string {
	t.Helper()
	names := []string{}
	rest := []byte(bundle)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		require.Equal(t, "CERTIFICATE", block.Type)
		cert, err := x509.ParseCertificate(block.Bytes)
		require.NoError(t, err)
		names = append(names, cert.Subject.CommonName)
	}
	return names
}

func TestX5cToPem(t *testing.T) {
	// Synthetic: certificates generated here; no Okta org was available to
	// read a real x5c chain from. The encoding follows RFC 7517 section 4.7.
	leaf := testCertDER(t, "leaf")
	issuer := testCertDER(t, "issuer")
	leafB64 := base64.StdEncoding.EncodeToString(leaf)
	issuerB64 := base64.StdEncoding.EncodeToString(issuer)

	t.Run("chain keeps its order, leaf first", func(t *testing.T) {
		bundle, skipped := x5cToPem([]string{leafB64, issuerB64})
		assert.Equal(t, 0, skipped)
		assert.Equal(t, []string{"leaf", "issuer"}, pemCommonNames(t, bundle))
	})

	t.Run("line-wrapped entry decodes", func(t *testing.T) {
		wrapped := leafB64[:40] + "\n" + leafB64[40:80] + "\r\n " + leafB64[80:]
		bundle, skipped := x5cToPem([]string{wrapped})
		assert.Equal(t, 0, skipped)
		assert.Equal(t, []string{"leaf"}, pemCommonNames(t, bundle))
	})

	t.Run("unpadded entry decodes", func(t *testing.T) {
		bundle, skipped := x5cToPem([]string{strings.TrimRight(base64.StdEncoding.EncodeToString(leaf[:len(leaf)-1]), "=")})
		assert.Equal(t, 0, skipped)
		assert.NotEmpty(t, bundle)
	})

	t.Run("entry that is not base64 is skipped and counted, the rest survives", func(t *testing.T) {
		bundle, skipped := x5cToPem([]string{"not*base64!", issuerB64})
		assert.Equal(t, 1, skipped)
		assert.Equal(t, []string{"issuer"}, pemCommonNames(t, bundle))
	})

	t.Run("empty chain and empty entries give an empty bundle", func(t *testing.T) {
		bundle, skipped := x5cToPem(nil)
		assert.Empty(t, bundle)
		assert.Equal(t, 0, skipped)

		bundle, skipped = x5cToPem([]string{"", "  "})
		assert.Empty(t, bundle)
		assert.Equal(t, 0, skipped)
	})
}

func TestOktaStringList(t *testing.T) {
	assert.Equal(t, []string{"a", "b"}, oktaStringList([]any{"a", 1, nil, "b"}))
	assert.Empty(t, oktaStringList(nil))
}
