// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	casclient "github.com/alibabacloud-go/cas-20200407/v4/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func decodeCasDetail(t *testing.T, body string) *casclient.GetUserCertificateDetailResponseBody {
	t.Helper()
	var res casclient.GetUserCertificateDetailResponseBody
	require.NoError(t, json.Unmarshal([]byte(body), &res))
	return &res
}

func TestCasContentFromDetail(t *testing.T) {
	t.Run("uploaded certificate with key", func(t *testing.T) {
		// Synthetic: shaped after the GetUserCertificateDetail API reference;
		// no target showed this.
		c := casContentFromDetail(decodeCasDetail(t, `{"Cert":"-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----","Key":"-----BEGIN RSA PRIVATE KEY-----\nBBB\n-----END RSA PRIVATE KEY-----"}`))
		assert.Equal(t, "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----", c.cert)
		assert.True(t, c.hasPrivateKey)
		// the key text never reaches the kept content
		assert.NotContains(t, c.cert, "PRIVATE KEY")
	})

	t.Run("certificate without key", func(t *testing.T) {
		// Synthetic: no target showed this.
		c := casContentFromDetail(decodeCasDetail(t, `{"Cert":"CERT","Key":""}`))
		assert.Equal(t, "CERT", c.cert)
		assert.False(t, c.hasPrivateKey)
	})

	t.Run("ShangMi certificate uses the signing certificate", func(t *testing.T) {
		// Synthetic: SM2 certificates carry SignCert/SignPrivateKey and
		// EncryptCert/EncryptPrivateKey instead of Cert/Key; no target showed this.
		c := casContentFromDetail(decodeCasDetail(t, `{"SignCert":"SIGN","EncryptCert":"ENC","SignPrivateKey":"K1","EncryptPrivateKey":"K2"}`))
		assert.Equal(t, "SIGN", c.cert)
		assert.True(t, c.hasPrivateKey)
	})

	t.Run("only an encryption key stored", func(t *testing.T) {
		// Synthetic: no target showed this.
		c := casContentFromDetail(decodeCasDetail(t, `{"SignCert":"SIGN","EncryptPrivateKey":"K2"}`))
		assert.True(t, c.hasPrivateKey)
	})

	t.Run("absent detail", func(t *testing.T) {
		// Synthetic: no target showed this.
		c := casContentFromDetail(nil)
		assert.Equal(t, "", c.cert)
		assert.False(t, c.hasPrivateKey)
		c = casContentFromDetail(decodeCasDetail(t, `{}`))
		assert.Equal(t, "", c.cert)
		assert.False(t, c.hasPrivateKey)
	})
}

func TestCasContentFromDetailOwner(t *testing.T) {
	// Synthetic: OwnerUserId as the GetUserCertificateDetail reference
	// documents it; no target showed this.
	c := casContentFromDetail(decodeCasDetail(t, `{"Cert":"CERT","OwnerUserId":1234567890123456}`))
	assert.Equal(t, new(int64(1234567890123456)), c.ownerUserID)

	// Synthetic: no target showed this.
	assert.Nil(t, casContentFromDetail(decodeCasDetail(t, `{"Cert":"CERT"}`)).ownerUserID)
	assert.Nil(t, casContentFromDetail(nil).ownerUserID)
}
