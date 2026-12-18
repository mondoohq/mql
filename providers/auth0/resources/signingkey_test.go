// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: a self-signed RSA-2048 certificate generated with openssl for
// these tests; no Auth0 tenant was available to read real keys from.
const testSigningKeyCert = "-----BEGIN CERTIFICATE-----\nMIIDDDCCAfSgAwIBAgIUXa2wE1T+6uJi2T+eA8Lr8KTUxKMwDQYJKoZIhvcNAQEL\nBQAwJjEkMCIGA1UEAwwbZXhhbXBsZS10ZW5hbnQudXMuYXV0aDAuY29tMB4XDTI2\nMTIxMDA2MDk0NloXDTM2MTIwNzA2MDk0NlowJjEkMCIGA1UEAwwbZXhhbXBsZS10\nZW5hbnQudXMuYXV0aDAuY29tMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKC\nAQEApRzgUO86Dfh7o4C+FBdQwAHIJr+Ww2lYgH6r72fN+bFTFzK8cIPhFcUXyn7f\nFakS7XWPTFu/gGcvT0z8uNXtm7EX8NZ8YTxpMI1YsUx4V4gJTJ4UztXb4gX1730Y\nGPwrNNTIRZXQQuSrOPdbADE8Ib5PZ2dGAxOHN/CjHmYFVIt3O919fLjeDE/ke7a2\nHuim/buFLLjuU09sIEZ1PlUyjiuEP84f7Q1JyhU22I8rLjEXbsBZshX1KkW/iRgq\n2MiTKFGZYdKtcXCtmJRArCOd2V05axExNp8QG+ko6XjK/44X0wNpOJicj7L02gG3\nDAQPnpm5Q0oxWeU65HhcmeyXkwIDAQABozIwMDAdBgNVHQ4EFgQUth0+TEea/5eE\n8Vbafqak3aP0o8swDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEA\nUalKxboefuBfctEi3DQlb8MAB6KdD2izUpkJlRXoIgsUggEY+3tKu1/bP6Rg30qp\nIG2Q9m0Swb3On77oeIDSqrCbSQsu+dHOTXvbIu24GAVNhlQYiBSO41coxGzxwA2S\nReXmrwgX6K8Nq+DdDPN19noO9wZXbp1gD5P6tZCSRFWBw7Lzao6DnfECVtn/mYAC\n+fy3Q9kPp3XCpEi5XsLC5X4AGziKnvKGQ3egVP7vzEGBBr98UjoPW2Yu37L849zq\nX576a7WlrcH6SpaGUgPIc52ZCAh+Y955hjTg3E1S4pdn1Dn+KwfaXgRJV6VIkXkM\nqLdHKTvFA9szxVCfQ6F+MA==\n-----END CERTIFICATE-----\n"

// Synthetic: a GET /api/v2/keys/signing response in the documented shape,
// one current key, one next key, one revoked previous key. Auth0 sends the
// PEM with CRLF line endings, which pem.Decode accepts.
func testSigningKeysResponse(t *testing.T) []*management.SigningKeys {
	t.Helper()
	cert := strings.ReplaceAll(testSigningKeyCert, "\n", "\r\n")
	certJSON, err := json.Marshal(cert)
	require.NoError(t, err)
	raw := `[
	  {"kid":"cur-kid","cert":` + string(certJSON) + `,"pkcs7":"-----BEGIN PKCS7-----\r\nMIIB\r\n-----END PKCS7-----",
	   "current":true,"current_since":"2026-06-01T10:00:00.000Z",
	   "fingerprint":"A9:54:4B:4B:F5:22:22:91:9F:EA:49:F0:7C:0A:AF:24:B6:4B:D1:A0",
	   "thumbprint":"a9544b4bf52222919fea49f07c0aaf24b64bd1a0"},
	  {"kid":"next-kid","cert":` + string(certJSON) + `,"next":true,
	   "fingerprint":"AA:BB","thumbprint":"aabb"},
	  {"kid":"old-kid","cert":` + string(certJSON) + `,"previous":true,"revoked":true,
	   "current_since":"2025-06-01T10:00:00Z","current_until":"2026-06-01T10:00:00Z",
	   "revoked_at":"2026-07-01T08:30:00.000Z","fingerprint":"CC:DD","thumbprint":"ccdd"}
	]`
	var keys []*management.SigningKeys
	require.NoError(t, json.Unmarshal([]byte(raw), &keys))
	require.Len(t, keys, 3)
	return keys
}

func TestSigningKeyArgs(t *testing.T) {
	keys := testSigningKeysResponse(t)

	t.Run("current key", func(t *testing.T) {
		args := signingKeyArgs(keys[0])
		assert.Equal(t, "auth0.signingKey/cur-kid", args["__id"].Value)
		assert.Equal(t, "cur-kid", args["kid"].Value)
		assert.Equal(t, true, args["current"].Value)
		assert.Nil(t, args["next"].Value, "an absent flag must be null, not false")
		assert.Nil(t, args["previous"].Value)
		assert.Nil(t, args["revoked"].Value)
		assert.Equal(t, time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC), *args["currentSince"].Value.(*time.Time))
		assert.Nil(t, args["currentUntil"].Value, "an absent date must be null, not year 1")
		assert.Nil(t, args["revokedAt"].Value)
		assert.Equal(t, "A9:54:4B:4B:F5:22:22:91:9F:EA:49:F0:7C:0A:AF:24:B6:4B:D1:A0", args["fingerprint"].Value)
		assert.Equal(t, "a9544b4bf52222919fea49f07c0aaf24b64bd1a0", args["thumbprint"].Value)
	})

	t.Run("next key", func(t *testing.T) {
		args := signingKeyArgs(keys[1])
		assert.Equal(t, true, args["next"].Value)
		assert.Nil(t, args["current"].Value)
		assert.Nil(t, args["currentSince"].Value)
	})

	t.Run("revoked previous key", func(t *testing.T) {
		args := signingKeyArgs(keys[2])
		assert.Equal(t, true, args["previous"].Value)
		assert.Equal(t, true, args["revoked"].Value)
		assert.Equal(t, time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC), *args["currentUntil"].Value.(*time.Time))
		assert.Equal(t, time.Date(2026, 7, 1, 8, 30, 0, 0, time.UTC), *args["revokedAt"].Value.(*time.Time))
	})
}

func TestSigningKeyDate(t *testing.T) {
	// Synthetic: the SDK decodes a JSON object into StringUnknownMap; it
	// holds no date this code can read.
	var obj management.SigningKeysDate
	require.NoError(t, json.Unmarshal([]byte(`{"seconds":1}`), &obj))
	assert.Nil(t, signingKeyDate(&obj))

	// Synthetic: absent and malformed values.
	assert.Nil(t, signingKeyDate(nil))
	assert.Nil(t, signingKeyDate(&management.SigningKeysDate{String: "yesterday"}))

	got := signingKeyDate(&management.SigningKeysDate{String: "2026-06-01T10:00:00.123Z"})
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2026, 6, 1, 10, 0, 0, 123000000, time.UTC), *got)
}

func TestSigningKeyCertPem(t *testing.T) {
	keys := testSigningKeysResponse(t)

	t.Run("certificate kept", func(t *testing.T) {
		assert.Equal(t, testSigningKeyCert, signingKeyCertPem(keys[0].Cert))
	})

	t.Run("private key dropped", func(t *testing.T) {
		// Synthetic: a value that carries a key block next to the certificate.
		in := "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" + testSigningKeyCert
		got := signingKeyCertPem(in)
		assert.Equal(t, testSigningKeyCert, got)
		assert.NotContains(t, got, "PRIVATE KEY")
	})

	t.Run("only non-certificate blocks", func(t *testing.T) {
		// Synthetic: nothing to parse is null, not an error.
		assert.Equal(t, "", signingKeyCertPem("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"))
	})

	t.Run("not PEM", func(t *testing.T) {
		// Synthetic: a damaged value passes through so the parser reports it.
		assert.Equal(t, "garbage", signingKeyCertPem(" garbage \n"))
	})
}

func TestSigningKeyCertificateNullWithoutCert(t *testing.T) {
	// Synthetic: a key without a certificate reads as null, not as an error.
	for _, v := range []string{"", " \r\n"} {
		k := &mqlAuth0SigningKey{}
		k.certPem = v
		res, err := k.certificate()
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.True(t, k.Certificate.IsNull())
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, k.Certificate.State)
	}
}
