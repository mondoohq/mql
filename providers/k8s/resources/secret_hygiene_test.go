// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a throwaway self-signed P-256 CA generated for this test.
const testCAPEM = `-----BEGIN CERTIFICATE-----
MIIBZzCCAQ6gAwIBAgIUCrgKgszssjisu9Mcv9SIL+GPdkYwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwObXFsdi10ZXN0LXJvb3QwIBcNMjYxMjAzMTc0MjAzWhgPMjEy
NjExMDkxNzQyMDNaMBkxFzAVBgNVBAMMDm1xbHYtdGVzdC1yb290MFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAE54zJ+DgXMAlePCTRW9771tfnFlstMMY7WZq01hPI
S6O4SADPL6l5X8h2KnXxg9ljwmQqhqLQaqXB3s1VUmgapaMyMDAwHQYDVR0OBBYE
FM4nzA755F1ynMFaFvuYdsH7jPL3MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0E
AwIDRwAwRAIgcGj7ZAI7r+anKYkPIEvGMOrEiT80MMv//eEy2f83Rq0CIDUgOAm2
7ZJWrzq2/Fdm13bho25b1qSEfQD8MtEsgzwb
-----END CERTIFICATE-----
`

func TestParsePEMCertificates(t *testing.T) {
	t.Run("skips a block that does not parse", func(t *testing.T) {
		// Synthetic: a CERTIFICATE block holding garbage ahead of a valid one;
		// the API server rejects this in a ClusterTrustBundle, a manifest does not.
		bundle := "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n" + testCAPEM
		certs := parsePEMCertificates([]byte(bundle))
		require.Len(t, certs, 1)
		assert.Equal(t, "mqlv-test-root", certs[0].Subject.CommonName)
	})

	t.Run("skips blocks that are not certificates", func(t *testing.T) {
		// Synthetic: a private-key block next to the certificate.
		bundle := "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" + testCAPEM + testCAPEM
		assert.Len(t, parsePEMCertificates([]byte(bundle)), 2)
	})

	t.Run("empty input", func(t *testing.T) {
		assert.Empty(t, parsePEMCertificates(nil))
	})
}
