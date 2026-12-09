// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/klauspost/compress/snappy"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func TestParseSigstoreBundle(t *testing.T) {
	leaf, _ := testCertificate(t, "leaf")
	root, _ := testCertificate(t, "root")

	// Measured: the shape and the media type, predicate type and integrated
	// time of the build provenance bundle for a public CLI release asset,
	// downloaded from the attestations listing's bundle_url on 2026-12-09. The
	// certificate is synthetic.
	statement := b64([]byte(`{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"x.tar.gz","digest":{"sha256":"1bbab1"}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{}}`))
	v03 := `{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": {
			"certificate": {"rawBytes": "` + b64(leaf.Raw) + `"},
			"tlogEntries": [{"logIndex": "4239234001", "kindVersion": {"kind": "dsse", "version": "0.0.1"}, "integratedTime": "1796343103"}],
			"timestampVerificationData": {}
		},
		"dsseEnvelope": {"payload": "` + statement + `", "payloadType": "application/vnd.in-toto+json", "signatures": [{"sig": "MEUC"}]}
	}`
	info, err := parseSigstoreBundle([]byte(v03))
	require.NoError(t, err)
	assert.Equal(t, "application/vnd.dev.sigstore.bundle.v0.3+json", info.mediaType)
	assert.Equal(t, "https://slsa.dev/provenance/v1", info.predicateType)
	assert.Equal(t, []string{"leaf"}, pemCommonNames(t, info.certificatePEM))
	require.NotNil(t, info.integratedAt)
	assert.True(t, info.integratedAt.Equal(time.Unix(1796343103, 0)))

	// Measured: the release attestation GitHub created for the same asset
	// carries only an RFC 3161 timestamp, no transparency log entry.
	release := b64([]byte(`{"predicateType":"https://in-toto.io/attestation/release/v0.2"}`))
	info, err = parseSigstoreBundle([]byte(`{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": {"certificate": {"rawBytes": "` + b64(leaf.Raw) + `"}, "timestampVerificationData": {"rfc3161Timestamps": [{"signedTimestamp": "MIIC"}]}},
		"dsseEnvelope": {"payload": "` + release + `", "payloadType": "application/vnd.in-toto+json"}
	}`))
	require.NoError(t, err)
	assert.Equal(t, "https://in-toto.io/attestation/release/v0.2", info.predicateType)
	assert.Nil(t, info.integratedAt, "no transparency log entry reads null")

	// Synthetic: bundle v0.1/v0.2 carry a chain whose first entry is the leaf,
	// and a numeric integratedTime; no target showed this.
	info, err = parseSigstoreBundle([]byte(`{
		"mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.2",
		"verificationMaterial": {
			"x509CertificateChain": {"certificates": [{"rawBytes": "` + b64(leaf.Raw) + `"}, {"rawBytes": "` + b64(root.Raw) + `"}]},
			"tlogEntries": [{"integratedTime": 1700000000}]
		}
	}`))
	require.NoError(t, err)
	assert.Equal(t, []string{"leaf"}, pemCommonNames(t, info.certificatePEM), "only the signing certificate")
	require.NotNil(t, info.integratedAt)
	assert.True(t, info.integratedAt.Equal(time.Unix(1700000000, 0)))
	assert.Empty(t, info.predicateType, "a message-signature bundle has no in-toto statement")

	// Synthetic: a public-key bundle has no certificate.
	info, err = parseSigstoreBundle([]byte(`{"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json", "verificationMaterial": {"publicKey": {"hint": "k"}}}`))
	require.NoError(t, err)
	assert.Empty(t, info.certificatePEM)

	_, err = parseSigstoreBundle([]byte(`{"mediaType": 3}`))
	assert.Error(t, err)
}

func TestDecodeAttestationBundle(t *testing.T) {
	plain := []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`)

	// Measured: bundle_url downloads are served as application/x-snappy
	// (block format), 2026-12-09.
	got, err := decodeAttestationBundle(snappy.Encode(nil, plain))
	require.NoError(t, err)
	assert.Equal(t, plain, got)

	// Synthetic: an uncompressed JSON body is accepted as is.
	got, err = decodeAttestationBundle(plain)
	require.NoError(t, err)
	assert.Equal(t, plain, got)

	_, err = decodeAttestationBundle([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	assert.Error(t, err)
}

// Synthetic: the listing response carries either an inline bundle or a
// bundle_url, as measured on 2026-12-09 (bundle null, bundle_url set).
func TestAttestationsResponseDecode(t *testing.T) {
	var resp ghAttestationsResponse
	require.NoError(t, json.Unmarshal([]byte(`{"attestations":[
		{"repository_id": 212613049, "bundle_url": "https://example.blob.core.windows.net/a.json.sn", "initiator": "user", "bundle": null},
		{"repository_id": 1, "initiator": "github", "bundle": {"mediaType": "m"}}
	]}`), &resp))
	require.Len(t, resp.Attestations, 2)
	assert.Equal(t, "https://example.blob.core.windows.net/a.json.sn", resp.Attestations[0].BundleURL)
	assert.Equal(t, "user", resp.Attestations[0].Initiator)
	assert.Equal(t, "null", string(resp.Attestations[0].Bundle))
	assert.JSONEq(t, `{"mediaType": "m"}`, string(resp.Attestations[1].Bundle))
}

func TestAttestationsPath(t *testing.T) {
	assert.Equal(t, "repos/acme/app/attestations/sha256:abc?per_page=100",
		attestationsPath("acme", "app", "sha256:abc", ""))
	assert.Equal(t, "repos/acme/app/attestations/sha256:abc?per_page=100&after=Y3Vy%3D",
		attestationsPath("acme", "app", "sha256:abc", "Y3Vy="))
}

func TestCheckBundleURL(t *testing.T) {
	// Synthetic: the URL shapes a bundle_url or a redirect could take.
	for raw, ok := range map[string]bool{
		"https://tmaproduction.blob.core.windows.net/bundles/x?sig=abc": true,
		"https://ghes.example.com/storage/attestations/1":               true,
		"http://tmaproduction.blob.core.windows.net/bundles/x":          false,
		"file:///etc/passwd":              false,
		"https://user:pass@example.com/x": false,
		"https:///x":                      false,
		"gopher://169.254.169.254/":       false,
	} {
		u, err := url.Parse(raw)
		require.NoError(t, err, raw)
		if ok {
			assert.NoError(t, checkBundleURL(u), raw)
		} else {
			assert.Error(t, checkBundleURL(u), raw)
		}
	}
}
