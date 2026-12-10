// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signProvenance builds a Helm-style .prov: a PGP clear-signed message whose
// body is the chart metadata followed by a "files:" block. It returns the
// armored bytes and the signing key's ID so tests can assert against both.
func signProvenance(t *testing.T, body string) ([]byte, uint64) {
	t.Helper()
	provData, entity := signProvenanceWith(t, body, nil)
	return provData, entity.PrimaryKey.KeyId
}

// signProvenanceWith signs body with a fresh key generated from cfg (nil for
// the library defaults) and returns the .prov bytes and the signing entity.
func signProvenanceWith(t *testing.T, body string, cfg *packet.Config) ([]byte, *openpgp.Entity) {
	t.Helper()
	entity, err := openpgp.NewEntity("Test User", "helm provenance test", "test@example.com", cfg)
	require.NoError(t, err)

	var buf bytes.Buffer
	w, err := clearsign.Encode(&buf, entity.PrivateKey, cfg)
	require.NoError(t, err)
	_, err = w.Write([]byte(body))
	require.NoError(t, err)
	require.NoError(t, w.Close())

	return buf.Bytes(), entity
}

func provBody(archiveSHA256 string) string {
	return "apiVersion: v2\nname: mychart\nversion: 1.2.3\n...\n" +
		"files:\n  mychart-1.2.3.tgz: sha256:" + archiveSHA256 + "\n"
}

func TestParseProvenance(t *testing.T) {
	archive := []byte("fake helm chart archive bytes")
	sum := sha256.Sum256(archive)
	archiveHex := hex.EncodeToString(sum[:])

	provData, keyID := signProvenance(t, provBody(archiveHex))

	t.Run("matching archive", func(t *testing.T) {
		info := parseProvenance(provData, archiveHex)
		assert.True(t, info.signed)
		assert.Equal(t, "sha256:"+archiveHex, info.digest)
		assert.True(t, info.digestMatches)
		assert.Equal(t, fmt.Sprintf("%016X", keyID), info.keyId)
	})

	t.Run("mismatched archive flags tampering", func(t *testing.T) {
		info := parseProvenance(provData, "0123456789abcdef")
		assert.True(t, info.signed)
		assert.False(t, info.digestMatches)
		assert.Equal(t, "sha256:"+archiveHex, info.digest)
	})

	t.Run("unknown archive hash skips comparison", func(t *testing.T) {
		info := parseProvenance(provData, "")
		assert.True(t, info.signed)
		assert.False(t, info.digestMatches)
		assert.Equal(t, "sha256:"+archiveHex, info.digest)
	})

	t.Run("not a provenance file", func(t *testing.T) {
		info := parseProvenance([]byte("this is not a pgp message"), archiveHex)
		assert.False(t, info.signed)
		assert.Empty(t, info.digest)
		assert.Empty(t, info.keyId)
		assert.False(t, info.digestMatches)
		assert.Nil(t, info.keyAlgorithm)
		assert.Nil(t, info.hashAlgorithm)
		assert.Nil(t, info.signatureVersion)
		assert.Nil(t, info.issuerFingerprint)
		assert.Nil(t, info.signedAt)
	})
}

func TestParseProvenanceSignature(t *testing.T) {
	signedAt := time.Date(2026, 12, 9, 10, 30, 0, 0, time.UTC)
	now := func() time.Time { return signedAt }

	tests := []struct {
		name      string
		cfg       *packet.Config
		algorithm string
		hash      string
		version   int64
		fpLen     int
	}{
		{
			// Synthetic: RSA v4 signature, the shape `helm package --sign`
			// writes with a classic gpg RSA key.
			name:      "rsa v4 with sha512",
			cfg:       &packet.Config{Algorithm: packet.PubKeyAlgoRSA, RSABits: 2048, DefaultHash: crypto.SHA512, Time: now},
			algorithm: "rsa",
			hash:      "SHA-512",
			version:   4,
			fpLen:     40,
		},
		{
			// Synthetic: legacy EdDSA v4 signature (gpg's default ed25519 key).
			name:      "eddsa v4 with sha256",
			cfg:       &packet.Config{Algorithm: packet.PubKeyAlgoEdDSA, DefaultHash: crypto.SHA256, Time: now},
			algorithm: "eddsa",
			hash:      "SHA-256",
			version:   4,
			fpLen:     40,
		},
		{
			// Synthetic: post-quantum ML-DSA-65+Ed25519 composite, which
			// requires an RFC 9580 version 6 key and signature.
			name:      "mldsa65_ed25519 v6",
			cfg:       &packet.Config{Algorithm: packet.PubKeyAlgoMldsa65Ed25519, V6Keys: true, DefaultHash: crypto.SHA3_256, Time: now},
			algorithm: "mldsa65_ed25519",
			hash:      "SHA3-256",
			version:   6,
			fpLen:     64,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			provData, entity := signProvenanceWith(t, provBody("abc"), tc.cfg)
			info := parseProvenance(provData, "")

			require.NotNil(t, info.keyAlgorithm)
			assert.Equal(t, tc.algorithm, *info.keyAlgorithm)
			require.NotNil(t, info.hashAlgorithm)
			assert.Equal(t, tc.hash, *info.hashAlgorithm)
			require.NotNil(t, info.signatureVersion)
			assert.Equal(t, tc.version, *info.signatureVersion)
			require.NotNil(t, info.issuerFingerprint)
			assert.Len(t, *info.issuerFingerprint, tc.fpLen)
			assert.Equal(t, strings.ToUpper(hex.EncodeToString(entity.PrimaryKey.Fingerprint)), *info.issuerFingerprint)
			assert.Equal(t, fmt.Sprintf("%016X", entity.PrimaryKey.KeyId), info.keyId)
			require.NotNil(t, info.signedAt)
			assert.Equal(t, signedAt, *info.signedAt)
		})
	}
}

func TestPgpAlgoString(t *testing.T) {
	// Synthetic: IDs from the RFC 9580 public-key algorithm registry and the
	// OpenPGP post-quantum draft; names match the network provider's.
	cases := map[packet.PublicKeyAlgorithm]string{
		1:  "rsa",
		2:  "rsa_encrypt_only",
		3:  "rsa_sign_only",
		16: "elgamal",
		17: "dsa",
		18: "ecdh",
		19: "ecdsa",
		22: "eddsa",
		25: "x25519",
		26: "x448",
		27: "ed25519",
		28: "ed448",
		30: "mldsa65_ed25519",
		31: "mldsa87_ed448",
		32: "slhdsa_shake128s",
		33: "slhdsa_shake128f",
		34: "slhdsa_shake256s",
		35: "mlkem768_x25519",
		36: "mlkem1024_x448",
		99: "unknown_99",
	}
	for id, want := range cases {
		assert.Equal(t, want, pgpAlgoString(id), "algorithm %d", id)
	}
}

func TestProvenanceDigest(t *testing.T) {
	t.Run("prefers the .tgz entry", func(t *testing.T) {
		plaintext := "name: c\n...\nfiles:\n  c-1.0.0.tgz: sha256:aaa\n  values.schema.json: sha256:bbb\n"
		assert.Equal(t, "sha256:aaa", provenanceDigest([]byte(plaintext)))
	})

	t.Run("falls back to first file when no tgz", func(t *testing.T) {
		plaintext := "name: c\n...\nfiles:\n  only.json: sha256:ccc\n"
		assert.Equal(t, "sha256:ccc", provenanceDigest([]byte(plaintext)))
	})

	t.Run("no files block", func(t *testing.T) {
		assert.Empty(t, provenanceDigest([]byte("name: c\nversion: 1.0.0\n")))
	})
}
