// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"cloud.google.com/go/security/privateca/apiv1/privatecapb"
	"github.com/stretchr/testify/assert"
)

func TestExtractCaPoolName(t *testing.T) {
	t.Run("full CA path", func(t *testing.T) {
		result := extractCaPoolName("projects/my-project/locations/us-central1/caPools/my-pool/certificateAuthorities/my-ca")
		assert.Equal(t, "my-pool", result)
	})

	t.Run("CA pool path without children", func(t *testing.T) {
		result := extractCaPoolName("projects/my-project/locations/us-central1/caPools/my-pool")
		assert.Equal(t, "my-pool", result)
	})

	t.Run("certificate path", func(t *testing.T) {
		result := extractCaPoolName("projects/my-project/locations/us-east1/caPools/prod-pool/certificates/cert-123")
		assert.Equal(t, "prod-pool", result)
	})

	t.Run("no caPools segment returns empty", func(t *testing.T) {
		result := extractCaPoolName("projects/my-project/locations/us-central1")
		assert.Equal(t, "", result)
	})

	t.Run("empty string returns empty", func(t *testing.T) {
		result := extractCaPoolName("")
		assert.Equal(t, "", result)
	})

	t.Run("caPools at end of path with no value returns empty", func(t *testing.T) {
		result := extractCaPoolName("projects/my-project/locations/us-central1/caPools")
		assert.Equal(t, "", result)
	})

	t.Run("pool name with hyphens and numbers", func(t *testing.T) {
		result := extractCaPoolName("projects/project-123/locations/europe-west1/caPools/my-pool-v2/certificateAuthorities/ca-1")
		assert.Equal(t, "my-pool-v2", result)
	})
}

func TestCaKeySpecFields(t *testing.T) {
	// Synthetic: the two key spec shapes the API documents; no target showed this.
	alg, kms := caKeySpecFields(&privatecapb.CertificateAuthority_KeyVersionSpec{
		KeyVersion: &privatecapb.CertificateAuthority_KeyVersionSpec_Algorithm{Algorithm: privatecapb.CertificateAuthority_EC_P384_SHA384},
	})
	assert.Equal(t, "EC_P384_SHA384", alg)
	assert.Equal(t, "", kms)

	name := "projects/p/locations/us-central1/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1"
	alg, kms = caKeySpecFields(&privatecapb.CertificateAuthority_KeyVersionSpec{
		KeyVersion: &privatecapb.CertificateAuthority_KeyVersionSpec_CloudKmsKeyVersion{CloudKmsKeyVersion: name},
	})
	assert.Equal(t, "", alg)
	assert.Equal(t, name, kms)

	alg, kms = caKeySpecFields(nil)
	assert.Equal(t, "", alg)
	assert.Equal(t, "", kms)
}

func TestCaPoolPathOf(t *testing.T) {
	// Synthetic: resource names in the documented format.
	assert.Equal(t, "projects/p/locations/us-east1/caPools/pool",
		caPoolPathOf("projects/p/locations/us-east1/caPools/pool/certificateAuthorities/ca"))
	assert.Equal(t, "projects/p/locations/us-east1/caPools/pool",
		caPoolPathOf("projects/p/locations/us-east1/caPools/pool/certificates/c"))
	assert.Equal(t, "projects/p/locations/us-east1/caPools/pool",
		caPoolPathOf("projects/p/locations/us-east1/caPools/pool"))
	assert.Equal(t, "", caPoolPathOf("projects/p/locations/us-east1/caPools/"))
	assert.Equal(t, "", caPoolPathOf("projects/p/locations/us-east1/keyRings/r"))
}

func TestSameNameIgnoringProject(t *testing.T) {
	// Synthetic: the same CA spelled with a project ID and a project number.
	assert.True(t, sameNameIgnoringProject(
		"projects/my-project/locations/us-east1/caPools/pool/certificateAuthorities/ca",
		"projects/123456789012/locations/us-east1/caPools/pool/certificateAuthorities/ca"))
	assert.False(t, sameNameIgnoringProject(
		"projects/p/locations/us-east1/caPools/pool/certificateAuthorities/ca",
		"projects/p/locations/us-east1/caPools/pool/certificateAuthorities/other"))
	assert.False(t, sameNameIgnoringProject("", ""))
	assert.False(t, sameNameIgnoringProject("folders/1/x", "folders/1/x"))
}

func TestCaPoolAllowedKeyTypeArgs(t *testing.T) {
	// Synthetic: RSA bounds and EC algorithms in the shapes the API documents;
	// no live CA pool was available.
	t.Run("RSA with both bounds", func(t *testing.T) {
		got := caPoolAllowedKeyTypeArgs(&privatecapb.CaPool_IssuancePolicy_AllowedKeyType{
			KeyType: &privatecapb.CaPool_IssuancePolicy_AllowedKeyType_Rsa{
				Rsa: &privatecapb.CaPool_IssuancePolicy_AllowedKeyType_RsaKeyType{MinModulusSize: 3072, MaxModulusSize: 4096},
			},
		})
		assert.Equal(t, "RSA", got["keyType"].Value)
		assert.Equal(t, int64(3072), got["rsaMinModulusSize"].Value)
		assert.Equal(t, int64(4096), got["rsaMaxModulusSize"].Value)
		assert.Nil(t, got["ellipticCurveSignatureAlgorithm"].Value)
	})

	t.Run("RSA without bounds reads null, not zero", func(t *testing.T) {
		got := caPoolAllowedKeyTypeArgs(&privatecapb.CaPool_IssuancePolicy_AllowedKeyType{
			KeyType: &privatecapb.CaPool_IssuancePolicy_AllowedKeyType_Rsa{
				Rsa: &privatecapb.CaPool_IssuancePolicy_AllowedKeyType_RsaKeyType{},
			},
		})
		assert.Equal(t, "RSA", got["keyType"].Value)
		assert.Nil(t, got["rsaMinModulusSize"].Value)
		assert.Nil(t, got["rsaMaxModulusSize"].Value)
	})

	t.Run("elliptic curve", func(t *testing.T) {
		got := caPoolAllowedKeyTypeArgs(&privatecapb.CaPool_IssuancePolicy_AllowedKeyType{
			KeyType: &privatecapb.CaPool_IssuancePolicy_AllowedKeyType_EllipticCurve{
				EllipticCurve: &privatecapb.CaPool_IssuancePolicy_AllowedKeyType_EcKeyType{
					SignatureAlgorithm: privatecapb.CaPool_IssuancePolicy_AllowedKeyType_EcKeyType_ECDSA_P384,
				},
			},
		})
		assert.Equal(t, "ELLIPTIC_CURVE", got["keyType"].Value)
		assert.Equal(t, "ECDSA_P384", got["ellipticCurveSignatureAlgorithm"].Value)
		assert.Nil(t, got["rsaMinModulusSize"].Value)
		assert.Nil(t, got["rsaMaxModulusSize"].Value)
	})

	t.Run("elliptic curve with any algorithm", func(t *testing.T) {
		got := caPoolAllowedKeyTypeArgs(&privatecapb.CaPool_IssuancePolicy_AllowedKeyType{
			KeyType: &privatecapb.CaPool_IssuancePolicy_AllowedKeyType_EllipticCurve{
				EllipticCurve: &privatecapb.CaPool_IssuancePolicy_AllowedKeyType_EcKeyType{},
			},
		})
		assert.Equal(t, "EC_SIGNATURE_ALGORITHM_UNSPECIFIED", got["ellipticCurveSignatureAlgorithm"].Value)
	})
}
