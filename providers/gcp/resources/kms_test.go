// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/assert"
)

func TestVersionTemplateFields(t *testing.T) {
	// Measured: tim's test project, us-east1 key ring, 2026-12-03. gcloud kms
	// keys list reported PQ_SIGN_ML_DSA_65/SOFTWARE and EC_SIGN_P384_SHA384/HSM.
	pl, alg := versionTemplateFields(&kmspb.CryptoKeyVersionTemplate{
		ProtectionLevel: kmspb.ProtectionLevel_SOFTWARE,
		Algorithm:       kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65,
	})
	assert.Equal(t, "SOFTWARE", pl)
	assert.Equal(t, "PQ_SIGN_ML_DSA_65", alg)

	pl, alg = versionTemplateFields(&kmspb.CryptoKeyVersionTemplate{
		ProtectionLevel: kmspb.ProtectionLevel_HSM,
		Algorithm:       kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384,
	})
	assert.Equal(t, "HSM", pl)
	assert.Equal(t, "EC_SIGN_P384_SHA384", alg)

	// Synthetic: a key without a version template; no target showed this.
	pl, alg = versionTemplateFields(nil)
	assert.Empty(t, pl)
	assert.Empty(t, alg)
}

func TestImportJobKeyring(t *testing.T) {
	// Measured: import job name on an imported key version, 2026-12-03.
	p, l, kr, ok := importJobKeyring("projects/my-project/locations/us-east1/keyRings/mqlv-kr/importJobs/mqlv-ij")
	assert.True(t, ok)
	assert.Equal(t, "my-project", p)
	assert.Equal(t, "us-east1", l)
	assert.Equal(t, "mqlv-kr", kr)

	// Synthetic: empty (key material generated in KMS), wrong collection,
	// truncated, and empty-segment names; no target showed these.
	for _, name := range []string{
		"",
		"projects/p/locations/l/keyRings/kr/cryptoKeys/k",
		"projects/p/locations/l/keyRings/kr",
		"projects/p/locations//keyRings/kr/importJobs/j",
		"projects/p/locations/l/keyRings/kr/importJobs/",
	} {
		_, _, _, ok := importJobKeyring(name)
		assert.False(t, ok, name)
	}
}

func TestCryptoKeyPath(t *testing.T) {
	key := "projects/p/locations/us-central1/keyRings/kr/cryptoKeys/k"
	// The form Compute reports for the key protecting a disk, image or machine image.
	assert.Equal(t, key, cryptoKeyPath(key+"/cryptoKeyVersions/1"))
	assert.Equal(t, key, cryptoKeyPath(key))
	assert.Equal(t, "", cryptoKeyPath(""))
}
