// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	keymanager "github.com/scaleway/scaleway-sdk-go/api/key_manager/v1alpha1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKeyArgs(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/key-manager/#path-keys-list-keys
	var resp keymanager.ListKeysResponse
	require.NoError(t, json.Unmarshal([]byte(`{"keys":[
		{"id":"k1","project_id":"proj-1","organization_id":"org-1","name":"app-key",
		 "usage":{"symmetric_encryption":"aes_256_gcm"},"state":"enabled","rotation_count":4,
		 "created_at":"2025-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z","protected":true,"locked":false,
		 "description":"Encrypts app data","tags":["prod"],"rotated_at":"2026-11-01T00:00:00Z",
		 "rotation_policy":{"rotation_period":"7776000s","next_rotation_at":"2027-01-30T00:00:00Z"},
		 "origin":"scaleway_kms","deletion_requested_at":null,"protection_level":"software","region":"fr-par"},
		{"id":"k2","project_id":"proj-1","name":"signing","usage":{"asymmetric_signing":"ec_p256_sha256"},
		 "state":"scheduled_for_deletion","rotation_count":0,"protected":false,"locked":false,
		 "rotated_at":null,"rotation_policy":null,"origin":"external","deletion_requested_at":"2026-12-01T00:00:00Z",
		 "protection_level":"software","region":"pl-waw","tags":[]}
	],"total_count":2}`), &resp))

	args := keyArgs(resp.Keys[0])
	assert.Equal(t, "symmetric_encryption", args["usage"].Value)
	assert.Equal(t, "aes_256_gcm", args["algorithm"].Value)
	assert.Equal(t, true, args["rotationEnabled"].Value)
	assert.Equal(t, int64(7776000), args["rotationPeriodSeconds"].Value)
	assert.Equal(t, time.Date(2027, 1, 30, 0, 0, 0, 0, time.UTC), *args["nextRotationAt"].Value.(*time.Time))
	assert.Equal(t, int64(4), args["rotationCount"].Value)
	assert.Equal(t, "scaleway_kms", args["origin"].Value)
	assert.Equal(t, true, args["protected"].Value)

	// Synthetic: no rotation policy, imported, pending deletion.
	args = keyArgs(resp.Keys[1])
	assert.Equal(t, "asymmetric_signing", args["usage"].Value)
	assert.Equal(t, "ec_p256_sha256", args["algorithm"].Value)
	assert.Equal(t, false, args["rotationEnabled"].Value)
	assert.Nil(t, args["rotationPeriodSeconds"].Value)
	assert.Nil(t, args["nextRotationAt"].Value)
	assert.Nil(t, args["rotatedAt"].Value)
	assert.Equal(t, "external", args["origin"].Value)
	assert.NotNil(t, args["deletionRequestedAt"].Value)
}

func TestKeyArgsEmptyRotationPolicy(t *testing.T) {
	// Synthetic: a rotation policy object without a period, or with a zero
	// one, is no automatic rotation; no documented example shows either.
	for _, policy := range []string{
		`{"rotation_period":null,"next_rotation_at":null}`,
		`{"rotation_period":"0s","next_rotation_at":null}`,
	} {
		var k keymanager.Key
		require.NoError(t, json.Unmarshal([]byte(`{"id":"k3","rotation_policy":`+policy+`}`), &k))
		args := keyArgs(&k)
		assert.Equal(t, false, args["rotationEnabled"].Value, policy)
		assert.Nil(t, args["rotationPeriodSeconds"].Value, policy)
	}
}

func TestKeyUsage(t *testing.T) {
	// Synthetic: every usage variant, and a key without usage.
	cases := []struct {
		body, usage, algorithm string
	}{
		{`{"symmetric_encryption":"aes_256_gcm"}`, "symmetric_encryption", "aes_256_gcm"},
		{`{"asymmetric_encryption":"rsa_oaep_3072_sha256"}`, "asymmetric_encryption", "rsa_oaep_3072_sha256"},
		{`{"asymmetric_signing":"rsa_pss_2048_sha256"}`, "asymmetric_signing", "rsa_pss_2048_sha256"},
		{`{"key_encapsulation":"ml_kem_768"}`, "key_encapsulation", "ml_kem_768"},
		{`{}`, "", ""},
	}
	for _, c := range cases {
		var u keymanager.KeyUsage
		require.NoError(t, json.Unmarshal([]byte(c.body), &u))
		usage, algorithm := keyUsage(&u)
		assert.Equal(t, c.usage, usage, c.body)
		assert.Equal(t, c.algorithm, algorithm, c.body)
	}
	usage, algorithm := keyUsage(nil)
	assert.Empty(t, usage)
	assert.Empty(t, algorithm)
}

func TestListKeysIncludesScheduledForDeletion(t *testing.T) {
	// Synthetic: from https://www.scaleway.com/en/developers/api/key-manager/#path-keys-list-keys
	client := deletionStateClient(t,
		`{"keys":[{"id":"k1","state":"enabled"}],"total_count":1}`,
		`{"keys":[{"id":"k2","state":"scheduled_for_deletion","deletion_requested_at":"2026-12-01T00:00:00Z"}],"total_count":1}`)
	got, err := listKeys(keymanager.NewAPI(client), scw.RegionFrPar, "org-1")
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "k1", got[0].ID)
	assert.Equal(t, "k2", got[1].ID)
	assert.NotNil(t, keyArgs(got[1])["deletionRequestedAt"].Value)
}
