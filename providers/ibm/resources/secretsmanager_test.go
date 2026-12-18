// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/IBM/secrets-manager-go-sdk/v2/secretsmanagerv2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSecretInstanceGUID(t *testing.T) {
	// Synthetic: CRN shapes from the IBM Cloud CRN format; no target showed
	// these.
	assert.Equal(t, "sm-guid", secretInstanceGUID("crn:v1:bluemix:public:secrets-manager:us-south:a/acc:sm-guid:secret:cert-1"))
	assert.Equal(t, "", secretInstanceGUID("crn:v1:bluemix:public:cloudcerts:us-south:a/acc:cm-guid:certificate:abc"), "a Certificate Manager CRN is not a secret")
	assert.Equal(t, "", secretInstanceGUID(""))
}

// sdkSecretMetadata decodes a ListSecrets item the way the SDK does, then
// into secretMetadata the way secrets() does, so a mistyped tag shows up.
func sdkSecretMetadata(t *testing.T, body string) secretMetadata {
	t.Helper()
	var raw map[string]json.RawMessage
	require.NoError(t, json.Unmarshal([]byte(body), &raw))
	var item secretsmanagerv2.SecretMetadataIntf
	require.NoError(t, secretsmanagerv2.UnmarshalSecretMetadata(raw, &item))
	var m secretMetadata
	require.NoError(t, asJSON(item, &m))
	return m
}

func TestSecretArgsCertificateFields(t *testing.T) {
	// Synthetic: field names and shapes from ImportedCertificateMetadata in
	// secrets-manager-go-sdk v2.0.25; not live-verified.
	m := sdkSecretMetadata(t, `{
		"id":"s1","crn":"crn:v1:bluemix:public:secrets-manager:us-south:a/acc:sm:secret:s1",
		"secret_type":"imported_cert","secret_group_id":"default","state":1,
		"created_by":"iam-x","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z","versions_total":1,
		"key_algorithm":"RSA2048","signing_algorithm":"SHA256-RSA","serial_number":"0a:1b:2c",
		"alt_names":["www.example.com","api.example.com"],
		"validity":{"not_before":"2026-01-02T03:04:05Z","not_after":"2027-01-02T03:04:05Z"},
		"intermediate_included":true,"private_key_included":false
	}`)
	args := secretArgs(m)
	assert.Equal(t, "RSA2048", args["keyAlgorithm"].Value)
	assert.Equal(t, "SHA256-RSA", args["signingAlgorithm"].Value)
	assert.Equal(t, "0a:1b:2c", args["serialNumber"].Value)
	assert.Equal(t, []any{"www.example.com", "api.example.com"}, args["altNames"].Value)
	assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), args["validFrom"].Value.(*time.Time).UTC())
	assert.Equal(t, true, args["intermediateIncluded"].Value)
	assert.Equal(t, false, args["privateKeyIncluded"].Value)

	// Synthetic: a public certificate does not report intermediates or key
	// inclusion, and an absent signing algorithm and validity stay null.
	m = sdkSecretMetadata(t, `{
		"id":"s2","crn":"c","secret_type":"public_cert","secret_group_id":"default",
		"created_by":"iam-x","created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z","versions_total":1,
		"key_algorithm":"ECDSA384"
	}`)
	args = secretArgs(m)
	assert.Equal(t, "ECDSA384", args["keyAlgorithm"].Value)
	assert.Nil(t, args["signingAlgorithm"].Value)
	assert.Nil(t, args["serialNumber"].Value)
	assert.Equal(t, []any{}, args["altNames"].Value)
	assert.Nil(t, args["validFrom"].Value)
	assert.Nil(t, args["intermediateIncluded"].Value)
	assert.Nil(t, args["privateKeyIncluded"].Value)

	// Synthetic: a secret that is not a certificate has every certificate
	// field null, even if the metadata carried one.
	args = secretArgs(secretMetadata{SecretType: strp("arbitrary"), KeyAlgorithm: strp("RSA2048"), AltNames: []string{"x"}})
	for _, k := range []string{"keyAlgorithm", "signingAlgorithm", "serialNumber", "altNames", "validFrom", "intermediateIncluded", "privateKeyIncluded"} {
		require.Contains(t, args, k)
		assert.Nil(t, args[k].Value, k)
	}
}
