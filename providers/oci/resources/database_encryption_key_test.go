// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/oracle/oci-go-sdk/v65/database"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// decodeAdbSummary runs a ListAutonomousDatabases item through the SDK's own
// polymorphic decoder, so the key details reach the code under test as the
// concrete types the SDK produces.
func decodeAdbSummary(t *testing.T, raw string) database.AutonomousDatabaseSummary {
	t.Helper()
	var s database.AutonomousDatabaseSummary
	require.NoError(t, json.Unmarshal([]byte(raw), &s))
	return s
}

// keyValues returns the non-null string arguments of a decoded key.
func keyValues(k *adbEncryptionKey) map[string]any {
	res := map[string]any{}
	for name, v := range k.args {
		if name == "provider" || name == "timeActivated" || v.Value == nil {
			continue
		}
		res[name] = v.Value
	}
	return res
}

func TestAdbEncryptionKeyFromDetails(t *testing.T) {
	// Synthetic: each per-provider shape follows the SDK's key details types
	// (oci-go-sdk v65.132.0); no target showed the non-Oracle-managed ones.
	tests := []struct {
		name     string
		key      string
		provider string
		values   map[string]any
		kmsKeyID string
		vaultID  string
	}{
		{
			name:     "oracle managed",
			key:      `{"provider":"ORACLE_MANAGED"}`,
			provider: "ORACLE_MANAGED",
			values:   map[string]any{},
		},
		{
			name:     "oci vault",
			key:      `{"provider":"OCI","kmsKeyId":"ocid1.key.oc1..k","vaultId":"ocid1.vault.oc1..v"}`,
			provider: "OCI",
			values:   map[string]any{},
			kmsKeyID: "ocid1.key.oc1..k",
			vaultID:  "ocid1.vault.oc1..v",
		},
		{
			name:     "oracle key vault",
			key:      `{"provider":"OKV","okvUri":"10.0.0.5","okvKmsKey":"KEYID1","directoryName":"/wallet","certificateDirectoryName":"/certs","certificateId":"cert1"}`,
			provider: "OKV",
			values: map[string]any{
				"okvUri":                      "10.0.0.5",
				"okvKmsKey":                   "KEYID1",
				"okvDirectoryName":            "/wallet",
				"okvCertificateDirectoryName": "/certs",
				"okvCertificateId":            "cert1",
			},
		},
		{
			name:     "aws kms",
			key:      `{"provider":"AWS","keyArn":"arn:aws:kms:us-east-1:111122223333:key/abcd","serviceEndpointUri":"https://kms.us-east-1.amazonaws.com","arnRole":"arn:aws:iam::111122223333:role/adb","externalId":"ext-1"}`,
			provider: "AWS",
			values: map[string]any{
				"awsKeyArn":             "arn:aws:kms:us-east-1:111122223333:key/abcd",
				"awsServiceEndpointUri": "https://kms.us-east-1.amazonaws.com",
				"awsRoleArn":            "arn:aws:iam::111122223333:role/adb",
				"awsExternalId":         "ext-1",
			},
		},
		{
			name:     "azure key vault",
			key:      `{"provider":"AZURE","vaultUri":"https://vault1.vault.azure.net","keyName":"adb-key"}`,
			provider: "AZURE",
			values: map[string]any{
				"azureVaultUri": "https://vault1.vault.azure.net",
				"azureKeyName":  "adb-key",
			},
		},
		{
			name:     "google cloud kms",
			key:      `{"provider":"GCP","project":"proj-1","location":"us-east1","keyRing":"ring-1","keyName":"adb-key","kmsRestEndpoint":"https://cloudkms.googleapis.com"}`,
			provider: "GCP",
			values: map[string]any{
				"gcpProject":         "proj-1",
				"gcpLocation":        "us-east1",
				"gcpKeyRing":         "ring-1",
				"gcpKeyName":         "adb-key",
				"gcpKmsRestEndpoint": "https://cloudkms.googleapis.com",
			},
		},
		{
			// Synthetic: a provider this SDK version does not model still
			// reports its name rather than reading as Oracle-managed.
			name:     "unknown provider",
			key:      `{"provider":"NEWCLOUD","keyId":"k1"}`,
			provider: "NEWCLOUD",
			values:   map[string]any{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := decodeAdbSummary(t, `{"encryptionKey":`+tc.key+`}`)
			k := adbEncryptionKeyFromDetails(s.EncryptionKey, nil)
			require.NotNil(t, k)
			assert.Equal(t, tc.provider, k.provider)
			assert.Equal(t, tc.provider, k.args["provider"].Value)
			assert.Nil(t, k.args["timeActivated"].Value)
			assert.Equal(t, tc.values, keyValues(k))
			assert.Equal(t, tc.kmsKeyID, k.kmsKeyID)
			assert.Equal(t, tc.vaultID, k.vaultID)
		})
	}
}

func TestAdbEncryptionKeyFromDetailsAbsent(t *testing.T) {
	// Synthetic: a response without encryptionKey has no provider, not ORACLE_MANAGED.
	s := decodeAdbSummary(t, `{"id":"ocid1.autonomousdatabase.oc1..a"}`)
	assert.Nil(t, adbEncryptionKeyFromDetails(s.EncryptionKey, nil))
	assert.Empty(t, adbEncryptionKeyHistory(s.EncryptionKeyHistoryEntry))
}

func TestAdbEncryptionKeyHistory(t *testing.T) {
	// Synthetic: a database moved from an Oracle-managed key to an OCI Vault key.
	s := decodeAdbSummary(t, `{"encryptionKeyHistoryEntry":[
		{"encryptionKey":{"provider":"ORACLE_MANAGED"},"timeActivated":"2026-01-02T03:04:05.000Z"},
		{"timeActivated":"2026-02-01T00:00:00.000Z"},
		{"encryptionKey":{"provider":"OCI","kmsKeyId":"ocid1.key.oc1..k","vaultId":"ocid1.vault.oc1..v"},"timeActivated":"2026-03-04T05:06:07.000Z"}
	]}`)

	h := adbEncryptionKeyHistory(s.EncryptionKeyHistoryEntry)
	require.Len(t, h, 2, "the entry without a key is skipped")

	assert.Equal(t, "ORACLE_MANAGED", h[0].provider)
	assert.Equal(t, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), h[0].args["timeActivated"].Value.(*time.Time).UTC())

	assert.Equal(t, "OCI", h[1].provider)
	assert.Equal(t, "ocid1.key.oc1..k", h[1].kmsKeyID)
	assert.Equal(t, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), h[1].args["timeActivated"].Value.(*time.Time).UTC())
}

func TestAdbEncryptionKeyAlwaysFree(t *testing.T) {
	// Measured: Always Free Autonomous Database (OLTP, us-sanjose-1), 2026-12-03,
	// ListAutonomousDatabases item read with the oci CLI. The legacy kmsKeyId
	// holds a placeholder rather than a key OCID, and the history already
	// lists the current key.
	s := decodeAdbSummary(t, `{
		"isFreeTier": true,
		"kmsKeyId": "ORACLE_MANAGED_KEY",
		"encryptionKey": {"provider": "ORACLE_MANAGED"},
		"encryptionKeyHistoryEntry": [
			{"encryptionKey": {"provider": "ORACLE_MANAGED"}, "timeActivated": "2026-12-03T14:54:18.456Z"}
		]
	}`)

	k := adbEncryptionKeyFromDetails(s.EncryptionKey, nil)
	require.NotNil(t, k)
	assert.Equal(t, "ORACLE_MANAGED", k.provider)
	assert.Empty(t, k.kmsKeyID)

	h := adbEncryptionKeyHistory(s.EncryptionKeyHistoryEntry)
	require.Len(t, h, 1)
	assert.Equal(t, "ORACLE_MANAGED", h[0].provider)
	assert.Equal(t, time.Date(2026, 12, 3, 14, 54, 18, 456000000, time.UTC), h[0].args["timeActivated"].Value.(*time.Time).UTC())
}
