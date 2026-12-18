// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/IBM/cloud-databases-go-sdk/clouddatabasesv5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsDatabaseService(t *testing.T) {
	assert.True(t, isDatabaseService("databases-for-postgresql"))
	assert.True(t, isDatabaseService("databases-for-mongodb"))
	assert.True(t, isDatabaseService("messages-for-rabbitmq"))
	assert.False(t, isDatabaseService("cloud-object-storage"))
	assert.False(t, isDatabaseService("databases"))
}

func TestPlatformKey(t *testing.T) {
	d := &clouddatabasesv5.Deployment{PlatformOptions: map[string]any{
		"disk_encryption_key_crn": "crn:key:1",
	}}
	assert.Equal(t, "crn:key:1", platformKey(d, "disk_encryption_key_crn"))
	assert.Equal(t, "", platformKey(d, "backup_encryption_key_crn"), "an IBM-managed key has no CRN")
	assert.Equal(t, "", platformKey(nil, "disk_encryption_key_crn"))
}

func TestConnectionCACertificate(t *testing.T) {
	der := testCertificateDER(t)
	pemDoc := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	b64 := base64.StdEncoding.EncodeToString([]byte(pemDoc))

	// Synthetic: a PostgreSQL connection response, shaped after the SDK's
	// ConnectionConnection models, where the cli and postgres methods each
	// carry the deployment's certificate; no target showed this.
	var res map[string]any
	require.NoError(t, json.Unmarshal([]byte(`{"connection": {
		"postgres": {"type": "uri", "composed": ["postgres://admin:$PASSWORD@host:31234/ibmclouddb?sslmode=verify-full"],
			"certificate": {"name": "ca-1", "certificate_base64": "`+b64+`"}},
		"cli": {"type": "cli", "bin": "psql", "certificate": {"name": "ca-1", "certificate_base64": "not base64!"}}
	}}`), &res))
	assert.Equal(t, pemDoc, connectionCACertificate(res), "a method whose certificate does not decode is passed over")

	// Synthetic: a connection method without a certificate, and no connection.
	require.NoError(t, json.Unmarshal([]byte(`{"connection": {"https": {"type": "uri"}}}`), &res))
	assert.Equal(t, "", connectionCACertificate(res))
	assert.Equal(t, "", connectionCACertificate(map[string]any{}))
}
