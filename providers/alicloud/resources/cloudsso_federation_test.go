// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	cloudssoclient "github.com/alibabacloud-go/cloudsso-20210515/client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCloudssoStatusEnabled(t *testing.T) {
	assert.True(t, cloudssoStatusEnabled(new("Enabled")))
	assert.True(t, cloudssoStatusEnabled(new("enabled")))
	assert.True(t, cloudssoStatusEnabled(new(" Enabled ")))
	assert.False(t, cloudssoStatusEnabled(new("Disabled")))
	// a status nobody could read must not report a control that may not be in
	// place
	assert.False(t, cloudssoStatusEnabled(nil))
	assert.False(t, cloudssoStatusEnabled(new("")))
}

func TestCloudssoTaskSucceeded(t *testing.T) {
	assert.True(t, cloudssoTaskSucceeded(new("Success")))
	assert.True(t, cloudssoTaskSucceeded(new("success")))
	// a failed revocation leaves the access it was withdrawing still granted
	assert.False(t, cloudssoTaskSucceeded(new("Failed")))
	// a task still running has not withdrawn anything yet either
	assert.False(t, cloudssoTaskSucceeded(new("InProgress")))
	assert.False(t, cloudssoTaskSucceeded(nil))
}

func TestSamlIdPCertificateTexts(t *testing.T) {
	// Synthetic: ListExternalSAMLIdPCertificates records, shaped after the
	// CloudSSO API reference; no target showed this.
	var body cloudssoclient.ListExternalSAMLIdPCertificatesResponseBody
	require.NoError(t, json.Unmarshal([]byte(`{"SAMLIdPCertificates": [
		{"CertificateId": "idp-c-1", "X509Certificate": "MIIDpDCCAoygAwIBAgIG"},
		{"CertificateId": "idp-c-2", "X509Certificate": ""},
		{"CertificateId": "idp-c-3", "X509Certificate": " MIIB "}
	]}`), &body))
	assert.Equal(t, []string{"MIIDpDCCAoygAwIBAgIG", "MIIB"}, samlIdPCertificateTexts(body.SAMLIdPCertificates))
	assert.Empty(t, samlIdPCertificateTexts(nil))
}
