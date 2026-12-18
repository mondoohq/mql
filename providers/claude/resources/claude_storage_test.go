// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
)

// Synthetic: an active S3 bucket with a failing access check and a GCS
// bucket still pending configuration, shaped after the API reference.
func TestExternalStorageArgs(t *testing.T) {
	s3 := externalStorageArgs(decodeAPI[anthropic.BetaExternalStorage](t, `{
		"id": "estrg_01", "type": "external_storage", "display_name": "prod logs",
		"provider_config": {"type": "aws", "account_id": "111122223333", "bucket_name": "claude-data", "region": "us-east-1"},
		"status": {"type": "active", "healthy": false, "last_checked_at": "2026-11-30T12:00:00Z"},
		"setup_template_version": "3",
		"user_profile_id": null
	}`))
	assert.Equal(t, "aws", s3["provider"].Value)
	assert.Equal(t, "111122223333", s3["awsAccountId"].Value)
	assert.Nil(t, s3["gcpProjectNumber"].Value)
	assert.Equal(t, "active", s3["status"].Value)
	// A failed check is a stated false.
	assert.Equal(t, false, s3["healthy"].Value)
	assert.NotNil(t, s3["lastCheckedAt"].Value)
	assert.Nil(t, s3["removalStarted"].Value)

	gcs := externalStorageArgs(decodeAPI[anthropic.BetaExternalStorage](t, `{
		"id": "estrg_02", "type": "external_storage", "display_name": null,
		"provider_config": {"type": "gcp", "project_number": "123456789012", "bucket_name": "claude-eu", "region": "europe-west4"},
		"status": {"type": "pending_configuration"},
		"setup_template_version": null
	}`))
	assert.Nil(t, gcs["displayName"].Value)
	assert.Equal(t, "123456789012", gcs["gcpProjectNumber"].Value)
	assert.Nil(t, gcs["awsAccountId"].Value)
	// No check ran yet: null, not a failed check.
	assert.Nil(t, gcs["healthy"].Value)
	assert.Nil(t, gcs["lastCheckedAt"].Value)
	assert.Nil(t, gcs["setupTemplateVersion"].Value)
}
