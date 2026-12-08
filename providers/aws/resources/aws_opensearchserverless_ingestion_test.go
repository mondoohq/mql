// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	aosstypes "github.com/aws/aws-sdk-go-v2/service/opensearchserverless/types"
	"github.com/stretchr/testify/assert"
)

func TestAossIngestionIssues(t *testing.T) {
	// Synthetic: one alert with a message, one without.
	alerts := aossIngestionIssues([]aosstypes.IngestionAlert{
		{Code: aosstypes.IngestionAlertCodeSourceAccessDenied, Message: aws.String("cannot read bucket")},
		{Code: aosstypes.IngestionAlertCodeInternalServerError},
	})
	assert.Equal(t, []any{
		map[string]any{"code": "SOURCE_ACCESS_DENIED", "message": "cannot read bucket"},
		map[string]any{"code": "INTERNAL_SERVER_ERROR", "message": ""},
	}, alerts)

	// Synthetic: failure reasons decode the same way.
	reasons := aossIngestionIssues([]aosstypes.IngestionFailureReason{
		{Code: aosstypes.IngestionFailureCodeDestinationAccessDenied, Message: aws.String("denied")},
	})
	assert.Equal(t, []any{map[string]any{"code": "DESTINATION_ACCESS_DENIED", "message": "denied"}}, reasons)

	// Synthetic: none reported is an empty list.
	assert.Equal(t, []any{}, aossIngestionIssues[aosstypes.IngestionAlert](nil))
}

func TestAossS3Counts(t *testing.T) {
	// Synthetic: counts reported.
	d, i, f := aossS3Counts(&aosstypes.IngestionStatistics{S3: &aosstypes.S3Statistics{
		ObjectsDiscovered: aws.Int64(10), ObjectsIngested: aws.Int64(8), ObjectsFailed: aws.Int64(2),
	}})
	assert.EqualValues(t, 10, *d)
	assert.EqualValues(t, 8, *i)
	assert.EqualValues(t, 2, *f)

	// Synthetic: no statistics yet reads as null, not zero.
	d, i, f = aossS3Counts(nil)
	assert.Nil(t, d)
	assert.Nil(t, i)
	assert.Nil(t, f)
	d, _, _ = aossS3Counts(&aosstypes.IngestionStatistics{})
	assert.Nil(t, d)
}

func TestAossBucketRef(t *testing.T) {
	// Synthetic: a bucket name, a bucket ARN, and none.
	assert.Equal(t, "docs-bucket", aossBucketRef("docs-bucket")["name"].Value)
	assert.Nil(t, aossBucketRef("docs-bucket")["arn"])
	assert.Equal(t, "arn:aws:s3:::docs-bucket", aossBucketRef("arn:aws:s3:::docs-bucket")["arn"].Value)
	assert.Nil(t, aossBucketRef("arn:aws:s3:::docs-bucket")["name"])
	assert.Nil(t, aossBucketRef(""))
}
