// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	opensearch_types "github.com/aws/aws-sdk-go-v2/service/opensearch/types"
	"github.com/stretchr/testify/assert"
)

func TestOpensearchIngestionIssues(t *testing.T) {
	// Synthetic: no failure reasons; no target showed this.
	assert.Equal(t, []any{}, opensearchIngestionIssues(nil))
	// Synthetic: one failure reason with and one without a message; no target showed this.
	got := opensearchIngestionIssues([]opensearch_types.IngestionIssue{
		{Code: opensearch_types.IngestionIssueCode("SOURCE_ACCESS_DENIED"), Message: aws.String("access denied to bucket")},
		{Code: opensearch_types.IngestionIssueCode("INTERNAL_ERROR")},
	})
	assert.Equal(t, []any{
		map[string]any{"code": "SOURCE_ACCESS_DENIED", "message": "access denied to bucket"},
		map[string]any{"code": "INTERNAL_ERROR", "message": ""},
	}, got)
}

func TestOpensearchStreamSourceBuckets(t *testing.T) {
	// Synthetic: no source; no target showed this.
	assert.Empty(t, opensearchStreamSourceBuckets(nil))
	assert.Empty(t, opensearchStreamSourceBuckets(&opensearch_types.IngestionStreamSource{}))
	// Synthetic: a name, an ARN and an entry without a bucket; no target showed this.
	got := opensearchStreamSourceBuckets(&opensearch_types.IngestionStreamSource{S3: &opensearch_types.IngestionStreamS3Source{
		SqsArn: aws.String("arn:aws:sqs:us-east-1:123456789012:events"),
		Buckets: []opensearch_types.IngestionStreamBucketConfig{
			{Bucket: aws.String("docs")},
			{Bucket: nil},
			{Bucket: aws.String("arn:aws:s3:::more-docs")},
		},
	}})
	assert.Equal(t, []string{"docs", "arn:aws:s3:::more-docs"}, got)
}

func TestOpensearchJobSource(t *testing.T) {
	// Synthetic: no source; no target showed this.
	bucket, prefix := opensearchJobSource(nil)
	assert.Equal(t, "", bucket)
	assert.Equal(t, "", prefix)
	// Synthetic: a bucket limited to a key prefix; no target showed this.
	bucket, prefix = opensearchJobSource(&opensearch_types.IngestionJobSource{S3: &opensearch_types.IngestionJobS3Source{
		Bucket:    aws.String("docs"),
		KeyPrefix: aws.String("2026/"),
	}})
	assert.Equal(t, "docs", bucket)
	assert.Equal(t, "2026/", prefix)
}
