// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	s3vtypes "github.com/aws/aws-sdk-go-v2/service/s3vectors/types"
	"github.com/stretchr/testify/assert"
)

func TestS3VectorsEncryption(t *testing.T) {
	// Synthetic: KMS-encrypted bucket.
	sse, key := s3VectorsEncryption(&s3vtypes.EncryptionConfiguration{
		SseType:   s3vtypes.SseTypeAwsKms,
		KmsKeyArn: aws.String("arn:aws:kms:us-east-1:123456789012:key/k1"),
	})
	assert.Equal(t, "aws:kms", sse)
	assert.Equal(t, "arn:aws:kms:us-east-1:123456789012:key/k1", key)

	// Synthetic: S3 managed keys never resolve to a KMS key.
	sse, key = s3VectorsEncryption(&s3vtypes.EncryptionConfiguration{
		SseType:   s3vtypes.SseTypeAes256,
		KmsKeyArn: aws.String("arn:aws:kms:us-east-1:123456789012:key/stale"),
	})
	assert.Equal(t, "AES256", sse)
	assert.Empty(t, key)

	// Synthetic: no configuration reads as unknown.
	sse, key = s3VectorsEncryption(nil)
	assert.Empty(t, sse)
	assert.Empty(t, key)
}

func TestS3VectorBucketArnOfIndex(t *testing.T) {
	// Synthetic: ARN shape from the S3 Vectors API reference.
	assert.Equal(t, "arn:aws:s3vectors:us-east-1:123456789012:bucket/kb-vectors",
		s3VectorBucketArnOfIndex("arn:aws:s3vectors:us-east-1:123456789012:bucket/kb-vectors/index/docs"))
	assert.Empty(t, s3VectorBucketArnOfIndex("arn:aws:s3vectors:us-east-1:123456789012:bucket/kb-vectors"))
	assert.Empty(t, s3VectorBucketArnOfIndex("not-an-arn"))
	assert.Empty(t, s3VectorBucketArnOfIndex(""))
}

func TestS3VectorsLoggingTarget(t *testing.T) {
	// Synthetic: logging disabled, reported with or without an empty status; no target showed this.
	assert.Nil(t, s3VectorsLoggingTarget(nil))
	assert.Nil(t, s3VectorsLoggingTarget(&s3vtypes.VectorBucketLoggingStatus{}))
	assert.Nil(t, s3VectorsLoggingTarget(&s3vtypes.VectorBucketLoggingStatus{LoggingEnabled: &s3vtypes.LoggingEnabled{}}))

	// Synthetic: logging to a bucket with an empty prefix; no target showed this.
	got := s3VectorsLoggingTarget(&s3vtypes.VectorBucketLoggingStatus{LoggingEnabled: &s3vtypes.LoggingEnabled{
		TargetBucket: aws.String("access-logs"),
		TargetPrefix: aws.String(""),
	}})
	if assert.NotNil(t, got) {
		assert.Equal(t, "access-logs", aws.ToString(got.TargetBucket))
		assert.Equal(t, "", aws.ToString(got.TargetPrefix))
	}
}

func TestVectorBucketExternalAccountPrincipals(t *testing.T) {
	// Synthetic: no target showed these policies; the cases are in
	// checkExternalAccountPrincipals.
	checkExternalAccountPrincipals(t, func(doc, account string) externalAccountsSubject {
		r := &mqlAwsS3vectorsVectorBucket{
			MqlRuntime: testRuntime(),
			Arn:        setString("arn:aws:s3vectors:us-east-1:" + account + ":bucket/embeddings"),
		}
		// GetVectorBucketPolicy already answered with doc.
		r.policyFetched.Store(true)
		r.policyText = doc
		r.policyAbsent = doc == ""
		return externalAccountsSubject{r.externalAccountPrincipals, &r.ExternalAccountPrincipals, &r.PolicyStatements}
	})
}
