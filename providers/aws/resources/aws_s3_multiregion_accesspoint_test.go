// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	s3controltypes "github.com/aws/aws-sdk-go-v2/service/s3control/types"
	"github.com/stretchr/testify/assert"
)

func TestOwnedMultiRegionBuckets(t *testing.T) {
	// Synthetic: a bucket of the account, one of another account, and an entry
	// without a bucket name.
	got := ownedMultiRegionBuckets([]s3controltypes.RegionReport{
		{Bucket: aws.String("mine"), BucketAccountId: aws.String("111122223333")},
		{Bucket: aws.String("theirs"), BucketAccountId: aws.String("444455556666")},
		{BucketAccountId: aws.String("111122223333")},
	}, "111122223333")
	assert.Equal(t, []string{"mine"}, got)
}
