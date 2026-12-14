// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	novaacttypes "github.com/aws/aws-sdk-go-v2/service/novaact/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNovaActExport(t *testing.T) {
	// Synthetic: no export configuration, and a bucket with a prefix.
	bucket, prefix := novaActExport(nil)
	assert.Empty(t, bucket)
	assert.Empty(t, prefix)

	bucket, prefix = novaActExport(&novaacttypes.WorkflowExportConfig{
		S3BucketName: aws.String("nova-exports"),
		S3KeyPrefix:  aws.String("checkout/"),
	})
	assert.Equal(t, "nova-exports", bucket)
	assert.Equal(t, "checkout/", prefix)
}

func TestNovaActTrace(t *testing.T) {
	// Synthetic: no trace location, and an S3 trace location.
	loc, typ := novaActTrace(nil)
	assert.Nil(t, loc)
	assert.Nil(t, typ)

	loc, typ = novaActTrace(&novaacttypes.TraceLocation{
		Location:     aws.String("s3://traces/run-1/"),
		LocationType: novaacttypes.TraceLocationTypeS3,
	})
	require.NotNil(t, loc)
	require.NotNil(t, typ)
	assert.Equal(t, "s3://traces/run-1/", *loc)
	assert.Equal(t, "S3", *typ)

	loc, typ = novaActTrace(&novaacttypes.TraceLocation{Location: aws.String("s3://traces/x/")})
	assert.Equal(t, "s3://traces/x/", *loc)
	assert.Nil(t, typ, "an unset type reads null")
}
