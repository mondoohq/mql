// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrock"
	bedrocktypes "github.com/aws/aws-sdk-go-v2/service/bedrock/types"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestImportedModelSource(t *testing.T) {
	const jobArn = "arn:aws:bedrock:us-east-1:123456789012:model-import-job/abcdef123456"
	model := func(rt *plugin.Runtime) *mqlAwsBedrockImportedModel {
		m := &mqlAwsBedrockImportedModel{MqlRuntime: rt, Arn: setString("arn:aws:bedrock:us-east-1:123456789012:imported-model/abcdef123456")}
		m.cacheRegion = "us-east-1"
		return m
	}
	read := func(detail *bedrock.GetImportedModelOutput) *mqlAwsBedrockImportedModel {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			switch params.(type) {
			case *bedrock.GetImportedModelInput:
				return detail, nil
			case *s3.HeadBucketInput:
				return &s3.HeadBucketOutput{}, nil
			}
			return nil, fmt.Errorf("unexpected operation %T", params)
		})
		return model(rt)
	}

	// Synthetic: a model imported from S3.
	m := read(&bedrock.GetImportedModelOutput{
		JobArn:  aws.String(jobArn),
		JobName: aws.String("import-ranker"),
		ModelDataSource: &bedrocktypes.ModelDataSourceMemberS3DataSource{
			Value: bedrocktypes.S3DataSource{S3Uri: aws.String("s3://acme-models/ranker/")},
		},
	})
	assert.Equal(t, "s3://acme-models/ranker/", m.GetModelDataSourceUri().Data)
	assert.Equal(t, "import-ranker", m.GetImportJobName().Data)
	assert.Equal(t, jobArn, m.GetImportJobArn().Data)
	bucket := m.GetModelDataBucket()
	require.NoError(t, bucket.Error)
	require.NotNil(t, bucket.Data)
	assert.Equal(t, "acme-models", bucket.Data.Name.Data)

	// Synthetic: AWS names neither a source nor a job.
	m = read(&bedrock.GetImportedModelOutput{})
	assert.True(t, m.GetModelDataSourceUri().IsNull())
	assert.True(t, m.GetModelDataBucket().IsNull())
	assert.True(t, m.GetImportJobName().IsNull())
	assert.True(t, m.GetImportJobArn().IsNull())

	// Synthetic: GetImportedModel is refused.
	testRefusedRead(t, "bedrock:GetImportedModel", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[string] {
		return model(rt).GetModelDataSourceUri()
	})
}
