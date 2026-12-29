// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/bedrock"
	bedrocktypes "github.com/aws/aws-sdk-go-v2/service/bedrock/types"
	"github.com/aws/aws-sdk-go-v2/service/bedrockagent"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestBedrockImportedModelImportJob(t *testing.T) {
	const modelArn = "arn:aws:bedrock:us-east-1:123456789012:imported-model/m"
	jobArn := "arn:aws:bedrock:us-east-1:123456789012:model-import-job/j"
	model := func(rt *plugin.Runtime) *mqlAwsBedrockImportedModel {
		m := &mqlAwsBedrockImportedModel{MqlRuntime: rt, Region: setString("us-east-1"), Arn: setString(modelArn)}
		m.cacheRegion = "us-east-1"
		return m
	}
	// answer serves the model, then job or err for the import job, and counts
	// the job calls.
	answer := func(modelJob *string, job *bedrock.GetModelImportJobOutput, err error, jobCalls *int) func(any) (any, error) {
		return func(params any) (any, error) {
			switch in := params.(type) {
			case *bedrock.GetImportedModelInput:
				return &bedrock.GetImportedModelOutput{JobArn: modelJob}, nil
			case *bedrock.GetModelImportJobInput:
				if *in.JobIdentifier != jobArn {
					return nil, fmt.Errorf("unexpected job %q", *in.JobIdentifier)
				}
				*jobCalls++
				return job, err
			}
			return nil, fmt.Errorf("unexpected operation %T", params)
		}
	}
	read := func(t *testing.T, answer func(any) (any, error)) *plugin.TValue[*mqlAwsBedrockModelImportJob] {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, answer)
		return model(rt).GetImportJob()
	}

	// Synthetic: the role is read from the same response, without a second call.
	t.Run("job with its role", func(t *testing.T) {
		calls := 0
		name, role := "import", "arn:aws:iam::123456789012:role/import"
		got := read(t, answer(&jobArn, &bedrock.GetModelImportJobOutput{
			JobArn: &jobArn, JobName: &name, RoleArn: &role, Status: bedrocktypes.ModelImportJobStatusCompleted,
		}, nil, &calls))
		require.NoError(t, got.Error)
		assert.Equal(t, "import", got.Data.JobName.Data)
		assert.Equal(t, "Completed", got.Data.Status.Data)
		assert.Equal(t, role, got.Data.GetRoleArn().Data)
		assert.Equal(t, 1, calls)
	})

	// Synthetic: neither a model without a job nor a job that is gone is an error.
	t.Run("no job", func(t *testing.T) {
		calls := 0
		got := read(t, answer(nil, nil, nil, &calls))
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
		assert.Zero(t, calls)

		got = read(t, answer(&jobArn, nil, awsAPIErr(404, "ResourceNotFoundException", "no job"), &calls))
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
	})

	t.Run("refused", func(t *testing.T) {
		calls := 0
		refused := awsAPIErr(403, "AccessDeniedException", "not authorized")
		testRefusedRead(t, "bedrock:GetModelImportJob", answer(&jobArn, nil, refused, &calls), func(rt *plugin.Runtime) *plugin.TValue[*mqlAwsBedrockModelImportJob] {
			return model(rt).GetImportJob()
		})
	})
}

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

func TestIsBedrockModelImportNotOfferedError(t *testing.T) {
	refusal := func(code, message string) error {
		return fmt.Errorf("operation error Bedrock: ListImportedModels, %w", &awshttp.ResponseError{
			ResponseError: &smithyhttp.ResponseError{
				Response: &smithyhttp.Response{Response: &http.Response{StatusCode: 403}},
				Err:      &smithy.GenericAPIError{Code: code, Message: message},
			},
		})
	}

	// Measured: ListImportedModels in eu-west-2 and 12 other regions without
	// Custom Model Import, called by an IAM user that can list imported models
	// in us-east-1, 2026-12-21.
	notOffered := refusal("AccessDeniedException", "Your account is not authorized to invoke this API operation.")
	assert.True(t, isBedrockModelImportNotOfferedError(notOffered))
	// The generic classifier takes it for a denial, so it has to be asked second.
	assert.True(t, Is400AccessDeniedError(notOffered))

	// Synthetic: denials by an identity policy and by a service control policy.
	for _, message := range []string{
		"User: arn:aws:iam::123456789012:user/scanner is not authorized to perform: bedrock:ListImportedModels because no identity-based policy allows the bedrock:ListImportedModels action",
		"User: arn:aws:iam::123456789012:user/scanner is not authorized to perform: bedrock:ListImportedModels with an explicit deny in a service control policy",
	} {
		assert.False(t, isBedrockModelImportNotOfferedError(refusal("AccessDeniedException", message)), message)
	}

	// Synthetic: the same text under another code, a transport error, and nil.
	assert.False(t, isBedrockModelImportNotOfferedError(refusal("ThrottlingException", "Your account is not authorized to invoke this API operation.")))
	assert.False(t, isBedrockModelImportNotOfferedError(errors.New("dial tcp: i/o timeout")))
	assert.False(t, isBedrockModelImportNotOfferedError(nil))
}

func TestBedrockPromptCustomerEncryptionKey(t *testing.T) {
	read := func(t *testing.T, answer any) *plugin.TValue[*mqlAwsKmsKey] {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			if _, ok := params.(*bedrockagent.GetPromptInput); !ok {
				return nil, fmt.Errorf("unexpected call %T", params)
			}
			if err, ok := answer.(error); ok {
				return nil, err
			}
			return answer, nil
		})
		return (&mqlAwsBedrockPrompt{MqlRuntime: rt, Region: setString("us-east-1"), Id: setString("PROMPT1")}).GetCustomerEncryptionKey()
	}
	// Synthetic: a prompt with the AWS owned key; no target showed this.
	got := read(t, &bedrockagent.GetPromptOutput{})
	require.NoError(t, got.Error)
	assert.True(t, got.IsNull())

	// Synthetic: the refusal of a role without bedrock:GetPrompt.
	enableStructuredErrors(t)
	requireForbidden(t, read(t, awsAPIErr(403, "AccessDeniedException", "User is not authorized to perform: bedrock:GetPrompt")).Error, "bedrock:GetPrompt")
}
