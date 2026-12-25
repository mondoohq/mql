// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	nethttp "net/http"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrock"
	bedrocktypes "github.com/aws/aws-sdk-go-v2/service/bedrock/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestFoundationModelRegion(t *testing.T) {
	// Synthetic: foundation model ARNs carry the region and no account.
	assert.Equal(t, "eu-central-1", foundationModelRegion("arn:aws:bedrock:eu-central-1::foundation-model/amazon.titan-embed-text-v2:0"))
	assert.Empty(t, foundationModelRegion("amazon.titan-embed-text-v2:0"))
}

func TestAvailabilityBool(t *testing.T) {
	// Synthetic: both states and the unset case.
	v, ok := availabilityBool(bedrocktypes.AuthorizationStatusAuthorized, bedrocktypes.AuthorizationStatusAuthorized)
	assert.True(t, ok)
	assert.True(t, v)

	v, ok = availabilityBool(bedrocktypes.AuthorizationStatusNotAuthorized, bedrocktypes.AuthorizationStatusAuthorized)
	assert.True(t, ok)
	assert.False(t, v)

	_, ok = availabilityBool(bedrocktypes.RegionAvailability(""), bedrocktypes.RegionAvailabilityAvailable)
	assert.False(t, ok, "an unset status is null, not false")
}

func TestPromptRouterModelArns(t *testing.T) {
	// Synthetic: a nil target model ARN is skipped.
	got := promptRouterModelArns([]bedrocktypes.PromptRouterTargetModel{
		{ModelArn: aws.String("arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-haiku")},
		{ModelArn: nil},
		{ModelArn: aws.String("arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-sonnet")},
	})
	assert.Equal(t, []any{
		"arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-haiku",
		"arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-sonnet",
	}, got)
	assert.Equal(t, []any{}, promptRouterModelArns(nil))
}

func TestBedrockTargetKind(t *testing.T) {
	// Synthetic: ARN shapes from the Bedrock prompt router and inference profile docs.
	assert.Equal(t, "foundationModel", bedrockTargetKind("arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0"))
	assert.Equal(t, "inferenceProfile", bedrockTargetKind("arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.anthropic.claude-3-haiku-20240307-v1:0"))
	assert.Equal(t, "inferenceProfile", bedrockTargetKind("arn:aws:bedrock:us-east-1:123456789012:application-inference-profile/abc123"))
	assert.Empty(t, bedrockTargetKind("arn:aws:bedrock:us-east-1:123456789012:prompt-router/xyz"))
	assert.Empty(t, bedrockTargetKind("anthropic.claude-3-haiku-20240307-v1:0"))
	assert.Empty(t, bedrockTargetKind(""))
}

func TestIsBedrockRegionUnsupported(t *testing.T) {
	// Measured: ListPromptRouters responses from regions without prompt routers, 2026-11-06.
	assert.True(t, isBedrockRegionUnsupported(&smithy.GenericAPIError{Code: "ValidationException", Message: "The requested operation is not recognized by the service."}))
	assert.True(t, isBedrockRegionUnsupported(&smithy.GenericAPIError{Code: "ValidationException", Message: "You don't have the permissions to perform the requested operation."}))
	// Measured: ListCustomModelDeployments answers 404 with an HTML body in a region without the API, 2026-11-06.
	assert.True(t, isBedrockRegionUnsupported(&smithyhttp.ResponseError{
		Response: &smithyhttp.Response{Response: &nethttp.Response{StatusCode: 404}},
		Err:      errors.New("deserialization failed, failed to decode response body"),
	}))
	// Synthetic: a real refusal, another validation error and a transport error are not region gaps.
	assert.False(t, isBedrockRegionUnsupported(&smithy.GenericAPIError{Code: "AccessDeniedException", Message: "User is not authorized"}))
	assert.False(t, isBedrockRegionUnsupported(&smithy.GenericAPIError{Code: "ValidationException", Message: "1 validation error detected: maxResults"}))
	assert.False(t, isBedrockRegionUnsupported(&smithyhttp.ResponseError{
		Response: &smithyhttp.Response{Response: &nethttp.Response{StatusCode: 500}},
		Err:      errors.New("internal"),
	}))
	assert.False(t, isBedrockRegionUnsupported(errors.New("dial tcp: connection refused")))
}

func TestBedrockCustomModelDeployments(t *testing.T) {
	const modelArn = "arn:aws:bedrock:us-east-1:123456789012:custom-model/m"
	model := func(rt *plugin.Runtime) *mqlAwsBedrockCustomModel {
		return &mqlAwsBedrockCustomModel{MqlRuntime: rt, Region: setString("us-east-1"), ModelArn: setString(modelArn)}
	}
	answer := func(t *testing.T, out any, err error) *plugin.Runtime {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			in, ok := params.(*bedrock.ListCustomModelDeploymentsInput)
			if !ok {
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			require.NotNil(t, in.ModelArnEquals, "the list must be filtered to the model")
			assert.Equal(t, modelArn, *in.ModelArnEquals)
			return out, err
		})
		return rt
	}

	// Synthetic: one deployment of the model.
	t.Run("filtered to the model", func(t *testing.T) {
		deploymentArn, name, servedArn := "arn:aws:bedrock:us-east-1:123456789012:custom-model-deployment/d", "prod", modelArn
		got := model(answer(t, &bedrock.ListCustomModelDeploymentsOutput{ModelDeploymentSummaries: []bedrocktypes.CustomModelDeploymentSummary{
			{CustomModelDeploymentArn: &deploymentArn, CustomModelDeploymentName: &name, ModelArn: &servedArn, Status: bedrocktypes.CustomModelDeploymentStatusActive},
		}}, nil)).GetDeployments()
		require.NoError(t, got.Error)
		require.Len(t, got.Data, 1)
		d := got.Data[0].(*mqlAwsBedrockCustomModelDeployment)
		assert.Equal(t, "prod", d.Name.Data)
		assert.Equal(t, "Active", d.Status.Data)
		assert.Equal(t, modelArn, d.cacheModelArn)
	})

	// Synthetic: the 404 a region without the API answers with, see TestIsBedrockRegionUnsupported.
	t.Run("region without the API", func(t *testing.T) {
		got := model(answer(t, nil, awsAPIErr(404, "UnknownError", "UnknownError"))).GetDeployments()
		require.NoError(t, got.Error)
		assert.False(t, got.IsNull())
		assert.Empty(t, got.Data)
	})

	t.Run("refused", func(t *testing.T) {
		testRefusedRead(t, "bedrock:ListCustomModelDeployments", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
			return model(rt).GetDeployments()
		})
	})
}
