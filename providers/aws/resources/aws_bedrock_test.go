// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/bedrock"
	bedrocktypes "github.com/aws/aws-sdk-go-v2/service/bedrock/types"
	bedrockagenttypes "github.com/aws/aws-sdk-go-v2/service/bedrockagent/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
)

func TestEnumSliceToAny(t *testing.T) {
	t.Run("empty slice returns empty", func(t *testing.T) {
		result := enumSliceToAny([]bedrocktypes.ModelModality{})
		assert.Empty(t, result)
	})

	t.Run("converts modalities to string slice", func(t *testing.T) {
		modalities := []bedrocktypes.ModelModality{"TEXT", "IMAGE", "EMBEDDING"}
		result := enumSliceToAny(modalities)
		assert.Equal(t, []any{"TEXT", "IMAGE", "EMBEDDING"}, result)
	})

	t.Run("converts customization types", func(t *testing.T) {
		types := []bedrocktypes.ModelCustomization{"FINE_TUNING", "CONTINUED_PRE_TRAINING"}
		result := enumSliceToAny(types)
		assert.Equal(t, []any{"FINE_TUNING", "CONTINUED_PRE_TRAINING"}, result)
	})

	t.Run("nil slice returns empty", func(t *testing.T) {
		var s []bedrocktypes.InferenceType
		result := enumSliceToAny(s)
		assert.Empty(t, result)
	})
}

// TestBedrockCustomModelArgsAreSettableFields pins every argument the custom
// model init passes to a field the generated schema can actually set.
// SetAllData rejects an unknown key outright, so a stale argument left behind
// by a schema change does not degrade a field - it fails the whole resource on
// every typed reference, because this init runs on every NewResource for the
// type.
func TestBedrockCustomModelArgsAreSettableFields(t *testing.T) {
	args := bedrockCustomModelArgs(
		aws.String("arn:aws:bedrock:us-east-1:123456789012:custom-model/anthropic.claude/abc"),
		aws.String("tuned-claude"),
		"us-east-1",
		bedrocktypes.CustomizationTypeFineTuning,
		aws.Time(time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)),
		bedrocktypes.ModelStatusActive,
	)

	require.NotEmpty(t, args)
	// Synthetic: creation time and status from the ListCustomModels summary
	// reach the resource as its createdAt and status fields.
	assert.Equal(t, time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC), *args["createdAt"].Value.(*time.Time))
	assert.Equal(t, "Active", args["status"].Value)
	for key := range args {
		if key == "__id" {
			continue
		}
		_, ok := setDataFields["aws.bedrock.customModel."+key]
		assert.True(t, ok, "aws.bedrock.customModel has no settable field %q", key)
	}

	// The base model reaches the resource through the typed baseModel
	// accessor, never as a raw ARN argument.
	assert.NotContains(t, args, "baseModelArn")
}

// TestBedrockGuardrailArgsAreSettableFields pins every argument the guardrail
// lister and init pass to a field the schema can set, and the timestamps and
// description to the values the API returned.
func TestBedrockGuardrailArgsAreSettableFields(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	updated := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	// Synthetic: a READY guardrail as ListGuardrails summarizes it.
	args := bedrockGuardrailArgs(
		aws.String("arn:aws:bedrock:us-east-1:123456789012:guardrail/abc123"),
		aws.String("abc123"),
		aws.String("pii-filter"),
		"us-east-1",
		bedrocktypes.GuardrailStatusReady,
		aws.String("DRAFT"),
		aws.String("Blocks PII in prompts"),
		&created,
		&updated,
	)
	for key := range args {
		if key == "__id" {
			continue
		}
		_, ok := setDataFields["aws.bedrock.guardrail."+key]
		assert.True(t, ok, "aws.bedrock.guardrail has no settable field %q", key)
	}
	assert.Equal(t, created, *args["createdAt"].Value.(*time.Time))
	assert.Equal(t, updated, *args["updatedAt"].Value.(*time.Time))
	assert.Equal(t, "Blocks PII in prompts", args["description"].Value)
	assert.Equal(t, "READY", args["status"].Value)

	// Synthetic: a guardrail with no description and no update time reads
	// both as null rather than an empty string or the zero time.
	args = bedrockGuardrailArgs(aws.String("arn:aws:bedrock:us-east-1:123456789012:guardrail/def456"),
		aws.String("def456"), aws.String("g"), "us-east-1", bedrocktypes.GuardrailStatusCreating, aws.String("DRAFT"), nil, &created, nil)
	assert.Nil(t, args["description"].Value)
	assert.Nil(t, args["updatedAt"].Value)
}

func TestBedrockLoggingDestinationsFrom(t *testing.T) {
	// Synthetic: no logging configuration in the region.
	t.Run("nil config", func(t *testing.T) {
		assert.Equal(t, bedrockLoggingDestinations{}, bedrockLoggingDestinationsFrom(nil))
	})

	// Synthetic: S3 delivery only; CloudWatch destinations stay empty.
	t.Run("s3 only", func(t *testing.T) {
		got := bedrockLoggingDestinationsFrom(&bedrocktypes.LoggingConfig{
			S3Config: &bedrocktypes.S3Config{BucketName: aws.String("invocation-logs"), KeyPrefix: aws.String("bedrock/")},
		})
		assert.Equal(t, bedrockLoggingDestinations{s3BucketName: "invocation-logs"}, got)
	})

	// Synthetic: CloudWatch delivery with a large-data overflow bucket, which
	// must not be confused with the S3 delivery bucket.
	t.Run("cloudwatch with large data bucket", func(t *testing.T) {
		got := bedrockLoggingDestinationsFrom(&bedrocktypes.LoggingConfig{
			CloudWatchConfig: &bedrocktypes.CloudWatchConfig{
				LogGroupName:              aws.String("/bedrock/invocations"),
				RoleArn:                   aws.String("arn:aws:iam::123456789012:role/bedrock-logging"),
				LargeDataDeliveryS3Config: &bedrocktypes.S3Config{BucketName: aws.String("large-payloads")},
			},
		})
		assert.Equal(t, bedrockLoggingDestinations{
			logGroupName:      "/bedrock/invocations",
			roleArn:           "arn:aws:iam::123456789012:role/bedrock-logging",
			largeDataS3Bucket: "large-payloads",
		}, got)
	})

	// Synthetic: CloudWatch delivery without a large-data location.
	t.Run("cloudwatch without large data bucket", func(t *testing.T) {
		got := bedrockLoggingDestinationsFrom(&bedrocktypes.LoggingConfig{
			CloudWatchConfig: &bedrocktypes.CloudWatchConfig{LogGroupName: aws.String("lg")},
			S3Config:         &bedrocktypes.S3Config{BucketName: aws.String("b")},
		})
		assert.Equal(t, bedrockLoggingDestinations{logGroupName: "lg", s3BucketName: "b"}, got)
	})
}

func TestIsBedrockCustomModelArn(t *testing.T) {
	tests := []struct {
		name string
		arn  string
		want bool
	}{
		// Synthetic: the ARN shapes Bedrock documents for each model kind.
		{"custom model", "arn:aws:bedrock:us-east-1:123456789012:custom-model/amazon.titan-text-express-v1:0:8k/abc123", true},
		{"foundation model", "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-v2", false},
		{"imported model", "arn:aws:bedrock:us-east-1:123456789012:imported-model/abc123", false},
		{"other service", "arn:aws:sagemaker:us-east-1:123456789012:custom-model/x", false},
		{"not an arn", "custom-model/x", false},
		{"empty", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isBedrockCustomModelArn(tt.arn))
		})
	}
}

func TestBatchInferenceJobLocationsFrom(t *testing.T) {
	// Synthetic: S3 input and output with a customer-managed output key.
	t.Run("s3 input and encrypted output", func(t *testing.T) {
		got := batchInferenceJobLocationsFrom(
			&bedrocktypes.ModelInvocationJobInputDataConfigMemberS3InputDataConfig{
				Value: bedrocktypes.ModelInvocationJobS3InputDataConfig{S3Uri: aws.String("s3://batch-in/records.jsonl")},
			},
			&bedrocktypes.ModelInvocationJobOutputDataConfigMemberS3OutputDataConfig{
				Value: bedrocktypes.ModelInvocationJobS3OutputDataConfig{
					S3Uri:             aws.String("s3://batch-out/results/"),
					S3EncryptionKeyId: aws.String("alias/batch-output"),
				},
			},
		)
		assert.Equal(t, batchInferenceJobLocations{
			inputS3Uri:     "s3://batch-in/records.jsonl",
			outputS3Uri:    "s3://batch-out/results/",
			outputKmsKeyId: "alias/batch-output",
		}, got)
		assert.Equal(t, "batch-in", s3BucketNameFromUri(got.inputS3Uri))
		assert.Equal(t, "batch-out", s3BucketNameFromUri(got.outputS3Uri))
	})

	// Synthetic: output without a key leaves the key empty, so kmsKey is null.
	t.Run("output without key", func(t *testing.T) {
		got := batchInferenceJobLocationsFrom(nil,
			&bedrocktypes.ModelInvocationJobOutputDataConfigMemberS3OutputDataConfig{
				Value: bedrocktypes.ModelInvocationJobS3OutputDataConfig{S3Uri: aws.String("s3://batch-out")},
			},
		)
		assert.Equal(t, batchInferenceJobLocations{outputS3Uri: "s3://batch-out"}, got)
	})

	// Synthetic: an unset union yields no locations.
	t.Run("nil configs", func(t *testing.T) {
		assert.Equal(t, batchInferenceJobLocations{}, batchInferenceJobLocationsFrom(nil, nil))
	})
}

// TestBedrockGuardrailPolicyDictKeys pins the dict keys the guardrail's
// contextualGroundingPolicy and automatedReasoningPolicy doc comments name.
func TestBedrockGuardrailPolicyDictKeys(t *testing.T) {
	// Synthetic: shapes from the GetGuardrail API reference.
	grounding, err := convert.JsonToDict(&bedrocktypes.GuardrailContextualGroundingPolicy{
		Filters: []bedrocktypes.GuardrailContextualGroundingFilter{{
			Type:      bedrocktypes.GuardrailContextualGroundingFilterTypeGrounding,
			Threshold: aws.Float64(0.75),
			Action:    bedrocktypes.GuardrailContextualGroundingActionBlock,
			Enabled:   aws.Bool(true),
		}},
	})
	require.NoError(t, err)
	filters, ok := grounding["Filters"].([]any)
	require.True(t, ok, "Filters key missing: %v", grounding)
	require.Len(t, filters, 1)
	filter := filters[0].(map[string]any)
	assert.Equal(t, "GROUNDING", filter["Type"])
	assert.Equal(t, 0.75, filter["Threshold"])
	assert.Equal(t, "BLOCK", filter["Action"])
	assert.Equal(t, true, filter["Enabled"])

	reasoning, err := convert.JsonToDict(&bedrocktypes.GuardrailAutomatedReasoningPolicy{
		Policies:            []string{"arn:aws:bedrock:us-east-1:123456789012:automated-reasoning-policy/abc"},
		ConfidenceThreshold: aws.Float64(0.9),
	})
	require.NoError(t, err)
	assert.Equal(t, []any{"arn:aws:bedrock:us-east-1:123456789012:automated-reasoning-policy/abc"}, reasoning["Policies"])
	assert.Equal(t, 0.9, reasoning["ConfidenceThreshold"])
}

func TestBedrockKnowledgeBaseMetadataConfigurations(t *testing.T) {
	// Synthetic: one searchable and one non-searchable custom metadata field.
	got := bedrockKnowledgeBaseMetadataConfigurations([]bedrockagenttypes.MetadataConfiguration{
		{Name: aws.String("department"), Type: bedrockagenttypes.FieldTypeString, Searchability: bedrockagenttypes.SearchableStatusEnabled},
		{Name: aws.String("tags"), Type: bedrockagenttypes.FieldTypeStringList, Searchability: bedrockagenttypes.SearchableStatusDisabled},
	})
	assert.Equal(t, []any{
		map[string]any{"name": "department", "type": "STRING", "searchable": true},
		map[string]any{"name": "tags", "type": "STRING_LIST", "searchable": false},
	}, got)

	// A knowledge base without custom metadata fields reports an empty list.
	assert.Equal(t, []any{}, bedrockKnowledgeBaseMetadataConfigurations(nil))
}

func TestModelImportJobVpcIds(t *testing.T) {
	// Synthetic: a job created with a vpcConfig; no import job was run because
	// it needs real model weights in S3.
	subnets, sgs := modelImportJobVpcIds(&bedrock.GetModelImportJobOutput{
		VpcConfig: &bedrocktypes.VpcConfig{
			SubnetIds:        []string{"subnet-0a1b2c3d4e5f60718", "subnet-0f1e2d3c4b5a69788"},
			SecurityGroupIds: []string{"sg-0123456789abcdef0"},
		},
	})
	assert.Equal(t, []string{"subnet-0a1b2c3d4e5f60718", "subnet-0f1e2d3c4b5a69788"}, subnets)
	assert.Equal(t, []string{"sg-0123456789abcdef0"}, sgs)

	// Synthetic: a job without a vpcConfig runs outside a VPC.
	subnets, sgs = modelImportJobVpcIds(&bedrock.GetModelImportJobOutput{})
	assert.Nil(t, subnets)
	assert.Nil(t, sgs)

	// Synthetic: no detail response.
	subnets, sgs = modelImportJobVpcIds(nil)
	assert.Nil(t, subnets)
	assert.Nil(t, sgs)
}

func TestBedrockTrustedIdentitySourceArns(t *testing.T) {
	// Synthetic: one identity provider and one identity store trusted; no target showed this.
	providers, stores := bedrockTrustedIdentitySourceArns([]bedrockagenttypes.TrustedIdentitySource{
		&bedrockagenttypes.TrustedIdentitySourceMemberIdentityProviderArn{Value: "arn:aws:iam::111122223333:saml-provider/corp"},
		&bedrockagenttypes.TrustedIdentitySourceMemberIdentityStoreArn{Value: "arn:aws:identitystore::111122223333:identitystore/d-1234567890"},
		&bedrockagenttypes.TrustedIdentitySourceMemberIdentityProviderArn{Value: ""},
	})
	assert.Equal(t, []any{"arn:aws:iam::111122223333:saml-provider/corp"}, providers)
	assert.Equal(t, []any{"arn:aws:identitystore::111122223333:identitystore/d-1234567890"}, stores)

	// Synthetic: no trusted identity sources gives empty lists, not null.
	providers, stores = bedrockTrustedIdentitySourceArns(nil)
	assert.Equal(t, []any{}, providers)
	assert.Equal(t, []any{}, stores)
}

// Synthetic: a refused GetResourcePolicy. The policy, its statements and the
// verdicts drawn from them are all unknown.
func TestBedrockCustomModelRefusedResourcePolicy(t *testing.T) {
	model := func(rt *plugin.Runtime) *mqlAwsBedrockCustomModel {
		return &mqlAwsBedrockCustomModel{
			MqlRuntime: rt,
			Region:     setString("us-east-1"),
			ModelArn:   setString("arn:aws:bedrock:us-east-1:123456789012:custom-model/m"),
		}
	}
	t.Run("resourcePolicy", func(t *testing.T) {
		testRefusedRead(t, "bedrock:GetResourcePolicy", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[string] {
			return model(rt).GetResourcePolicy()
		})
	})
	t.Run("policyStatements", func(t *testing.T) {
		testRefusedRead(t, "bedrock:GetResourcePolicy", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
			return model(rt).GetPolicyStatements()
		})
	})
	t.Run("isPublic", func(t *testing.T) {
		testRefusedRead(t, "bedrock:GetResourcePolicy", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[bool] {
			return model(rt).GetIsPublic()
		})
	})
	t.Run("hasWildcardPolicy", func(t *testing.T) {
		testRefusedRead(t, "bedrock:GetResourcePolicy", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[bool] {
			return model(rt).GetHasWildcardPolicy()
		})
	})

	// Synthetic: a model without a policy still reads as one that grants nothing.
	t.Run("no policy attached", func(t *testing.T) {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			if _, ok := params.(*bedrock.GetResourcePolicyInput); !ok {
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			return nil, awsAPIErr(404, "ResourceNotFoundException", "no resource policy")
		})
		m := model(rt)
		policy := m.GetResourcePolicy()
		require.NoError(t, policy.Error)
		assert.False(t, policy.IsNull())
		assert.Empty(t, policy.Data)
		wildcard := m.GetHasWildcardPolicy()
		require.NoError(t, wildcard.Error)
		assert.False(t, wildcard.IsNull())
		assert.False(t, wildcard.Data)
	})
}

func TestBedrockGuardrailVersions(t *testing.T) {
	const guardrailArn = "arn:aws:bedrock:us-east-1:123456789012:guardrail/g-1"
	guardrail := func(rt *plugin.Runtime) *mqlAwsBedrockGuardrail {
		return &mqlAwsBedrockGuardrail{MqlRuntime: rt, Region: setString("us-east-1"), Arn: setString(guardrailArn)}
	}

	// Synthetic: the working version and one published version.
	t.Run("versions", func(t *testing.T) {
		created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			in, ok := params.(*bedrock.ListGuardrailsInput)
			if !ok {
				return nil, fmt.Errorf("unexpected operation %T", params)
			}
			assert.Equal(t, guardrailArn, *in.GuardrailIdentifier)
			draft, one := "DRAFT", "1"
			id := guardrailArn
			return &bedrock.ListGuardrailsOutput{Guardrails: []bedrocktypes.GuardrailSummary{
				{Arn: &id, Version: &draft, Status: bedrocktypes.GuardrailStatusUpdating},
				{Arn: &id, Version: &one, Status: bedrocktypes.GuardrailStatusReady, CreatedAt: &created},
			}}, nil
		})
		got := guardrail(rt).GetVersions()
		require.NoError(t, got.Error)
		require.Len(t, got.Data, 2)
		draft := got.Data[0].(*mqlAwsBedrockGuardrailVersion)
		assert.Equal(t, "DRAFT", draft.Version.Data)
		assert.Equal(t, "UPDATING", draft.Status.Data)
		one := got.Data[1].(*mqlAwsBedrockGuardrailVersion)
		assert.Equal(t, "1", one.Version.Data)
		assert.Equal(t, "READY", one.Status.Data)
		assert.Equal(t, created, *one.CreatedAt.Data)
	})

	t.Run("refused", func(t *testing.T) {
		testRefusedRead(t, "bedrock:ListGuardrails", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
			return guardrail(rt).GetVersions()
		})
	})
}

func TestBedrockCustomModelExternalAccountPrincipals(t *testing.T) {
	// Synthetic: no target showed these policies; the cases are in
	// checkExternalAccountPrincipals.
	checkExternalAccountPrincipals(t, func(doc, account string) externalAccountsSubject {
		r := &mqlAwsBedrockCustomModel{
			MqlRuntime: testRuntime(),
			ModelArn:   setString("arn:aws:bedrock:us-east-1:" + account + ":custom-model/example-model"),
		}
		r.ResourcePolicy = setString(doc)
		return externalAccountsSubject{r.externalAccountPrincipals, &r.ExternalAccountPrincipals, &r.PolicyStatements}
	})
}
