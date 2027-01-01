// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	lextypes "github.com/aws/aws-sdk-go-v2/service/lexmodelsv2/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseLexBotAliasArn(t *testing.T) {
	// Synthetic: alias ARN in the documented bot-alias/<botId>/<aliasId> form.
	region, account, botId, aliasId, err := parseLexBotAliasArn("arn:aws:lex:us-east-1:123456789012:bot-alias/ABCDEFGHIJ/TSTALIASID")
	require.NoError(t, err)
	assert.Equal(t, "us-east-1", region)
	assert.Equal(t, "123456789012", account)
	assert.Equal(t, "ABCDEFGHIJ", botId)
	assert.Equal(t, "TSTALIASID", aliasId)

	// Synthetic: a bot ARN, a non-Lex ARN, a truncated alias ARN, and garbage are rejected.
	for _, bad := range []string{
		"arn:aws:lex:us-east-1:123456789012:bot/ABCDEFGHIJ",
		"arn:aws:lambda:us-east-1:123456789012:bot-alias/ABCDEFGHIJ/TSTALIASID",
		"arn:aws:lex:us-east-1:123456789012:bot-alias/ABCDEFGHIJ/",
		"not-an-arn",
	} {
		_, _, _, _, err := parseLexBotAliasArn(bad)
		assert.Error(t, err, bad)
	}
}

func TestLexSlotTypeRef(t *testing.T) {
	// Synthetic: built-in slot types are named AMAZON.*, custom ones carry a generated ID.
	custom, builtIn := lexSlotTypeRef("AMAZON.Number")
	assert.Equal(t, "", custom)
	assert.Equal(t, "AMAZON.Number", builtIn)

	custom, builtIn = lexSlotTypeRef("ABCDEF1234")
	assert.Equal(t, "ABCDEF1234", custom)
	assert.Equal(t, "", builtIn)

	custom, builtIn = lexSlotTypeRef("")
	assert.Equal(t, "", custom)
	assert.Equal(t, "", builtIn)
}

func TestLambdaFunctionArnWithoutQualifier(t *testing.T) {
	// Synthetic: Lex code hooks may name a function by alias or version.
	assert.Equal(t, "arn:aws:lambda:us-east-1:123456789012:function:hook",
		lambdaFunctionArnWithoutQualifier("arn:aws:lambda:us-east-1:123456789012:function:hook:live"))
	assert.Equal(t, "arn:aws:lambda:us-east-1:123456789012:function:hook",
		lambdaFunctionArnWithoutQualifier("arn:aws:lambda:us-east-1:123456789012:function:hook:7"))
	assert.Equal(t, "arn:aws:lambda:us-east-1:123456789012:function:hook",
		lambdaFunctionArnWithoutQualifier("arn:aws:lambda:us-east-1:123456789012:function:hook"))
	assert.Equal(t, "", lambdaFunctionArnWithoutQualifier(""))
}

func TestDecodeLexGenerativeAI(t *testing.T) {
	// Synthetic: no settings means every feature is off.
	assert.Equal(t, lexGenerativeAI{}, decodeLexGenerativeAI(nil))

	model := &lextypes.BedrockModelSpecification{ModelArn: aws.String("arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0")}
	g := decodeLexGenerativeAI(&lextypes.GenerativeAISettings{
		RuntimeSettings: &lextypes.RuntimeSettings{
			NluImprovement:            &lextypes.NluImprovementSpecification{Enabled: true, AssistedNluMode: lextypes.AssistedNluModeFallback},
			SlotResolutionImprovement: &lextypes.SlotResolutionImprovementSpecification{Enabled: true, BedrockModelSpecification: model},
		},
		BuildtimeSettings: &lextypes.BuildtimeSettings{
			DescriptiveBotBuilder:     &lextypes.DescriptiveBotBuilderSpecification{Enabled: false},
			SampleUtteranceGeneration: &lextypes.SampleUtteranceGenerationSpecification{Enabled: true, BedrockModelSpecification: model},
		},
	})
	assert.True(t, g.assistedNluEnabled)
	assert.Equal(t, "Fallback", g.assistedNluMode)
	assert.True(t, g.slotResolution.enabled)
	assert.Same(t, model, g.slotResolution.model)
	assert.False(t, g.descriptiveBotBuilder.enabled)
	assert.Nil(t, g.descriptiveBotBuilder.model)
	assert.True(t, g.sampleUtteranceGeneration.enabled)
	assert.Same(t, model, g.sampleUtteranceGeneration.model)

	// Synthetic: a disabled Assisted NLU reports no mode, even if one is stored.
	g = decodeLexGenerativeAI(&lextypes.GenerativeAISettings{
		RuntimeSettings: &lextypes.RuntimeSettings{
			NluImprovement: &lextypes.NluImprovementSpecification{Enabled: false, AssistedNluMode: lextypes.AssistedNluModePrimary},
		},
	})
	assert.False(t, g.assistedNluEnabled)
	assert.Equal(t, "", g.assistedNluMode)
}

func TestLexQnaExactResponse(t *testing.T) {
	// Synthetic: each data source carries its own exactResponse flag.
	assert.False(t, lexQnaExactResponse(nil))
	assert.True(t, lexQnaExactResponse(&lextypes.DataSourceConfiguration{
		BedrockKnowledgeStoreConfiguration: &lextypes.BedrockKnowledgeStoreConfiguration{ExactResponse: true},
	}))
	assert.True(t, lexQnaExactResponse(&lextypes.DataSourceConfiguration{
		OpensearchConfiguration: &lextypes.OpensearchConfiguration{ExactResponse: true},
	}))
	assert.True(t, lexQnaExactResponse(&lextypes.DataSourceConfiguration{
		KendraConfiguration: &lextypes.QnAKendraConfiguration{ExactResponse: true},
	}))
	assert.False(t, lexQnaExactResponse(&lextypes.DataSourceConfiguration{
		BedrockKnowledgeStoreConfiguration: &lextypes.BedrockKnowledgeStoreConfiguration{ExactResponse: false},
	}))
}

func TestIsLexPolicyAbsent(t *testing.T) {
	// Synthetic: Lex answers DescribeResourcePolicy on a resource without a policy with ResourceNotFoundException.
	assert.True(t, isLexPolicyAbsent(fmt.Errorf("operation error: %w", &lextypes.ResourceNotFoundException{Message: aws.String("no policy")})))
	assert.False(t, isLexPolicyAbsent(&lextypes.ValidationException{Message: aws.String("bad arn")}))
	assert.False(t, isLexPolicyAbsent(errors.New("dial tcp: i/o timeout")))
}

func TestLexLogDestinations(t *testing.T) {
	// Synthetic: absent destinations decode to empty values.
	groupArn, prefix := lexTextLogDestination(nil)
	assert.Equal(t, "", groupArn)
	assert.Equal(t, "", prefix)
	groupArn, prefix = lexTextLogDestination(&lextypes.TextLogDestination{})
	assert.Equal(t, "", groupArn)
	assert.Equal(t, "", prefix)

	groupArn, prefix = lexTextLogDestination(&lextypes.TextLogDestination{CloudWatch: &lextypes.CloudWatchLogGroupLogDestination{
		CloudWatchLogGroupArn: aws.String("arn:aws:logs:us-east-1:123456789012:log-group:lex-text"),
		LogPrefix:             aws.String("bot/"),
	}})
	assert.Equal(t, "arn:aws:logs:us-east-1:123456789012:log-group:lex-text", groupArn)
	assert.Equal(t, "bot/", prefix)

	assert.Equal(t, lexAudioDestination{}, lexAudioLogDestination(nil))
	assert.Equal(t, lexAudioDestination{
		bucketArn: "arn:aws:s3:::lex-audio",
		logPrefix: "audio/",
		kmsKeyArn: "arn:aws:kms:us-east-1:123456789012:key/1234",
	}, lexAudioLogDestination(&lextypes.AudioLogDestination{S3Bucket: &lextypes.S3BucketLogDestination{
		S3BucketArn: aws.String("arn:aws:s3:::lex-audio"),
		LogPrefix:   aws.String("audio/"),
		KmsKeyArn:   aws.String("arn:aws:kms:us-east-1:123456789012:key/1234"),
	}}))
}

func TestLexLambdaCodeHook(t *testing.T) {
	// Synthetic: a locale without a code hook has no function.
	fn, v := lexLambdaCodeHook(nil)
	assert.Equal(t, "", fn)
	assert.Equal(t, "", v)
	fn, v = lexLambdaCodeHook(&lextypes.CodeHookSpecification{})
	assert.Equal(t, "", fn)
	assert.Equal(t, "", v)

	fn, v = lexLambdaCodeHook(&lextypes.CodeHookSpecification{LambdaCodeHook: &lextypes.LambdaCodeHook{
		LambdaARN:                aws.String("arn:aws:lambda:us-east-1:123456789012:function:hook"),
		CodeHookInterfaceVersion: aws.String("1.0"),
	}})
	assert.Equal(t, "arn:aws:lambda:us-east-1:123456789012:function:hook", fn)
	assert.Equal(t, "1.0", v)
}

func TestLexGrammarAndTestSetLocation(t *testing.T) {
	// Synthetic: absent sources decode to empty values.
	assert.Equal(t, lexGrammarSource{}, lexGrammar(nil))
	assert.Equal(t, lexGrammarSource{}, lexGrammar(&lextypes.ExternalSourceSetting{GrammarSlotTypeSetting: &lextypes.GrammarSlotTypeSetting{}}))
	assert.Equal(t, lexGrammarSource{bucket: "grammars", objectKey: "a.grxml", kmsKeyArn: "arn:aws:kms:us-east-1:123456789012:key/1"},
		lexGrammar(&lextypes.ExternalSourceSetting{GrammarSlotTypeSetting: &lextypes.GrammarSlotTypeSetting{Source: &lextypes.GrammarSlotTypeSource{
			S3BucketName: aws.String("grammars"),
			S3ObjectKey:  aws.String("a.grxml"),
			KmsKeyArn:    aws.String("arn:aws:kms:us-east-1:123456789012:key/1"),
		}}}))

	assert.Equal(t, lexGrammarSource{}, lexTestSetLocation(nil))
	assert.Equal(t, lexGrammarSource{bucket: "tests", objectKey: "set1/"},
		lexTestSetLocation(&lextypes.TestSetStorageLocation{S3BucketName: aws.String("tests"), S3Path: aws.String("set1/")}))
}

func TestLexSmallDecoders(t *testing.T) {
	// Synthetic: COPPA flag, guardrail, and context names.
	assert.False(t, lexChildDirected(nil))
	assert.True(t, lexChildDirected(&lextypes.DataPrivacy{ChildDirected: true}))

	id, v := lexGuardrail(nil)
	assert.Equal(t, "", id)
	assert.Equal(t, "", v)
	id, v = lexGuardrail(&lextypes.BedrockGuardrailConfiguration{Identifier: aws.String("gr-1"), Version: aws.String("2")})
	assert.Equal(t, "gr-1", id)
	assert.Equal(t, "2", v)

	assert.Equal(t, []any{"a", "b"}, lexInputContextNames([]lextypes.InputContext{{Name: aws.String("a")}, {}, {Name: aws.String("b")}}))
	assert.Equal(t, []any{"c"}, lexOutputContextNames([]lextypes.OutputContext{{Name: aws.String("c")}, {Name: aws.String("")}}))
	assert.Empty(t, lexInputContextNames(nil))
}

func TestLexBotExternalAccountPrincipals(t *testing.T) {
	// Synthetic: no target showed these policies; the cases are in
	// checkExternalAccountPrincipals.
	checkExternalAccountPrincipals(t, func(doc, account string) externalAccountsSubject {
		r := &mqlAwsLexBot{
			MqlRuntime: testRuntime(),
			Arn:        setString("arn:aws:lex:us-east-1:" + account + ":bot/examplebot"),
		}
		// DescribeResourcePolicy already answered with doc.
		r.policy.fetched.Store(true)
		r.policy.text = doc
		r.policy.absent = doc == ""
		return externalAccountsSubject{r.externalAccountPrincipals, &r.ExternalAccountPrincipals, &r.PolicyStatements}
	})
}

func TestLexBotAliasExternalAccountPrincipals(t *testing.T) {
	// Synthetic: no target showed these policies; the cases are in
	// checkExternalAccountPrincipals.
	checkExternalAccountPrincipals(t, func(doc, account string) externalAccountsSubject {
		r := &mqlAwsLexBotAlias{
			MqlRuntime: testRuntime(),
			Arn:        setString("arn:aws:lex:us-east-1:" + account + ":bot-alias/examplebot/live"),
		}
		// DescribeResourcePolicy already answered with doc.
		r.policy.fetched.Store(true)
		r.policy.text = doc
		r.policy.absent = doc == ""
		return externalAccountsSubject{r.externalAccountPrincipals, &r.ExternalAccountPrincipals, &r.PolicyStatements}
	})
}
