// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	transcribetypes "github.com/aws/aws-sdk-go-v2/service/transcribe/types"
	"github.com/stretchr/testify/assert"
)

func TestTranscribeArn(t *testing.T) {
	// Synthetic: ARN layouts from the Transcribe service authorization reference.
	assert.Equal(t, "arn:aws:transcribe:us-east-1:123456789012:vocabulary/med-terms",
		transcribeArn("us-east-1", "123456789012", "vocabulary", "med-terms"))
	assert.Equal(t, "arn:aws:transcribe:eu-west-1:123456789012:call-analytics-category/angry",
		transcribeArn("eu-west-1", "123456789012", "call-analytics-category", "angry"))
	// Synthetic: partition follows the region.
	assert.Equal(t, "arn:aws-us-gov:transcribe:us-gov-west-1:123456789012:language-model/m1",
		transcribeArn("us-gov-west-1", "123456789012", "language-model", "m1"))
	assert.Equal(t, "arn:aws-cn:transcribe:cn-north-1:123456789012:vocabulary-filter/f1",
		transcribeArn("cn-north-1", "123456789012", "vocabulary-filter", "f1"))
}

func TestTranscribeTagMap(t *testing.T) {
	// Synthetic: a tag without a value reads as an empty string, a tag without a key is dropped.
	got := transcribeTagMap([]transcribetypes.Tag{
		{Key: aws.String("env"), Value: aws.String("prod")},
		{Key: aws.String("empty")},
		{Value: aws.String("orphan")},
	})
	assert.Equal(t, map[string]any{"env": "prod", "empty": ""}, got)
	assert.Equal(t, map[string]any{}, transcribeTagMap(nil))
}

func TestTranscribeEncryption(t *testing.T) {
	// Synthetic: customer managed key with an encryption context.
	key, ctx := transcribeEncryption(&transcribetypes.EncryptionConfiguration{
		KMSKey:               aws.String("arn:aws:kms:us-east-1:123456789012:key/abc"),
		KMSEncryptionContext: map[string]string{"team": "audio"},
	})
	assert.Equal(t, "arn:aws:kms:us-east-1:123456789012:key/abc", *key)
	assert.Equal(t, map[string]any{"team": "audio"}, ctx)

	// Synthetic: no configuration means an AWS owned key and no context.
	key, ctx = transcribeEncryption(nil)
	assert.Nil(t, key)
	assert.Equal(t, map[string]any{}, ctx)
}

func TestTranscribeCategoryRules(t *testing.T) {
	// Synthetic: one rule of every member type, shapes from the API reference.
	rules := transcribeCategoryRules([]transcribetypes.Rule{
		&transcribetypes.RuleMemberInterruptionFilter{Value: transcribetypes.InterruptionFilter{
			Negate:          aws.Bool(false),
			ParticipantRole: transcribetypes.ParticipantRoleAgent,
			Threshold:       aws.Int64(10000),
		}},
		&transcribetypes.RuleMemberNonTalkTimeFilter{Value: transcribetypes.NonTalkTimeFilter{
			Threshold:         aws.Int64(30000),
			RelativeTimeRange: &transcribetypes.RelativeTimeRange{StartPercentage: aws.Int32(10), EndPercentage: aws.Int32(90)},
		}},
		&transcribetypes.RuleMemberSentimentFilter{Value: transcribetypes.SentimentFilter{
			Sentiments:      []transcribetypes.SentimentValue{transcribetypes.SentimentValueNegative},
			ParticipantRole: transcribetypes.ParticipantRoleCustomer,
		}},
		&transcribetypes.RuleMemberTranscriptFilter{Value: transcribetypes.TranscriptFilter{
			Targets:              []string{"cancel my account"},
			TranscriptFilterType: transcribetypes.TranscriptFilterTypeExact,
			Negate:               aws.Bool(true),
			AbsoluteTimeRange:    &transcribetypes.AbsoluteTimeRange{First: aws.Int64(60000)},
		}},
	})
	assert.Equal(t, []transcribeRule{
		{ruleType: "interruptionFilter", participantRole: aws.String("AGENT"), thresholdMs: aws.Int64(10000)},
		{ruleType: "nonTalkTimeFilter", thresholdMs: aws.Int64(30000),
			relativeTimeRange: map[string]any{"startPercentage": int64(10), "endPercentage": int64(90)}},
		{ruleType: "sentimentFilter", participantRole: aws.String("CUSTOMER"), sentiments: []string{"NEGATIVE"}},
		{ruleType: "transcriptFilter", negate: true, transcriptFilterType: aws.String("EXACT"),
			targets: []string{"cancel my account"}, absoluteTimeRange: map[string]any{"first": int64(60000)}},
	}, rules)

	// Synthetic: a rule without settings leaves every optional field nil (null), not zero.
	bare := transcribeCategoryRules([]transcribetypes.Rule{&transcribetypes.RuleMemberNonTalkTimeFilter{}})
	assert.Equal(t, []transcribeRule{{ruleType: "nonTalkTimeFilter"}}, bare)

	assert.Equal(t, []transcribeRule{}, transcribeCategoryRules(nil))
}

func TestTranscribeNegate(t *testing.T) {
	// Synthetic: unset reads false, as in the API's own example rule without Negate.
	assert.False(t, transcribeNegate(nil))
	assert.False(t, transcribeNegate(aws.Bool(false)))
	assert.True(t, transcribeNegate(aws.Bool(true)))
}
