// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	pollytypes "github.com/aws/aws-sdk-go-v2/service/polly/types"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
)

func TestPollyLexiconArn(t *testing.T) {
	// Synthetic: a reported ARN is kept as is.
	assert.Equal(t, "arn:aws:polly:us-east-1:123456789012:lexicon/reported",
		pollyLexiconArn(aws.String("arn:aws:polly:us-east-1:123456789012:lexicon/reported"), "us-east-1", "123456789012", "x"))
	// Synthetic: a missing ARN is built from the documented layout.
	assert.Equal(t, "arn:aws:polly:eu-west-1:123456789012:lexicon/acronyms",
		pollyLexiconArn(nil, "eu-west-1", "123456789012", "acronyms"))
	assert.Equal(t, "arn:aws-cn:polly:cn-north-1:123456789012:lexicon/acronyms",
		pollyLexiconArn(aws.String(""), "cn-north-1", "123456789012", "acronyms"))
}

func TestPollyCustomVoices(t *testing.T) {
	// Synthetic: DescribeVoices mixes AWS voices with the account's own.
	got := pollyCustomVoices([]pollytypes.Voice{
		{Id: pollytypes.VoiceIdJoanna, Origin: pollytypes.VoiceOriginAws},
		{Id: "vc-9a8fa85dd3", Origin: pollytypes.VoiceOriginCustomer},
		{Id: pollytypes.VoiceIdMatthew},
	})
	assert.Len(t, got, 1)
	assert.Equal(t, pollytypes.VoiceId("vc-9a8fa85dd3"), got[0].Id)
	assert.Empty(t, pollyCustomVoices(nil))
}

func TestPollyRecordingSources(t *testing.T) {
	// Synthetic: one recording read from S3, one passed inline (no S3 location).
	count, uris, known := pollyRecordingSources(&pollytypes.VoiceCreationData{
		Recordings: []pollytypes.Recording{
			{Data: &pollytypes.RecordingData{S3Url: aws.String("s3://voice-samples/speaker1.wav")}},
			{Data: &pollytypes.RecordingData{}},
		},
	})
	assert.True(t, known)
	assert.Equal(t, int64(2), count)
	assert.Equal(t, []string{"s3://voice-samples/speaker1.wav"}, uris)
	assert.Equal(t, "voice-samples", s3BucketNameFromUri(uris[0]))

	// Synthetic: the API reported no creation data; the count is unknown.
	count, uris, known = pollyRecordingSources(nil)
	assert.False(t, known)
	assert.Equal(t, int64(0), count)
	assert.Equal(t, []string{}, uris)
}

func TestPollyVoiceDetailError(t *testing.T) {
	// Synthetic: a refusal keeps the voice and is classified as forbidden.
	denied := pollyVoiceDetailError(macieHTTPError(400, "AccessDeniedException: not authorized to perform polly:GetVoice"))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(denied))
	// Synthetic: a throttle keeps the voice and is classified as such.
	throttled := pollyVoiceDetailError(apiErr("ThrottlingException", "Rate exceeded"))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.KindOf(throttled))
	// Synthetic: anything else is not absorbed, the region fails as usual.
	assert.Nil(t, pollyVoiceDetailError(apiErr("ServiceFailureException", "internal")))
}

func TestPollyVoiceKey(t *testing.T) {
	// Synthetic: the same voice ID in two regions must not share a cache id.
	assert.NotEqual(t, pollyVoiceKey("us-east-1", "vc-9a8fa85dd3"), pollyVoiceKey("us-west-2", "vc-9a8fa85dd3"))
}
