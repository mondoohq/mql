// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/connect"
	cntypes "github.com/aws/aws-sdk-go-v2/service/connect/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConnectInstanceArnParts(t *testing.T) {
	// Synthetic: instance ARN shape from the Amazon Connect documentation.
	region, id, err := connectInstanceArnParts("arn:aws:connect:eu-west-2:111122223333:instance/0f3c1a2b-aaaa-bbbb-cccc-1234567890ab")
	require.NoError(t, err)
	assert.Equal(t, "eu-west-2", region)
	assert.Equal(t, "0f3c1a2b-aaaa-bbbb-cccc-1234567890ab", id)

	// Synthetic: a queue ARN is a Connect ARN but not an instance.
	_, _, err = connectInstanceArnParts("arn:aws:connect:eu-west-2:111122223333:instance/abc/queue/def")
	require.NoError(t, err, "a sub-resource ARN still names its instance")
	_, _, err = connectInstanceArnParts("arn:aws:connect:eu-west-2:111122223333:contact-flow/abc")
	assert.Error(t, err)
	_, _, err = connectInstanceArnParts("arn:aws:s3:::bucket")
	assert.Error(t, err)
	_, _, err = connectInstanceArnParts("not-an-arn")
	assert.Error(t, err)
}

func TestConnectErrorClassifiers(t *testing.T) {
	// Synthetic: Connect's own exception types, wrapped as the SDK returns them.
	denied := &cntypes.AccessDeniedException{Message: aws.String("not authorized")}
	assert.True(t, isConnectAccessDenied(fmt.Errorf("op: %w", denied)))
	assert.False(t, isConnectNotFound(denied))

	notFound := &cntypes.ResourceNotFoundException{Message: aws.String("instance not found")}
	assert.True(t, isConnectNotFound(fmt.Errorf("op: %w", notFound)))
	assert.False(t, isConnectAccessDenied(notFound))

	assert.True(t, connectIsInvalidRequest(&cntypes.InvalidRequestException{}))
	assert.True(t, connectIsInvalidRequest(&cntypes.InvalidParameterException{}))
	assert.False(t, connectIsInvalidRequest(denied))
	assert.True(t, isConnectInvalidRequestException(fmt.Errorf("op: %w", &cntypes.InvalidRequestException{})))
	assert.False(t, isConnectInvalidRequestException(&cntypes.InvalidParameterException{}))
	assert.False(t, isConnectInvalidRequestException(denied))

	transport := errors.New("dial tcp: connection refused")
	assert.False(t, isConnectAccessDenied(transport))
	assert.False(t, isConnectNotFound(transport))
	assert.False(t, isConnectAccessDenied(nil))
}

// fakeConnectListInstances answers ListInstances with one scripted page or error per call.
type fakeConnectListInstances struct {
	pages []*connect.ListInstancesOutput
	errs  []error
	calls int
}

func (f *fakeConnectListInstances) ListInstances(_ context.Context, _ *connect.ListInstancesInput, _ ...func(*connect.Options)) (*connect.ListInstancesOutput, error) {
	i := f.calls
	f.calls++
	return f.pages[i], f.errs[i]
}

func TestConnectInstancesInRegionInvalidRequest(t *testing.T) {
	invalid := fmt.Errorf("operation error Connect: ListInstances: %w", &cntypes.InvalidRequestException{})

	t.Run("first page is the region", func(t *testing.T) {
		// Synthetic: ListInstances in a region where Connect is not set up.
		client := &fakeConnectListInstances{pages: []*connect.ListInstancesOutput{nil}, errs: []error{invalid}}
		res, err := connectInstancesInRegion(nil, client, "ap-south-1")
		require.NoError(t, err)
		assert.Empty(t, res)
	})

	t.Run("later page is not swallowed", func(t *testing.T) {
		// Synthetic: a NextToken the API rejects mid-pagination.
		client := &fakeConnectListInstances{
			pages: []*connect.ListInstancesOutput{{NextToken: aws.String("t1")}, nil},
			errs:  []error{nil, invalid},
		}
		_, err := connectInstancesInRegion(nil, client, "us-east-1")
		require.Error(t, err)
		assert.Equal(t, 2, client.calls)
	})

	t.Run("other errors are returned", func(t *testing.T) {
		// Synthetic: Connect's own exception types on the first call.
		for _, e := range []error{
			&cntypes.InvalidParameterException{},
			&cntypes.InternalServiceException{},
			&cntypes.AccessDeniedException{},
		} {
			client := &fakeConnectListInstances{pages: []*connect.ListInstancesOutput{nil}, errs: []error{e}}
			_, err := connectInstancesInRegion(nil, client, "us-east-1")
			assert.ErrorIs(t, err, e)
		}
	})
}

func TestConnectAttributeEnabled(t *testing.T) {
	// Synthetic: ListInstanceAttributes reports booleans as the strings "true"/"false".
	attrs := map[string]string{"CONTACT_LENS": "true", "CONTACTFLOW_LOGS": "false", "EARLY_MEDIA": " TRUE "}
	enabled, ok := connectAttributeEnabled(attrs, cntypes.InstanceAttributeTypeContactLens)
	assert.True(t, ok)
	assert.True(t, enabled)
	enabled, ok = connectAttributeEnabled(attrs, cntypes.InstanceAttributeTypeContactflowLogs)
	assert.True(t, ok)
	assert.False(t, enabled)
	enabled, _ = connectAttributeEnabled(attrs, cntypes.InstanceAttributeTypeEarlyMedia)
	assert.True(t, enabled)
	// Synthetic: an attribute the instance does not report is unknown, not false.
	_, ok = connectAttributeEnabled(attrs, cntypes.InstanceAttributeTypeHighVolumeOutbound)
	assert.False(t, ok)
}

func TestConnectParseStorageConfig(t *testing.T) {
	t.Run("s3 with kms", func(t *testing.T) {
		d := connectParseStorageConfig(cntypes.InstanceStorageConfig{
			StorageType: cntypes.StorageTypeS3,
			S3Config: &cntypes.S3Config{
				BucketName: aws.String("recordings"), BucketPrefix: aws.String("connect/calls"),
				EncryptionConfig: &cntypes.EncryptionConfig{EncryptionType: cntypes.EncryptionTypeKms, KeyId: aws.String("arn:aws:kms:us-east-1:111122223333:key/k1")},
			},
		})
		assert.Equal(t, "recordings", d.s3Bucket)
		assert.Equal(t, "connect/calls", d.s3Prefix)
		assert.Equal(t, "KMS", d.encryptionType)
		assert.Equal(t, "arn:aws:kms:us-east-1:111122223333:key/k1", d.kmsKeyId)
		assert.Nil(t, d.videoRetentionHours)
	})
	t.Run("s3 without encryption", func(t *testing.T) {
		d := connectParseStorageConfig(cntypes.InstanceStorageConfig{S3Config: &cntypes.S3Config{BucketName: aws.String("b")}})
		assert.Empty(t, d.kmsKeyId)
		assert.Empty(t, d.encryptionType)
	})
	t.Run("kinesis video", func(t *testing.T) {
		d := connectParseStorageConfig(cntypes.InstanceStorageConfig{KinesisVideoStreamConfig: &cntypes.KinesisVideoStreamConfig{
			Prefix: aws.String("live"), RetentionPeriodHours: 24,
			EncryptionConfig: &cntypes.EncryptionConfig{EncryptionType: cntypes.EncryptionTypeKms, KeyId: aws.String("k2")},
		}})
		require.NotNil(t, d.videoRetentionHours)
		assert.Equal(t, int64(24), *d.videoRetentionHours)
		assert.Equal(t, "live", d.videoPrefix)
		assert.Equal(t, "k2", d.kmsKeyId)
	})
	t.Run("streams", func(t *testing.T) {
		d := connectParseStorageConfig(cntypes.InstanceStorageConfig{KinesisStreamConfig: &cntypes.KinesisStreamConfig{StreamArn: aws.String("arn:s")}})
		assert.Equal(t, "arn:s", d.streamArn)
		d = connectParseStorageConfig(cntypes.InstanceStorageConfig{KinesisFirehoseConfig: &cntypes.KinesisFirehoseConfig{FirehoseArn: aws.String("arn:f")}})
		assert.Equal(t, "arn:f", d.firehoseArn)
		assert.Empty(t, d.s3Bucket)
	})
}

func TestConnectKmsKeyArn(t *testing.T) {
	// Synthetic: the encryption config may carry a key ARN, a key ID, or an alias.
	assert.Equal(t, "arn:aws:kms:us-east-1:1:key/abc", connectKmsKeyArn("arn:aws:kms:us-east-1:1:key/abc", "eu-west-1", "2"))
	assert.Equal(t, "arn:aws:kms:eu-west-1:2:key/abc", connectKmsKeyArn("abc", "eu-west-1", "2"))
	assert.Equal(t, "arn:aws:kms:eu-west-1:2:alias/connect", connectKmsKeyArn("alias/connect", "eu-west-1", "2"))
	assert.Equal(t, "", connectKmsKeyArn("", "eu-west-1", "2"))
}

func TestConnectLexBots(t *testing.T) {
	v2, v1 := connectLexBots([]cntypes.LexBotConfig{
		{LexV2Bot: &cntypes.LexV2Bot{AliasArn: aws.String("arn:aws:lex:us-east-1:1:bot-alias/B/A")}},
		{LexBot: &cntypes.LexBot{Name: aws.String("OrderBot"), LexRegion: aws.String("us-east-1")}},
		{LexBot: &cntypes.LexBot{Name: aws.String("NoRegion")}},
		{LexV2Bot: &cntypes.LexV2Bot{}},
	})
	assert.Equal(t, []string{"arn:aws:lex:us-east-1:1:bot-alias/B/A"}, v2)
	assert.Equal(t, []string{"OrderBot@us-east-1", "NoRegion"}, v1)
}

func TestConnectApplicationPermissions(t *testing.T) {
	// Synthetic: a namespace listed twice keeps both entries' permissions; entries without a namespace are dropped.
	got := connectApplicationPermissions([]cntypes.Application{
		{Namespace: aws.String("app.example.com"), ApplicationPermissions: []string{"read"}},
		{Namespace: aws.String("app.example.com"), ApplicationPermissions: []string{"write"}},
		{ApplicationPermissions: []string{"orphan"}},
	})
	assert.Equal(t, map[string]any{"app.example.com": []any{"read", "write"}}, got)
}

func TestConnectHierarchyParentIds(t *testing.T) {
	// Synthetic: a level-three group's path lists levels one and two, then itself.
	path := &cntypes.HierarchyPath{
		LevelOne:   &cntypes.HierarchyGroupSummary{Id: aws.String("g1")},
		LevelTwo:   &cntypes.HierarchyGroupSummary{Id: aws.String("g2")},
		LevelThree: &cntypes.HierarchyGroupSummary{Id: aws.String("g3")},
	}
	assert.Equal(t, []string{"g1", "g2"}, connectHierarchyParentIds(path, "g3"))
	assert.Empty(t, connectHierarchyParentIds(nil, "g3"))
}

func TestConnectDistributions(t *testing.T) {
	tel := connectTelephonyDistribution(&cntypes.TelephonyConfig{Distributions: []cntypes.Distribution{
		{Region: aws.String("us-east-1"), Percentage: 80},
		{Region: aws.String("us-west-2"), Percentage: 20},
		{Percentage: 5},
	}})
	assert.Equal(t, map[string]any{"us-east-1": int64(80), "us-west-2": int64(20)}, tel)
	assert.Empty(t, connectTelephonyDistribution(nil))

	sign := connectSignInDistribution(&cntypes.SignInConfig{Distributions: []cntypes.SignInDistribution{
		{Region: aws.String("us-east-1"), Enabled: true},
		{Region: aws.String("us-west-2"), Enabled: false},
	}})
	assert.Equal(t, map[string]any{"us-east-1": true, "us-west-2": false}, sign)
}

func TestConnectValidRegion(t *testing.T) {
	// Synthetic: AWS region shapes pass, anything that could change the endpoint host fails.
	assert.True(t, connectValidRegion("eu-west-2"))
	assert.True(t, connectValidRegion("us-gov-west-1"))
	assert.False(t, connectValidRegion(""))
	assert.False(t, connectValidRegion("eu-west-2.evil.example"))
	assert.False(t, connectValidRegion("evil.example/eu-west-2"))

	// Synthetic: an instance ARN with a malformed region is rejected before any client is built.
	_, _, err := connectInstanceArnParts("arn:aws:connect:evil.example:111122223333:instance/abc")
	assert.Error(t, err)
}

func TestConnectOwnArn(t *testing.T) {
	// Synthetic: only ARNs of the scanned account are looked up.
	assert.True(t, connectOwnArn("arn:aws:iam::111122223333:role/aws-service-role/connect.amazonaws.com/AWSServiceRoleForAmazonConnect_x", "111122223333"))
	assert.False(t, connectOwnArn("arn:aws:iam::444455556666:role/r", "111122223333"))
	assert.False(t, connectOwnArn("", "111122223333"))
}

func TestConnectResolvableLexAliases(t *testing.T) {
	// Synthetic: aliases of other accounts, other services, and malformed regions are not looked up.
	got := connectResolvableLexAliases([]string{
		"arn:aws:lex:us-east-1:111122223333:bot-alias/BOTID/ALIASID",
		"arn:aws:lex:us-east-1:444455556666:bot-alias/BOTID/ALIASID",
		"arn:aws:lambda:us-east-1:111122223333:function:f",
		"arn:aws:lex:bad.example:111122223333:bot-alias/BOTID/ALIASID",
		"not-an-arn",
	}, "111122223333")
	assert.Equal(t, []string{"arn:aws:lex:us-east-1:111122223333:bot-alias/BOTID/ALIASID"}, got)
}

func TestConnectMediaConcurrencies(t *testing.T) {
	// Synthetic: channels without a concurrency are skipped.
	got := connectMediaConcurrencies([]cntypes.MediaConcurrency{
		{Channel: cntypes.ChannelVoice, Concurrency: aws.Int32(1)},
		{Channel: cntypes.ChannelChat, Concurrency: aws.Int32(3)},
		{Channel: cntypes.ChannelTask},
	})
	assert.Equal(t, map[string]any{"VOICE": int64(1), "CHAT": int64(3)}, got)
	assert.Empty(t, connectMediaConcurrencies(nil))
}

func TestConnectOwnRegionalArn(t *testing.T) {
	acct := "111122223333"
	// Synthetic: one case per kind of ARN the Connect API returns for a typed accessor.
	for _, c := range []struct {
		arn  string
		want bool
	}{
		{"arn:aws:kinesis:us-east-1:111122223333:stream/ctr", true},
		{"arn:aws:kinesis:us-east-1:444455556666:stream/ctr", false},
		{"arn:aws:firehose:us-east-1:111122223333:deliverystream/ctr", true},
		{"arn:aws:firehose:us-east-1:444455556666:deliverystream/ctr", false},
		{"arn:aws:firehose:bad.example:111122223333:deliverystream/ctr", false},
		{"arn:aws:lambda:eu-west-2:111122223333:function:router", true},
		{"arn:aws:lambda:eu-west-2:444455556666:function:router", false},
		{connectKmsKeyArn("1234abcd-12ab-34cd-56ef-1234567890ab", "us-east-1", acct), true},
		{connectKmsKeyArn("arn:aws:kms:us-east-1:444455556666:key/1234abcd", "us-east-1", acct), false},
		{connectKmsKeyArn("alias/connect", "us-east-1", acct), true},
		{"", false},
		{"not-an-arn", false},
	} {
		assert.Equal(t, c.want, connectOwnRegionalArn(c.arn, acct), c.arn)
	}
}

// Synthetic: channel distribution as GetTrafficDistribution documents it.
func TestConnectChannelsDistribution(t *testing.T) {
	assert.Empty(t, connectChannelsDistribution(nil))
	got := connectChannelsDistribution(&cntypes.ChannelsConfig{Distributions: []cntypes.ChannelsDistribution{
		{Region: aws.String("us-east-1"), Enabled: true},
		{Region: aws.String("us-west-2"), Enabled: false},
		{Region: nil, Enabled: true},
	}})
	assert.Equal(t, map[string]any{"us-east-1": true, "us-west-2": false}, got)
}
