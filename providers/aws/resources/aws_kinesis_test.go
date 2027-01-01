// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	firehose_types "github.com/aws/aws-sdk-go-v2/service/firehose/types"
	kinesis_types "github.com/aws/aws-sdk-go-v2/service/kinesis/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFirehoseDeliveryStreamArgsAreSettableFields pins every argument the
// delivery stream constructor passes to a field the generated schema can
// actually set. SetAllData rejects an unknown key outright, so a stale
// argument left behind by a schema change does not degrade a field - it fails
// the whole lister, on any account that has a delivery stream.
func TestFirehoseDeliveryStreamArgsAreSettableFields(t *testing.T) {
	args := firehoseDeliveryStreamArgs(&firehose_types.DeliveryStreamDescription{
		DeliveryStreamARN:  aws.String("arn:aws:firehose:us-east-1:123456789012:deliverystream/logs"),
		DeliveryStreamName: aws.String("logs"),
		DeliveryStreamEncryptionConfiguration: &firehose_types.DeliveryStreamEncryptionConfiguration{
			Status: firehose_types.DeliveryStreamEncryptionStatusEnabled,
		},
	}, "us-east-1")

	require.NotEmpty(t, args)
	for key := range args {
		if key == "__id" {
			continue
		}
		_, ok := setDataFields["aws.kinesis.firehoseDeliveryStream."+key]
		assert.True(t, ok, "aws.kinesis.firehoseDeliveryStream has no settable field %q", key)
	}

	// The encryption configuration reaches the resource through the typed
	// serverSideEncryption accessor, never as a raw dict argument.
	assert.NotContains(t, args, "encryption")
}

func TestKinesisStreamSetDescription(t *testing.T) {
	// Synthetic: the description backs the computed fields of the lister and the init.
	s := &mqlAwsKinesisStream{}
	require.NoError(t, s.setDescription(&kinesis_types.StreamDescriptionSummary{
		EncryptionType:       kinesis_types.EncryptionTypeKms,
		KeyId:                aws.String("arn:aws:kms:us-east-1:123456789012:key/abc"),
		RetentionPeriodHours: aws.Int32(48),
		OpenShardCount:       aws.Int32(3),
	}))
	assert.True(t, s.fetched)
	assert.Equal(t, "KMS", s.cachedEncType)
	assert.Equal(t, "arn:aws:kms:us-east-1:123456789012:key/abc", s.cachedKeyId)
	assert.Equal(t, int64(48), s.cachedRetention)
	assert.Equal(t, int64(3), s.cachedOpenShards)
	assert.Nil(t, s.cachedQueueCount)

	empty := &mqlAwsKinesisStream{}
	require.NoError(t, empty.setDescription(nil))
	assert.True(t, empty.fetched)
}
