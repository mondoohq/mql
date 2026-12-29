// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/eventbridge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEventBusKmsKeyNullForAwsOwnedKey(t *testing.T) {
	// Measured: DescribeEventBus on the default bus returns no
	// KmsKeyIdentifier, us-east-1, 2026-12-03.
	b := &mqlAwsEventbridgeEventBus{}
	b.fetched = true
	b.desc = &eventbridge.DescribeEventBusOutput{}
	got, err := b.kmsKey()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.True(t, b.KmsKey.IsNull())
}

func TestEventBusPolicy(t *testing.T) {
	// Synthetic: a bus with a policy and one without; no target showed these.
	doc := `{"Version":"2012-10-17","Statement":[{"Sid":"open","Effect":"Allow","Principal":"*","Action":"events:PutEvents","Resource":"arn:aws:events:us-east-1:123456789012:event-bus/default"}]}`
	b := &mqlAwsEventbridgeEventBus{}
	b.fetched = true
	b.desc = &eventbridge.DescribeEventBusOutput{Policy: aws.String(doc)}
	got, err := b.policy()
	require.NoError(t, err)
	assert.Equal(t, doc, got)

	b.desc = &eventbridge.DescribeEventBusOutput{}
	got, err = b.policy()
	require.NoError(t, err)
	assert.Empty(t, got)
}
