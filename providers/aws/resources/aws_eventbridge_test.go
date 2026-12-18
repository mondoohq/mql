// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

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
