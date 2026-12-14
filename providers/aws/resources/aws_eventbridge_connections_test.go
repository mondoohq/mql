// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/aws/aws-sdk-go-v2/service/eventbridge"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// The EventBridge typed-ref methods (apiDestination.connection,
// archive.eventSource, replay.eventSource, replay.destination) must mark the
// reference as set+null when the source ARN field is empty — otherwise the
// runtime panics on the unresolved field rather than treating it as a clean
// absence. These tests pin the empty-arn contract without needing a runtime
// mock; the non-empty path is exercised by interactive verification.

func TestApiDestinationConnectionNullWhenArnEmpty(t *testing.T) {
	a := &mqlAwsEventbridgeApiDestination{}
	got, err := a.connection()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.True(t, a.Connection.IsNull())
	assert.True(t, a.Connection.IsSet())
}

func TestArchiveEventSourceNullWhenArnEmpty(t *testing.T) {
	a := &mqlAwsEventbridgeArchive{}
	got, err := a.eventSource()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.True(t, a.EventSource.IsNull())
	assert.True(t, a.EventSource.IsSet())
}

func TestReplayEventSourceNullWhenArnEmpty(t *testing.T) {
	r := &mqlAwsEventbridgeReplay{}
	got, err := r.eventSource()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.True(t, r.EventSource.IsNull())
	assert.True(t, r.EventSource.IsSet())
}

func TestReplayDestinationNullWhenArnEmpty(t *testing.T) {
	r := &mqlAwsEventbridgeReplay{}
	// destination() reads destinationArn from a DescribeReplay response rather
	// than a direct struct field. Pre-mark the description fetch as done with
	// a nil result so destinationArn() returns ("", nil) without touching the
	// SDK — that exercises the null-arn branch without needing a runtime.
	r.fetched = true
	got, err := r.destination()
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.True(t, r.Destination.IsNull())
	assert.True(t, r.Destination.IsSet())
}

func TestConnectionKmsKey(t *testing.T) {
	t.Run("AWS owned key is null", func(t *testing.T) {
		// Measured: DescribeConnection on a connection without a customer
		// managed key returns no KmsKeyIdentifier, us-east-1, 2026-12-03.
		c := &mqlAwsEventbridgeConnection{}
		c.fetched = true
		c.desc = &eventbridge.DescribeConnectionOutput{}
		got, err := c.kmsKey()
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.True(t, c.KmsKey.IsNull())
	})

	t.Run("refused describe is an error, not null", func(t *testing.T) {
		// Synthetic: no scan role lacked events:DescribeConnection.
		c := &mqlAwsEventbridgeConnection{}
		c.fetched = true
		c.deniedErr = errors.New("AccessDeniedException")
		_, err := c.kmsKey()
		require.Error(t, err)
		assert.ErrorIs(t, err, llx.ErrForbidden)
		assert.False(t, c.KmsKey.IsNull())
	})
}

func TestArchiveKmsKey(t *testing.T) {
	t.Run("AWS owned key is null", func(t *testing.T) {
		// Measured: DescribeArchive on an archive without a customer managed
		// key returns no KmsKeyIdentifier, us-east-1, 2026-12-03.
		a := &mqlAwsEventbridgeArchive{}
		a.fetched = true
		a.desc = &eventbridge.DescribeArchiveOutput{}
		got, err := a.kmsKey()
		require.NoError(t, err)
		assert.Nil(t, got)
		assert.True(t, a.KmsKey.IsNull())
	})

	t.Run("refused describe is an error, not null", func(t *testing.T) {
		// Synthetic: no scan role lacked events:DescribeArchive.
		a := &mqlAwsEventbridgeArchive{}
		a.fetched = true
		a.deniedErr = errors.New("AccessDeniedException")
		_, err := a.kmsKey()
		assert.ErrorIs(t, err, llx.ErrForbidden)
	})
}
