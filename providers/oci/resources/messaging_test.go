// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/oracle/oci-go-sdk/v65/queue"
	"github.com/stretchr/testify/assert"
)

func TestQueueFifoSettings(t *testing.T) {
	// Synthetic: a FIFO queue; no target showed this.
	dedup, window, inflight := queueFifoSettings(&queue.FifoQueueConfig{
		IsContentBasedDedupEnabled: queue.FifoQueueConfigIsContentBasedDedupEnabledFalse,
		DeduplicationWindowSeconds: new(300),
		MaxInflightPerChannel:      new(1),
	})
	assert.Equal(t, false, dedup.Value)
	assert.Equal(t, int64(300), window.Value)
	assert.Equal(t, int64(1), inflight.Value)

	dedup, _, _ = queueFifoSettings(&queue.FifoQueueConfig{
		IsContentBasedDedupEnabled: queue.FifoQueueConfigIsContentBasedDedupEnabledTrue,
	})
	assert.Equal(t, true, dedup.Value)

	// Synthetic: a standard queue, and a FIFO queue without details; no target showed this.
	for _, cfg := range []*queue.FifoQueueConfig{nil, {}} {
		dedup, window, inflight = queueFifoSettings(cfg)
		assert.Nil(t, dedup.Value)
		assert.Nil(t, window.Value)
		assert.Nil(t, inflight.Value)
	}
}
