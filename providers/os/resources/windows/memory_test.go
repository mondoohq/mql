// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestMemoryPagesCounters(t *testing.T) {
	// Measured: Windows Server 2022, EC2 t3.large, 8 GiB. The byte counts are
	// those of windowsMemoryOutput2022 in resources/memory_test.go, divided by
	// the 4 KiB page size.
	res, err := memoryPages{total: 2070919, available: 1673951, committed: 358686, commitLimit: 2562439, pageSize: 4096}.counters()
	require.NoError(t, err)
	assert.Equal(t, &MemoryCounters{
		Total: 8482484224, Available: 6856503296, Committed: 1469177856, CommitLimit: 10495750144,
	}, res)

	// Synthetic: a zeroed structure; no target showed this.
	_, err = memoryPages{}.counters()
	assert.Error(t, err, "no data must not read as 0 bytes of memory")
}
