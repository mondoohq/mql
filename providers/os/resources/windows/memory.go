// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import "errors"

// MemoryCounters is a snapshot of the memory counters, in bytes.
type MemoryCounters struct {
	Total       int64
	Available   int64
	Committed   int64
	CommitLimit int64
}

// memoryPages is the part of PERFORMANCE_INFORMATION that MemoryCounters
// needs: page counts, and the size of a page in bytes.
type memoryPages struct {
	total, available, committed, commitLimit, pageSize uint64
}

func (p memoryPages) counters() (*MemoryCounters, error) {
	if p.pageSize == 0 || p.total == 0 {
		return nil, errors.New("GetPerformanceInfo reported no physical memory")
	}
	return &MemoryCounters{
		Total:       int64(p.total * p.pageSize),
		Available:   int64(p.available * p.pageSize),
		Committed:   int64(p.committed * p.pageSize),
		CommitLimit: int64(p.commitLimit * p.pageSize),
	}, nil
}
