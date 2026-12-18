// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package windows

import (
	"fmt"
	"unsafe"
)

var procGetPerformanceInfo = modkernel32.NewProc("K32GetPerformanceInfo")

// performanceInformation is PERFORMANCE_INFORMATION.
// https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-performance_information
type performanceInformation struct {
	Size              uint32
	CommitTotal       uintptr
	CommitLimit       uintptr
	CommitPeak        uintptr
	PhysicalTotal     uintptr
	PhysicalAvailable uintptr
	SystemCache       uintptr
	KernelTotal       uintptr
	KernelPaged       uintptr
	KernelNonpaged    uintptr
	PageSize          uintptr
	HandleCount       uint32
	ProcessCount      uint32
	ThreadCount       uint32
}

// NativeMemory reads the memory counters with GetPerformanceInfo. They are the
// counters behind Win32_PerfRawData_PerfOS_Memory, but any account may read
// them this way.
func NativeMemory() (*MemoryCounters, error) {
	var pi performanceInformation
	pi.Size = uint32(unsafe.Sizeof(pi))
	if r, _, err := procGetPerformanceInfo.Call(uintptr(unsafe.Pointer(&pi)), uintptr(pi.Size)); r == 0 {
		return nil, fmt.Errorf("GetPerformanceInfo failed: %w", err)
	}
	return memoryPages{
		total:       uint64(pi.PhysicalTotal),
		available:   uint64(pi.PhysicalAvailable),
		committed:   uint64(pi.CommitTotal),
		commitLimit: uint64(pi.CommitLimit),
		pageSize:    uint64(pi.PageSize),
	}.counters()
}
