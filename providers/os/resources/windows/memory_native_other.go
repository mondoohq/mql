// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package windows

import "errors"

// NativeMemory is only available on Windows; the caller then uses PowerShell.
func NativeMemory() (*MemoryCounters, error) {
	return nil, errors.New("native memory counters are only available on Windows")
}
