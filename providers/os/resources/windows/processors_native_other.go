// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package windows

import "errors"

// NativeProcessors is only available on Windows; the caller then uses
// PowerShell.
func NativeProcessors() (*Processors, error) {
	return nil, errors.New("native processor info is only available on Windows")
}
