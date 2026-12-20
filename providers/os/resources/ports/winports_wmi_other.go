// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package ports

import "errors"

// NativeWindowsConnections is only available on Windows; the caller then uses
// PowerShell.
func NativeWindowsConnections() (*WinConnections, error) {
	return nil, errors.New("native Windows connections are only available on Windows")
}
