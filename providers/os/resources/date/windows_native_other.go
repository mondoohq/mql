// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package date

import "errors"

// nativeWindowsZone is only available on Windows.
func nativeWindowsZone() (*windowsZone, error) {
	return nil, errors.New("the native time zone is only available on Windows")
}
