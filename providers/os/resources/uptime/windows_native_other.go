// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package uptime

import (
	"errors"
	"time"
)

// nativeWindowsUptime is only available on Windows.
func nativeWindowsUptime() (time.Duration, error) {
	return 0, errors.New("native uptime is only available on Windows")
}
