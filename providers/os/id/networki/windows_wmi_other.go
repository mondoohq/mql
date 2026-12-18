// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package networki

import "errors"

var errNativeOnlyOnWindows = errors.New("native network data is only available on Windows")

func nativeWindowsInterfaces() ([]Interface, error) {
	return nil, errNativeOnlyOnWindows
}

func nativeWindowsNeighbors() ([]Neighbor, error) {
	return nil, errNativeOnlyOnWindows
}
