// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package selfupdate

// checkPermissions accepts every path on Windows, where the mode of a file does
// not say who can write to it.
func checkPermissions(paths ...string) error { return nil }
