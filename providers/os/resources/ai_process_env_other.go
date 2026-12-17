// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !darwin

package resources

// darwinProcessEnviron reads a local macOS process's environment; on other
// build platforms there is no local macOS process to read.
func darwinProcessEnviron(pid int64) []byte {
	return nil
}
