// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !linux && !darwin && !windows

package resources

// sysFileMeta reports nothing beyond the modification time on systems whose
// stat layout this provider does not read.
func sysFileMeta(sys any, m *fileMeta) {}
