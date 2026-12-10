// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package javasecurity

import "io/fs"

// localOwner reports no owner: a local Windows stat carries no uid.
func localOwner(fs.FileInfo) (int64, bool) {
	return 0, false
}
