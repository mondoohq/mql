// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows
// +build windows

package config

import (
	"io/fs"
	"os"
)

// preserveOwner is a no-op on Windows, which has no uid/gid to carry over and
// where a file's ACL is inherited from the directory it is created in -- the
// same directory the original is in, so the replacement is already governed by
// the same rules.
func preserveOwner(f *os.File, info fs.FileInfo) {}

// openNoFollow has no equivalent in the flags os.OpenFile takes on Windows.
const openNoFollow = 0

// linkOwnerAccepted is always true on Windows, where creating a symbolic link
// is a privilege of its own.
func linkOwnerAccepted(link, target fs.FileInfo) bool { return true }
