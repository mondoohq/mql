// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package mountedfs

import (
	"errors"
	"os"
	"syscall"
)

// openLeaf opens host without following it if it is a symlink.
func openLeaf(host string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(host, flag|syscall.O_NOFOLLOW, perm)
}

// isLinkRefused reports whether openLeaf failed because the leaf is a
// symlink: ELOOP on Linux and macOS, EMLINK on FreeBSD.
func isLinkRefused(err error) bool {
	return errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK)
}
