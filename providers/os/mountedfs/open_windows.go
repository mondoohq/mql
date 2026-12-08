// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package mountedfs

import (
	"errors"
	"os"
)

var errLeafIsLink = errors.New("leaf is a symlink")

// openLeaf opens host only if it is not a symlink. Windows has no
// O_NOFOLLOW, so the leaf is checked with Lstat first. The check is not
// atomic: a link swapped in between Lstat and OpenFile is followed.
func openLeaf(host string, flag int, perm os.FileMode) (*os.File, error) {
	fi, err := os.Lstat(host)
	if err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return nil, errLeafIsLink
	}
	return os.OpenFile(host, flag, perm)
}

func isLinkRefused(err error) bool {
	return errors.Is(err, errLeafIsLink)
}
