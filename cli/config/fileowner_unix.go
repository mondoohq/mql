// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package config

import (
	"io/fs"
	"os"
	"syscall"
)

// preserveOwner gives the open file f the owner and group of info. It works on
// the open file rather than on its name, so it always applies to the file that
// was written.
//
// A config written by replacing the file takes the writing process's ownership,
// not the original's. mondoo.yml carries the service account's private key, so
// it is routinely mode 0600 owned by the account the agent runs as -- and an
// admin running the migration under sudo would hand that file to root and leave
// the agent unable to read its own config.
//
// Best effort: an unprivileged process cannot chown to another user, but in that
// case it is not changing the owner either, because it could only have written a
// file it already owned.
func preserveOwner(f *os.File, info fs.FileInfo) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return
	}
	_ = f.Chown(int(stat.Uid), int(stat.Gid))
}

// openNoFollow is an open flag that refuses a path whose last element is a
// symbolic link.
const openNoFollow = syscall.O_NOFOLLOW

// linkOwnerAccepted reports whether a symbolic link is followed when the file
// it points to is rewritten: when it belongs to the user running this process,
// to root, or to the owner of that file.
func linkOwnerAccepted(link, target fs.FileInfo) bool {
	ls, ok := link.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	if ls.Uid == 0 || int(ls.Uid) == os.Geteuid() {
		return true
	}
	ts, ok := target.Sys().(*syscall.Stat_t)
	return ok && ls.Uid == ts.Uid
}
