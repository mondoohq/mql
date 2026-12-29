// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package selfupdate

import (
	"io/fs"
	"os"
	"slices"
	"strconv"
	"syscall"

	"github.com/cockroachdb/errors"
)

// checkPermissions returns an error if one of the paths is writable by the
// group or by others, or belongs to someone other than root and the current
// user. Paths that do not exist are accepted: the update creates them with
// permissions that pass.
//
// Links are followed, so this is about the file that would be run.
func checkPermissions(paths ...string) error {
	return checkPermissionsFor(acceptedOwners(os.Geteuid(), os.Getenv("SUDO_UID")), paths...)
}

// checkPermissionsFor is checkPermissions for the given user ids as owners.
func checkPermissionsFor(owners []int, paths ...string) error {
	for _, path := range paths {
		info, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return errors.Wrapf(err, "failed to check the permissions of %s", path)
		}
		if info.Mode().Perm()&0o022 != 0 {
			return errors.Newf("%s is writable by its group or by others, to correct it run: chmod go-w %q", path, path)
		}
		if stat, ok := info.Sys().(*syscall.Stat_t); ok && !slices.Contains(owners, int(stat.Uid)) {
			return errors.Newf("%s belongs to user id %d, it has to belong to root or to the current user", path, stat.Uid)
		}
	}
	return nil
}

// acceptedOwners returns the user ids that a staged binary may belong to.
//
// sudo keeps HOME on macOS, and on Linux where it is configured to. The bin
// directory is then the one of the user who called sudo, and so is the binary
// that this user's own runs have put there. SUDO_UID says who that is. It only
// counts for root, since sudo is what sets it.
func acceptedOwners(euid int, sudoUID string) []int {
	owners := []int{0, euid}
	if euid == 0 {
		if uid, err := strconv.Atoi(sudoUID); err == nil {
			owners = append(owners, uid)
		}
	}
	return owners
}
