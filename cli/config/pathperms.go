// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"go.mondoo.com/mql"
)

// Well-known accounts that may own and change anything on a Windows system.
const (
	sidSystem           = "S-1-5-18"
	sidAdministrators   = "S-1-5-32-544"
	sidTrustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
)

// accessWrite has the access rights that let an account change a file, add to
// or remove from a folder, or give itself the right to: write data (add file),
// append data (add folder), delete child, delete, write DAC, write owner,
// generic all and generic write.
const accessWrite = 0x2 | 0x4 | 0x40 | 0x10000 | 0x40000 | 0x80000 | 0x10000000 | 0x40000000

// pathAccess says who can change a file or folder.
type pathAccess struct {
	owner string
	// unrestricted is set when there is no access list, which lets everyone
	// do everything.
	unrestricted bool
	allow        []accessEntry
}

// accessEntry is an entry of an access list that allows something.
type accessEntry struct {
	sid  string
	mask uint32
	// inheritOnly is an entry for what is created in the folder. It does not
	// apply to the folder.
	inheritOnly bool
}

// changeableBy returns the account that can change the path and is neither a
// system account nor in trusted, or an empty string if there is none.
func (a pathAccess) changeableBy(trusted ...string) string {
	trusted = append(trusted, sidSystem, sidAdministrators, sidTrustedInstaller)
	if !slices.Contains(trusted, a.owner) {
		return a.owner
	}
	if a.unrestricted {
		return "S-1-1-0" // Everyone
	}
	for _, entry := range a.allow {
		if !entry.inheritOnly && entry.mask&accessWrite != 0 && !slices.Contains(trusted, entry.sid) {
			return entry.sid
		}
	}
	return ""
}

// CheckPathPermissions returns an error if a user other than the current one
// and the administrators can change one of the paths. It does so on Windows
// when the WindowsPathPermissions feature is on, and accepts every path
// otherwise. Paths that do not exist are accepted.
func CheckPathPermissions(paths ...string) error {
	if !checksPathPermissions || !GetFeatures().IsActive(mql.WindowsPathPermissions) {
		return nil
	}
	return checkPaths(paths...)
}

func checkPaths(paths ...string) error {
	for _, path := range paths {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return errors.Wrapf(err, "failed to check the permissions of %s", path)
		}
		// What a link points to can be anywhere, so its own permissions say
		// nothing. Junctions are reported as irregular.
		if info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return errors.Newf("%s is a link; with the feature %s it has to be a regular file or folder",
				path, mql.WindowsPathPermissions)
		}
		sid, name, err := pathChangeableBy(path)
		if err != nil {
			return errors.Wrapf(err, "failed to check the permissions of %s", path)
		}
		if sid != "" {
			return errors.Newf("%s can be changed by %s; with the feature %s only administrators, SYSTEM and the current user may be able to%s",
				path, name, mql.WindowsPathPermissions, permissionsHint(path))
		}
	}
	return nil
}

// permissionsHint says how to correct a path in the system folder. It is empty
// for other paths.
func permissionsHint(path string) string {
	root := SystemDataPath()
	rel, err := filepath.Rel(root, path)
	if err != nil || !filepath.IsLocal(rel) {
		return ""
	}
	return ". To correct it, run as administrator: " + strings.Join(correctPermissions(root), " and then ")
}

// correctPermissions returns the commands that make a system folder pass the
// check: it belongs to Administrators, and other users can only read it.
func correctPermissions(root string) []string {
	return []string{
		`icacls "` + root + `" /setowner "*` + sidAdministrators + `" /T`,
		`icacls "` + root + `" /inheritance:r /grant:r "*` + sidSystem + `:(OI)(CI)F" "*` + sidAdministrators + `:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX"`,
	}
}
