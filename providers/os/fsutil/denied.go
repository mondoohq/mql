// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package fsutil

import (
	"path"
	"strings"

	"github.com/spf13/afero"
)

// DeniedDirs finds directories the scan may see but not enter. A file system
// that reads through commands reports whatever is inside such a directory as
// absent, so a private home looks like an empty one. The zero value of seen
// is ready to use; results are kept, so use one value per scan of a home.
type DeniedDirs struct {
	Fs   afero.Fs
	seen map[string]dirAccess
}

type dirAccess int

const (
	dirAbsent dirAccess = iota + 1
	dirEntered
	dirDenied
)

// Hides reports whether a directory from root down to the one that holds p
// cannot be entered, so that p may exist although it was reported absent.
// Both are absolute slash paths, and p is below root.
func (d *DeniedDirs) Hides(root, p string) bool {
	rel, ok := strings.CutPrefix(path.Dir(p)+"/", strings.TrimSuffix(root, "/")+"/")
	if !ok {
		return false
	}
	dir := root
	for _, elem := range append([]string{""}, strings.Split(strings.Trim(rel, "/"), "/")...) {
		dir = path.Join(dir, elem)
		switch d.access(dir) {
		case dirDenied:
			return true
		case dirAbsent:
			return false
		}
	}
	return false
}

func (d *DeniedDirs) access(dir string) dirAccess {
	if a, ok := d.seen[dir]; ok {
		return a
	}
	a := dirEntered
	if _, err := d.Fs.Stat(dir); err != nil {
		a = dirAbsent
	} else if _, err := d.Fs.Stat(strings.TrimSuffix(dir, "/") + "/."); err != nil {
		// looking up "." needs search permission on the directory, which
		// looking up the directory itself does not
		a = dirDenied
	}
	if d.seen == nil {
		d.seen = map[string]dirAccess{}
	}
	d.seen[dir] = a
	return a
}
