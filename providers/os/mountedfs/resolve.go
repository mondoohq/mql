// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mountedfs

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	securejoin "github.com/cyphar/filepath-securejoin"
)

// maxCachedDirs bounds the resolved-directory cache. A walk visits
// directories depth first, so a small cache keeps nearly every hit. When it
// fills up it starts over instead of growing with the size of the target.
const maxCachedDirs = 4096

// dirCache maps a clean directory in the target ("/usr/lib") to the host
// directory it resolves to, with every symlink on the way followed inside the
// mount. The mount is a read-only snapshot or volume, so an entry does not go
// stale while the scan runs.
type dirCache struct {
	mu   sync.RWMutex
	dirs map[string]string
}

func (c *dirCache) get(dir string) (string, bool) {
	c.mu.RLock()
	h, ok := c.dirs[dir]
	c.mu.RUnlock()
	return h, ok
}

func (c *dirCache) put(dir, host string) {
	c.mu.Lock()
	if c.dirs == nil || len(c.dirs) >= maxCachedDirs {
		c.dirs = make(map[string]string, 256)
	}
	c.dirs[dir] = host
	c.mu.Unlock()
}

func (c *dirCache) len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.dirs)
}

// resolveDir maps a clean, absolute directory in the target to a host path
// that contains no symlink below the prefix. The parent is resolved first
// (and is usually cached), so a miss costs one Lstat of the last component.
// Only a component that is a symlink goes through SecureJoin, which resolves
// the whole directory inside the mount.
func (t *MountedFs) resolveDir(dir string) (string, error) {
	if dir == string(filepath.Separator) {
		return t.prefix, nil
	}
	if h, ok := t.cache.get(dir); ok {
		return h, nil
	}
	parent, base := filepath.Split(dir)
	hp, err := t.resolveDir(filepath.Clean(parent))
	if err != nil {
		return "", err
	}
	h := filepath.Join(hp, base)
	if fi, err := os.Lstat(h); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if h, err = securejoin.SecureJoin(t.prefix, dir); err != nil {
			return "", err
		}
	}
	t.cache.put(dir, h)
	return h, nil
}

// leafPath maps a path in the target to a host path with every parent
// directory resolved inside the mount and the last component left as is, so
// the caller decides whether to follow it. ok is false when the fast path
// cannot answer: for the root, and for paths with a ".." component, which
// only SecureJoin resolves faithfully (".." after a symlink climbs from the
// link's target, not lexically).
func (t *MountedFs) leafPath(name string) (host string, ok bool, err error) {
	if hasDotDot(name) {
		return "", false, nil
	}
	p := name
	if p == "" || !isSeparator(rune(p[0])) {
		p = string(filepath.Separator) + p
	}
	p = filepath.Clean(p)
	if p == string(filepath.Separator) {
		return "", false, nil
	}
	dir, base := filepath.Split(p)
	hd, err := t.resolveDir(filepath.Clean(dir))
	if err != nil {
		return "", false, err
	}
	return filepath.Join(hd, base), true, nil
}

func isSeparator(r rune) bool {
	return r == '/' || r == filepath.Separator
}

func hasDotDot(name string) bool {
	if !strings.Contains(name, "..") {
		return false
	}
	for _, c := range strings.FieldsFunc(name, isSeparator) {
		if c == ".." {
			return true
		}
	}
	return false
}

// namesLeaf reports whether the last component of name is a real entry
// name. "/etc/" and "/etc/." name the directory a link points to, so Lstat
// and Readlink must follow them.
func namesLeaf(name string) bool {
	if name == "" || isSeparator(rune(name[len(name)-1])) {
		return false
	}
	i := strings.LastIndexFunc(name, isSeparator)
	return name[i+1:] != "."
}
