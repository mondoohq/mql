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
// directory it resolved to, with every symlink on the way followed inside the
// mount.
type dirCache struct {
	mu   sync.RWMutex
	dirs map[string]cachedDir
}

// cachedDir is a resolved directory and the identity it had when it was
// resolved. fi is nil when the directory did not exist.
type cachedDir struct {
	host string
	fi   os.FileInfo
}

func (c *dirCache) get(dir string) (cachedDir, bool) {
	c.mu.RLock()
	e, ok := c.dirs[dir]
	c.mu.RUnlock()
	return e, ok
}

func (c *dirCache) put(dir string, e cachedDir) {
	c.mu.Lock()
	if c.dirs == nil || len(c.dirs) >= maxCachedDirs {
		c.dirs = make(map[string]cachedDir, 256)
	}
	c.dirs[dir] = e
	c.mu.Unlock()
}

func (c *dirCache) len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.dirs)
}

// stillValid reports whether a cached host path still names the directory
// it was resolved to. The filesystem connection can scan a live, writable
// tree, where a component of a cached path can be replaced by a symlink
// after it was resolved; the kernel would then follow that link out of the
// mount. One Lstat per hit catches that: through a swapped component the
// path names a different file, or a link, or nothing.
func (e cachedDir) stillValid() bool {
	fi, err := os.Lstat(e.host)
	if e.fi == nil {
		return err != nil
	}
	return err == nil && os.SameFile(e.fi, fi)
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
	if e, ok := t.cache.get(dir); ok && e.stillValid() {
		return e.host, nil
	}
	parent, base := filepath.Split(dir)
	parent = filepath.Clean(parent)
	if parent == dir {
		// Split made no progress (a volume name, a relative "."), so there
		// is no parent to resolve first.
		return securejoin.SecureJoin(t.prefix, dir)
	}
	hp, err := t.resolveDir(parent)
	if err != nil {
		return "", err
	}
	h := filepath.Join(hp, base)
	fi, err := os.Lstat(h)
	if err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if h, err = securejoin.SecureJoin(t.prefix, dir); err != nil {
			return "", err
		}
		fi, err = os.Lstat(h)
	}
	if err != nil {
		fi = nil
	}
	t.cache.put(dir, cachedDir{host: h, fi: fi})
	return h, nil
}

// leafPath maps a path in the target to a host path with every parent
// directory resolved inside the mount and the last component left as is, so
// the caller decides whether to follow it. ok is false when the fast path
// cannot answer:
//   - the root;
//   - a path with a volume name;
//   - a path with a ".." component, which only SecureJoin resolves
//     faithfully (".." after a symlink climbs from the link's target, not
//     lexically).
func (t *MountedFs) leafPath(name string) (host string, ok bool, err error) {
	if hasDotDot(name) {
		return "", false, nil
	}
	p := name
	if p == "" || !isSeparator(rune(p[0])) {
		p = string(filepath.Separator) + p
	}
	p = filepath.Clean(p)
	if p == string(filepath.Separator) || filepath.VolumeName(p) != "" {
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
