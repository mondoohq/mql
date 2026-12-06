// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package fsutil

import (
	"os"
	"path"
	"sort"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
)

type WalkDirFunc func(fs afero.Fs, path string) error

// WalkGlob calls fn for every path on fs that matches one of the patterns, in
// the order of the patterns. Directory listings are shared between the
// patterns, so that patterns with a common prefix (C:\Users\*\...) list it
// once, which matters on connections where every listing is a round trip.
func WalkGlob(fs afero.Fs, paths []string, fn WalkDirFunc) error {
	g := newGlobber(fs)
	for _, pattern := range paths {
		log.Debug().Str("path", pattern).Msg("searching for files")
		m, err := g.glob(pattern)
		if err != nil {
			log.Debug().Err(err).Str("path", pattern).Msg("could not search for files")
			return err
		}
		for _, walkPath := range m {
			err = fn(fs, walkPath)
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// Glob returns the paths on fs that match pattern, like afero.Glob, but splits
// the pattern by the rules of the path it is given rather than those of the
// machine running mql:
//
//   - A pattern that starts with a drive (C:\ or C:/) is a Windows path. It is
//     split on both \ and /, keeps the drive's root (C:\, never the
//     drive-relative C:), matches names case-insensitively, and returns paths
//     joined with \. This holds on a Linux or macOS scanner too, as when
//     scanning Windows over WinRM.
//   - Any other pattern is split on / and matched as path.Match does.
//
// "*" matches any run of characters within one path element, including a
// leading dot. "**" is not supported. File system errors are ignored; the
// only error returned is path.ErrBadPattern.
func Glob(fs afero.Fs, pattern string) ([]string, error) {
	return newGlobber(fs).glob(pattern)
}

type globber struct {
	fs   afero.Fs
	dirs map[string][]os.FileInfo
}

func newGlobber(fs afero.Fs) *globber {
	return &globber{fs: fs, dirs: map[string][]os.FileInfo{}}
}

// globPattern is a pattern split into its root and path elements.
type globPattern struct {
	root    string
	parts   []string
	sep     string
	windows bool
}

func isWindowsSep(c rune) bool { return c == '\\' || c == '/' }

func hasVolumeName(pattern string) bool {
	if len(pattern) < 2 || pattern[1] != ':' {
		return false
	}
	c := pattern[0]
	return ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

func splitGlobPattern(pattern string) globPattern {
	if hasVolumeName(pattern) {
		rest := pattern[2:]
		root := pattern[:2]
		if rest != "" && isWindowsSep(rune(rest[0])) {
			root += `\`
		}
		return globPattern{
			root:    root,
			parts:   strings.FieldsFunc(rest, isWindowsSep),
			sep:     `\`,
			windows: true,
		}
	}
	root := ""
	if strings.HasPrefix(pattern, "/") {
		root = "/"
	}
	return globPattern{
		root:  root,
		parts: strings.FieldsFunc(pattern, func(c rune) bool { return c == '/' }),
		sep:   "/",
	}
}

func (p globPattern) join(dir string, elems ...string) string {
	for _, e := range elems {
		if dir == "" || strings.HasSuffix(dir, p.sep) {
			dir += e
		} else {
			dir += p.sep + e
		}
	}
	return dir
}

func (p globPattern) match(pattern, name string) bool {
	if p.windows {
		pattern = strings.ToLower(pattern)
		name = strings.ToLower(name)
	}
	ok, _ := path.Match(pattern, name)
	return ok
}

func hasMeta(s string) bool {
	return strings.ContainsAny(s, `*?[`)
}

func (g *globber) glob(pattern string) ([]string, error) {
	p := splitGlobPattern(pattern)
	for _, part := range p.parts {
		if _, err := path.Match(part, ""); err != nil {
			return nil, err
		}
	}

	cur := []string{p.root}
	i := 0
	for {
		// a run of literal elements is joined without touching the file
		// system: the next listing, or the final existence check, covers it
		j := i
		for j < len(p.parts) && !hasMeta(p.parts[j]) {
			j++
		}
		if j > i {
			for k := range cur {
				cur[k] = p.join(cur[k], p.parts[i:j]...)
			}
			i = j
		}
		if i == len(p.parts) {
			// elements matched against a listing exist; a literal tail has
			// not been checked yet
			if len(p.parts) == 0 || !hasMeta(p.parts[len(p.parts)-1]) {
				res := cur[:0]
				for _, c := range cur {
					if g.exists(c) {
						res = append(res, c)
					}
				}
				cur = res
			}
			break
		}

		last := i == len(p.parts)-1
		next := []string{}
		for _, dir := range cur {
			for _, e := range g.list(dir) {
				// only a directory, or a link to one, can hold the elements
				// that follow
				if !last && e.Mode().IsRegular() {
					continue
				}
				// On Windows, a junction or link in the middle of a pattern
				// is not followed. Every profile carries compatibility
				// junctions (Application Data, My Documents, ...) that deny
				// listing, and C:\Users holds All Users and Default User,
				// which point at ProgramData and Default. Following them
				// finds nothing new and costs a round trip each over WinRM.
				if !last && p.windows && e.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
					continue
				}
				if p.match(p.parts[i], e.Name()) {
					next = append(next, p.join(dir, e.Name()))
				}
			}
		}
		cur = next
		i++
	}
	if len(cur) == 0 {
		return nil, nil
	}
	return cur, nil
}

// list returns the entries of dir sorted by name, or none if it cannot be
// read.
func (g *globber) list(dir string) []os.FileInfo {
	if dir == "" {
		dir = "."
	}
	if entries, ok := g.dirs[dir]; ok {
		return entries
	}
	var entries []os.FileInfo
	if f, err := g.fs.Open(dir); err == nil {
		entries, _ = f.Readdir(-1)
		f.Close()
	}
	sort.Slice(entries, func(a, b int) bool { return entries[a].Name() < entries[b].Name() })
	g.dirs[dir] = entries
	return entries
}

func (g *globber) exists(name string) bool {
	if name == "" {
		return false
	}
	if l, ok := g.fs.(afero.Lstater); ok {
		_, _, err := l.LstatIfPossible(name)
		return err == nil
	}
	_, err := g.fs.Stat(name)
	return err == nil
}
