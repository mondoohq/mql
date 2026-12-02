// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	pathpkg "path"
	"regexp"
	"slices"
	"strings"

	"github.com/spf13/afero"
)

// Completeness says how much of the package database an ownership index read.
type Completeness int

const (
	// OwnershipUnavailable means the index could not be built: the package
	// manager has no ownership data we read, the command failed, or the
	// connection cannot answer. Every lookup is undetermined.
	OwnershipUnavailable Completeness = iota
	// OwnershipPartial means only part of the database was consulted (the dpkg
	// file lists of Python-related packages on a static scan). A path missing
	// from the index is undetermined.
	OwnershipPartial
	// OwnershipComplete means the whole database was consulted. A path missing
	// from the index is not owned by any package.
	OwnershipComplete
)

// OwnerState is the answer of a lookup in a PythonOwnership.
type OwnerState int

const (
	// OwnerUndetermined means the index cannot tell.
	OwnerUndetermined OwnerState = iota
	// OwnerNone means the whole database was read and no package owns the path.
	OwnerNone
	// OwnerFound means a package owns the path.
	OwnerFound
)

// pythonMetadataRegex matches the paths of Python distribution metadata that a
// package manager can own: a ".dist-info" or ".egg-info" directory, a file in
// one, or a single-file ".egg-info".
var pythonMetadataRegex = regexp.MustCompile(`\.(dist|egg)-info(/|$)`)

// IsPythonMetadataPath reports whether path is, or lies inside, a Python
// ".dist-info" or ".egg-info" entry.
func IsPythonMetadataPath(path string) bool {
	return pythonMetadataRegex.MatchString(path)
}

// PythonOwnership maps the path of Python distribution metadata to the names
// of the operating system packages that own it. It is built from the package
// manager side, never from a list of paths.
type PythonOwnership struct {
	completeness Completeness
	// owners maps an absolute path to the owning package names, as List()
	// reports them. A path can have several owners, for example a file shared
	// by python3-jwt and python3-jwt+crypto.
	owners map[string][]string
}

// NewPythonOwnership returns an index with the given completeness and no
// entries. Add fills it.
func NewPythonOwnership(c Completeness) *PythonOwnership {
	return &PythonOwnership{completeness: c, owners: map[string][]string{}}
}

// UnavailablePythonOwnership is the index of a manager that cannot answer.
func UnavailablePythonOwnership() *PythonOwnership {
	return NewPythonOwnership(OwnershipUnavailable)
}

// Completeness returns how much of the database the index read.
func (o *PythonOwnership) Completeness() Completeness {
	if o == nil {
		return OwnershipUnavailable
	}
	return o.completeness
}

// Add records that owner owns path. Adding a pair twice has no effect.
func (o *PythonOwnership) Add(path, owner string) {
	if path == "" || owner == "" {
		return
	}
	if slices.Contains(o.owners[path], owner) {
		return
	}
	o.owners[path] = append(o.owners[path], owner)
}

// Merge adds every entry of other and lowers the completeness to the lower of
// the two, because a path one manager could not see may belong to it.
func (o *PythonOwnership) Merge(other *PythonOwnership) {
	if other == nil {
		return
	}
	for p, names := range other.owners {
		for _, n := range names {
			o.Add(p, n)
		}
	}
	o.completeness = min(o.completeness, other.completeness)
}

// Len returns the number of paths with an owner.
func (o *PythonOwnership) Len() int {
	if o == nil {
		return 0
	}
	return len(o.owners)
}

// Lookup returns the owner of a Python metadata path and the state of the
// answer. Each of the given paths is tried in order (the path as the Python
// resource saw it, then its resolved and parent forms), the first with an owner
// wins. With several owners the one PrimaryOwner picks is returned.
func (o *PythonOwnership) Lookup(paths ...string) (string, OwnerState) {
	if o == nil || o.completeness == OwnershipUnavailable {
		return "", OwnerUndetermined
	}
	for _, p := range paths {
		if names, ok := o.owners[p]; ok {
			return PrimaryOwner(names), OwnerFound
		}
	}
	if o.completeness == OwnershipComplete {
		return "", OwnerNone
	}
	return "", OwnerUndetermined
}

// PrimaryOwner picks one owner out of several, deterministically: a name
// without a "+extra" suffix first (python3-jwt before python3-jwt+crypto),
// then the lexically smallest. It returns "" for an empty list.
func PrimaryOwner(names []string) string {
	best := ""
	for _, n := range names {
		if best == "" {
			best = n
			continue
		}
		bestExtra, nExtra := strings.Contains(best, "+"), strings.Contains(n, "+")
		if bestExtra != nExtra {
			if bestExtra {
				best = n
			}
			continue
		}
		if n < best {
			best = n
		}
	}
	return best
}

// PythonOwnerResolver is implemented by package managers that can say which
// installed package owns the Python metadata on the system. pkgs is what the
// manager's own List returned; managers that need it for a filtered read use
// it, the others ignore it. A returned index is never nil without an error.
type PythonOwnerResolver interface {
	PythonMetadataOwners(pkgs []Package) (*PythonOwnership, error)
}

// rpmPythonOwnersCmd lists "NAME<TAB>/path" for every file and directory of
// every installed package, narrowed to Python metadata. The "=" in %{=NAME} is
// required: without it rpm 4.14 and later prints a handful of lines and
// reports "array iterator used with different sized arrays" on stderr while
// exiting 0. grep exits 1 when nothing matches, which means no Python metadata
// is owned. The single quotes keep \t and \n for rpm to interpret.
const rpmPythonOwnersCmd = `rpm -qa --qf '[%{=NAME}\t%{FILENAMES}\n]' | grep -E '\.(dist|egg)-info(/|$)'`

// ParseRpmPythonOwners reads the output of rpmPythonOwnersCmd. Lines that are
// not "NAME<TAB>/absolute/path" are skipped.
func ParseRpmPythonOwners(output string) *PythonOwnership {
	idx := NewPythonOwnership(OwnershipComplete)
	for line := range strings.SplitSeq(output, "\n") {
		name, path, ok := strings.Cut(strings.TrimRight(line, "\r"), "\t")
		if !ok || !strings.HasPrefix(path, "/") || name == "" || strings.ContainsAny(name, " \t") {
			continue
		}
		if !IsPythonMetadataPath(path) {
			continue
		}
		idx.Add(path, name)
	}
	return idx
}

// dpkgPythonOwnersCmd asks dpkg which packages own the metadata file of a
// dist-info, the PKG-INFO of an egg-info directory, and a single-file
// egg-info. dpkg exits 1 when one pattern matches nothing, even though the
// others printed lines.
const dpkgPythonOwnersCmd = `dpkg -S '*.dist-info/METADATA' '*.egg-info/PKG-INFO' '*.egg-info'`

// ParseDpkgPythonOwners reads dpkg -S output: "owner[, owner2]: /path", where
// an owner may carry a ":arch" qualifier. Anything else, such as "diversion by
// ... from: /path", is skipped. The qualifier is dropped to match List().
func ParseDpkgPythonOwners(output string) *PythonOwnership {
	idx := NewPythonOwnership(OwnershipComplete)
	for line := range strings.SplitSeq(output, "\n") {
		owners, path, ok := strings.Cut(strings.TrimRight(line, "\r"), ": /")
		if !ok {
			continue
		}
		path = "/" + path
		if !IsPythonMetadataPath(path) {
			continue
		}
		for _, o := range strings.Split(owners, ", ") {
			o = stripDebArchQualifier(strings.TrimSpace(o))
			if o == "" || strings.ContainsAny(o, " \t") {
				continue
			}
			idx.Add(path, o)
		}
	}
	return idx
}

// pythonInterpreterDep matches a Python interpreter package name in a
// Depends field: python, python2, python3, python3.11, python3-minimal, pypy3.
var pythonInterpreterDep = regexp.MustCompile(`^(python|pypy)[0-9.]*(-minimal)?$`)

// dpkgDependsOnPython reports whether a Depends or Pre-Depends value names a
// Python interpreter in any alternative: "python3:any (>= 3.9~)",
// "python3 | python3-foo", "python3-minimal".
func dpkgDependsOnPython(value string) bool {
	for dep := range strings.SplitSeq(value, ",") {
		for alt := range strings.SplitSeq(dep, "|") {
			alt = strings.TrimSpace(alt)
			if i := strings.IndexAny(alt, " ("); i >= 0 {
				alt = alt[:i]
			}
			if pythonInterpreterDep.MatchString(stripDebArchQualifier(alt)) {
				return true
			}
		}
	}
	return false
}

// dpkgNameIsPythonRelated reports whether a package is named like Python
// itself or one of its libraries.
func dpkgNameIsPythonRelated(name string) bool {
	return strings.HasPrefix(name, "python") || strings.HasPrefix(name, "pypy") || strings.HasPrefix(name, "libpython")
}

// parseDpkgListPythonPaths returns the Python metadata paths in the content of
// a dpkg .list file (one absolute path per line).
func parseDpkgListPythonPaths(content string) []string {
	var res []string
	for line := range strings.SplitSeq(content, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, "/") && IsPythonMetadataPath(line) {
			res = append(res, line)
		}
	}
	return res
}

// PythonLookupPaths returns the forms of a Python metadata path to look up in
// the index, most specific first: the path itself, the path with its
// top-level directory resolved when that is a symlink (/lib to usr/lib on
// merged-usr systems, where dpkg records only the /usr form), and, when the
// connection cannot read links, /usr prefixed to a path under /lib or /lib64.
// For a metadata file the directory that holds it follows, because the rpm
// listing carries the directory as well as its files.
func PythonLookupPaths(fs afero.Fs, path string) []string {
	paths := []string{path}
	add := func(p string) {
		if p != "" && !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	if top, rest, ok := strings.Cut(strings.TrimPrefix(path, "/"), "/"); ok && fs != nil {
		topPath := "/" + top
		resolved := ""
		if lr, isLR := fs.(afero.LinkReader); isLR {
			if target, err := lr.ReadlinkIfPossible(topPath); err == nil && target != "" {
				if !strings.HasPrefix(target, "/") {
					target = "/" + target
				}
				resolved = pathpkg.Clean(target) + "/" + rest
			}
		}
		add(resolved)
		if resolved == "" && (top == "lib" || top == "lib64") {
			add("/usr" + path)
		}
	}
	for _, p := range slices.Clone(paths) {
		if dir := pathpkg.Dir(p); IsPythonMetadataPath(dir) {
			add(dir)
		}
	}
	return paths
}
