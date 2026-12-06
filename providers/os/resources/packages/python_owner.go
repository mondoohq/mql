// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"os"
	pathpkg "path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/kballard/go-shellquote"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/connection/shared"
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

	// noDistInfoDirs is set for an index whose source lists the METADATA file of
	// a dist-info but not the directory (the dpkg command). A dist-info
	// directory missing from it is then undetermined rather than not owned.
	noDistInfoDirs bool

	// links memoizes symlink resolution of the directories above metadata
	// entries, so a scan reads each directory prefix once, not once per
	// package. Guarded by linksMu.
	linksMu sync.Mutex
	links   map[string]string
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

// Downgrade lowers the completeness to c when that is lower than the current
// one. A source that skipped part of what it read calls it, so that a path
// missing from the index reads as undetermined.
func (o *PythonOwnership) Downgrade(c Completeness) {
	o.completeness = min(o.completeness, c)
}

// MergePythonOwnerships combines the indexes of several package managers into
// one. A nil part is a manager that failed and counts as unavailable. The
// result is as complete as its weakest part, because a path one manager could
// not see may belong to it; no parts at all is unavailable.
func MergePythonOwnerships(parts ...*PythonOwnership) *PythonOwnership {
	if len(parts) == 0 {
		return UnavailablePythonOwnership()
	}
	merged := NewPythonOwnership(OwnershipComplete)
	for _, part := range parts {
		if part == nil {
			part = UnavailablePythonOwnership()
		}
		for p, names := range part.owners {
			for _, n := range names {
				merged.Add(p, n)
			}
		}
		merged.completeness = min(merged.completeness, part.completeness)
		merged.noDistInfoDirs = merged.noDistInfoDirs || part.noDistInfoDirs
	}
	return merged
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
	if o.completeness != OwnershipComplete {
		return "", OwnerUndetermined
	}
	// the first path is the one asked about; a directory form there is
	// what such an index cannot answer
	if o.noDistInfoDirs && len(paths) > 0 && strings.HasSuffix(paths[0], ".dist-info") {
		return "", OwnerUndetermined
	}
	return "", OwnerNone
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
// every installed package, narrowed to Python metadata, followed by a line
// with rpm's own exit status. The pipe hides that status, and a killed or
// failing rpm would otherwise leave truncated output that reads as a complete
// answer; the caller requires the line rpmExitOKLine. The "=" in %{=NAME} is
// required: without it rpm 4.14 and later prints a handful of lines and
// reports "array iterator used with different sized arrays" on stderr while
// exiting 0. grep matches the status line too, so it exits 1 only when it
// printed nothing, which is no answer at all. The single quotes keep \t and \n
// for rpm to interpret; the { } group is POSIX sh.
const rpmPythonOwnersCmd = `{ rpm -qa --qf '[%{=NAME}\t%{FILENAMES}\n]'; echo "__mql_rpm_rc=$?"; } | grep -E '\.(dist|egg)-info(/|$)|^__mql_rpm_rc='`

const (
	rpmExitPrefix = "__mql_rpm_rc="
	rpmExitOKLine = rpmExitPrefix + "0"
)

// ParseRpmPythonOwners reads the output of rpmPythonOwnersCmd. ok is false
// when the line reporting rpm's exit status is missing or not 0, in which case
// the output may be truncated and must not be used. Lines that are not
// "NAME<TAB>/absolute/path" are skipped.
func ParseRpmPythonOwners(output string) (idx *PythonOwnership, ok bool) {
	idx = NewPythonOwnership(OwnershipComplete)
	for line := range strings.SplitSeq(output, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.HasPrefix(line, rpmExitPrefix) {
			ok = line == rpmExitOKLine
			continue
		}
		name, path, found := strings.Cut(line, "\t")
		if !found || !strings.HasPrefix(path, "/") || name == "" || strings.ContainsAny(name, " \t") {
			continue
		}
		if !IsPythonMetadataPath(path) {
			continue
		}
		idx.Add(path, name)
	}
	return idx, ok
}

// dpkgStderrIsBenign reports whether everything dpkg wrote to stderr is the
// notice for a pattern that matched nothing. Any other line, such as
// "files list file for package 'x' missing; assuming package has no files"
// on an image that stripped /var/lib/dpkg/info/*.list, means the listing may
// miss owners, and the index is then partial.
func dpkgStderrIsBenign(stderr string) bool {
	for line := range strings.SplitSeq(stderr, "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "dpkg-query: no path found matching pattern") {
			return false
		}
	}
	return true
}

// dpkgPythonListsCmd prints every line of the dpkg file lists that names the
// metadata file of a dist-info, the PKG-INFO of an egg-info directory, or a
// single-file egg-info, prefixed with the list it came from. dpkg -S reads
// the same lists, but loads the whole package database first: on a Debian 13
// host with 1,350 packages it took 0.39s where grep took 0.03s, for the same
// owners. grep exits 1 when no line matches and 2 when it cannot read a list,
// or when the glob matched no list at all.
const dpkgPythonListsCmd = `grep -H -E '\.(dist-info/METADATA|egg-info/PKG-INFO|egg-info)$' ` + dpkgInfoDir + `/*.list`

// ParseDpkgPythonListMatches reads dpkgPythonListsCmd output:
// "/var/lib/dpkg/info/<pkg>[:<arch>].list:/path". The list's name is the
// package that owns the path; the qualifier is dropped to match List().
func ParseDpkgPythonListMatches(output string) *PythonOwnership {
	idx := NewPythonOwnership(OwnershipComplete)
	idx.noDistInfoDirs = true
	for line := range strings.SplitSeq(output, "\n") {
		list, path, ok := strings.Cut(strings.TrimRight(line, "\r"), ".list:/")
		if !ok {
			continue
		}
		path = "/" + path
		if !IsPythonMetadataPath(path) {
			continue
		}
		// a list outside the info directory keeps a slash and is skipped
		name := stripDebArchQualifier(strings.TrimPrefix(list, dpkgInfoDir+"/"))
		if name == "" || strings.ContainsAny(name, " \t/") {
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
	idx.noDistInfoDirs = true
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

// LookupPaths returns the forms of a Python metadata path to look up in the
// index, most specific first: the path itself; the path with the symlinks of
// its directory resolved, so a /lib that points at usr/lib or a linked
// site-packages directory reaches the real path the package database records;
// and, when the connection cannot read links, /usr prefixed to a path under
// /lib or /lib64. For a metadata file the directory that holds it follows,
// because the rpm listing carries the directory as well as its files. For a
// dist-info or egg-info directory its METADATA and PKG-INFO follow, because
// dpkg lists those files.
//
// Each directory prefix is resolved once per index, however many packages ask.
func (o *PythonOwnership) LookupPaths(fs afero.Fs, path string) []string {
	paths := []string{path}
	add := func(p string) {
		if p != "" && !slices.Contains(paths, p) {
			paths = append(paths, p)
		}
	}
	dir, base := pathpkg.Split(path)
	dir = strings.TrimSuffix(dir, "/")
	if lr, ok := fs.(afero.LinkReader); ok && fs != nil {
		if real := o.realDir(lr, dir); real != dir {
			add(real + "/" + base)
		}
	} else if strings.HasPrefix(path, "/lib/") || strings.HasPrefix(path, "/lib64/") {
		add("/usr" + path)
	}
	if strings.HasSuffix(path, ".dist-info") || strings.HasSuffix(path, ".egg-info") {
		for _, p := range slices.Clone(paths) {
			add(p + "/METADATA")
			add(p + "/PKG-INFO")
		}
	}
	for _, p := range slices.Clone(paths) {
		if d := pathpkg.Dir(p); IsPythonMetadataPath(d) {
			add(d)
		}
	}
	return paths
}

// commandRunner runs a command on the scanned system.
type commandRunner interface {
	RunCommand(command string) (*shared.Command, error)
}

// commandLinkFs reads links by running readlink on the scanned system, for a
// filesystem that cannot read them itself (SSH's sftp, scp and sudo cat
// filesystems).
type commandLinkFs struct {
	afero.Fs
	runner commandRunner
}

func (c commandLinkFs) ReadlinkIfPossible(name string) (string, error) {
	cmd, err := c.runner.RunCommand(shellquote.Join("readlink", name))
	if err != nil {
		return "", &os.PathError{Op: "readlink", Path: name, Err: err}
	}
	if cmd.ExitStatus != 0 {
		return "", &os.PathError{Op: "readlink", Path: name, Err: os.ErrInvalid}
	}
	return strings.TrimSuffix(readCommandOutput(cmd.Stdout), "\n"), nil
}

// PythonLookupFs returns the filesystem LookupPaths resolves directory links
// on. A filesystem that reads links is returned as it is. One that cannot,
// over SSH, reads them with readlink on the scanned system when it has one:
// without it a site-packages directory that is a link (/usr/lib64/python ->
// python2.7 on SLES 12) never reaches the path rpm records, and its packages
// read as not owned.
func PythonLookupFs(fs afero.Fs, runner commandRunner) afero.Fs {
	if fs == nil || runner == nil {
		return fs
	}
	if _, ok := fs.(afero.LinkReader); ok {
		return fs
	}
	// "/" is never a link: readlink exits 1 without a word. A missing
	// readlink fails with a message, from the shell or from sudo.
	cmd, err := runner.RunCommand("readlink /")
	if err != nil || (cmd.ExitStatus != 0 && cmd.ExitStatus != 1) || strings.TrimSpace(readCommandOutput(cmd.Stderr)) != "" {
		return fs
	}
	return commandLinkFs{Fs: fs, runner: runner}
}

// maxLinkDepth bounds symlink chains followed while resolving a directory.
const maxLinkDepth = 8

// realDir resolves the symlinks in the components of dir, reading each
// distinct prefix once per index. A prefix that cannot be read is taken as
// not a link.
func (o *PythonOwnership) realDir(lr afero.LinkReader, dir string) string {
	return o.resolveDir(lr, dir, 0)
}

func (o *PythonOwnership) resolveDir(lr afero.LinkReader, dir string, depth int) string {
	if dir == "" || dir == "/" || depth > maxLinkDepth {
		return dir
	}
	o.linksMu.Lock()
	if v, ok := o.links[dir]; ok {
		o.linksMu.Unlock()
		return v
	}
	o.linksMu.Unlock()

	// resolve the parent first, then look at this component
	parent := o.resolveDir(lr, pathpkg.Dir(dir), depth)
	cur := pathpkg.Join(parent, pathpkg.Base(dir))
	if target, err := lr.ReadlinkIfPossible(cur); err == nil && target != "" {
		if !strings.HasPrefix(target, "/") {
			target = pathpkg.Join(parent, target)
		}
		cur = o.resolveDir(lr, pathpkg.Clean(target), depth+1)
	}

	o.linksMu.Lock()
	if o.links == nil {
		o.links = map[string]string{}
	}
	o.links[dir] = cur
	o.linksMu.Unlock()
	return cur
}
