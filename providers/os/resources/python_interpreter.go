// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/fsutil"
)

// pythonBinDirs are the directories searched for installed interpreters.
// Globs are evaluated by fsutil.Glob.
var pythonBinDirs = []string{
	"/usr/local/bin",
	"/usr/bin",
	"/bin",
	"/opt/homebrew/bin",
	// python.org installers on macOS
	"/Library/Frameworks/Python.framework/Versions/*/bin",
}

// pythonDefaultPath is the default PATH of a Linux or macOS login shell, in
// the order a shell searches it.
var pythonDefaultPath = []string{
	"/usr/local/sbin",
	"/usr/local/bin",
	"/usr/sbin",
	"/usr/bin",
	"/sbin",
	"/bin",
}

// pythonMacStub is macOS's /usr/bin/python3, a launcher (not a link) that runs
// the Command Line Tools' interpreter.
const (
	pythonMacStub   = "/usr/bin/python3"
	pythonMacCLTool = "/Library/Developer/CommandLineTools/usr/bin/python3"
)

// pythonVersionedName matches an interpreter executable named for its
// version: python3.12, and python3.13t for a free-threaded build. It leaves
// out python3.12-config and the python3.6m ABI alias.
var pythonVersionedName = regexp.MustCompile(`^python(\d+)\.(\d+)t?$`)

// pythonFrameworkVersion finds the version directory of a framework build,
// as in /Library/Frameworks/Python.framework/Versions/3.12/bin/python3.
var pythonFrameworkVersion = regexp.MustCompile(`/Versions/(\d+\.\d+)/`)

// pythonMaxScanSize bounds how much of a binary is read looking for its
// version string. Interpreters and libpython libraries are a few MB to a few
// tens of MB.
const pythonMaxScanSize = 128 << 20

// pythonScanChunk is how much of a binary is held in memory at a time while
// looking for its version string.
const pythonScanChunk = 1 << 20

// pythonScanOverlap is carried from one chunk to the next so that a version
// string split across the boundary is still found: the NUL before it, up to
// 16 bytes of version, and the NUL after it.
const pythonScanOverlap = 32

func initPythonInterpreter(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	conn := runtime.Connection.(shared.Connection)
	afs := &afero.Afero{Fs: conn.FileSystem()}
	def := pythonDefaultInterpreterOf(conn)

	if x, ok := args["path"]; ok {
		p, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path' in python.interpreter initialization, it must be a string")
		}
		// A virtual environment's python links to its base interpreter, but
		// running it is not running the default interpreter.
		venv := pythonVenvRoot(afs, p) != ""
		args["isDefault"] = llx.BoolData(!venv && def != "" && (p == def || pythonRealPath(conn, p) == def))
		args["virtualEnv"] = llx.BoolData(venv)
		return args, nil, nil
	}

	if def == "" {
		return nil, nil, errors.New("no default Python interpreter found: no python3 or python on the default PATH")
	}
	args["path"] = llx.StringData(def)
	args["isDefault"] = llx.BoolData(true)
	args["virtualEnv"] = llx.BoolData(false)
	return args, nil, nil
}

func (r *mqlPythonInterpreter) id() (string, error) {
	return r.Path.Data, nil
}

func (r *mqlPythonInterpreter) file() (*mqlFile, error) {
	f, err := CreateResource(r.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(r.Path.Data),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

func (r *mqlPythonInterpreter) version() (string, error) {
	conn := r.MqlRuntime.Connection.(shared.Connection)
	v := pythonInterpreterVersion(&afero.Afero{Fs: conn.FileSystem()}, r.Path.Data)
	if v == "" {
		r.Version.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (r *mqlPython) interpreters() ([]any, error) {
	conn := r.MqlRuntime.Connection.(shared.Connection)
	if asset := conn.Asset(); asset != nil && asset.Platform != nil && asset.Platform.IsFamily("windows") {
		return []any{}, nil
	}
	afs := &afero.Afero{Fs: conn.FileSystem()}

	installed := pythonInstalledCandidates(afs)
	resolved := resolveTruststorePaths(conn, installed)
	paths := dedupePythonInterpreters(installed, resolved)

	def := pythonDefaultInterpreterOf(conn)
	if def != "" && !slices.Contains(paths, def) {
		paths = append(paths, def)
	}
	sort.Strings(paths)

	res := make([]any, 0, len(paths))
	add := func(p string, isDefault, venv bool) error {
		raw, err := CreateResource(r.MqlRuntime, "python.interpreter", map[string]*llx.RawData{
			"path":       llx.StringData(p),
			"isDefault":  llx.BoolData(isDefault),
			"virtualEnv": llx.BoolData(venv),
		})
		if err != nil {
			return err
		}
		res = append(res, raw)
		return nil
	}
	for _, p := range paths {
		if err := add(p, p == def, false); err != nil {
			return nil, err
		}
	}
	for _, p := range pythonVenvInterpreters(afs, pythonSearchPaths(false)) {
		if err := add(p, false, true); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// pythonInstalledCandidates returns the versioned interpreter executables in
// pythonBinDirs, sorted.
func pythonInstalledCandidates(afs *afero.Afero) []string {
	var dirs []string
	for _, pattern := range pythonBinDirs {
		if !strings.Contains(pattern, "*") {
			dirs = append(dirs, pattern)
			continue
		}
		matches, err := fsutil.Glob(afs.Fs, pattern)
		if err != nil {
			continue
		}
		dirs = append(dirs, matches...)
	}

	var found []string
	for _, dir := range dirs {
		entries, err := afs.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !pythonVersionedName.MatchString(e.Name()) {
				continue
			}
			found = append(found, path.Join(dir, e.Name()))
		}
	}
	sort.Strings(found)
	return slices.Compact(found)
}

// dedupePythonInterpreters keeps one name per interpreter file: its real path
// when it resolves to a versioned name, so Debian's /bin/python3.11 and
// /usr/bin/python3.11 on a merged-/usr system, or Homebrew's
// /opt/homebrew/bin/python3.12 and its Cellar file, are one interpreter.
// real maps names to the files they resolve to.
func dedupePythonInterpreters(found []string, real map[string]string) []string {
	seen := map[string]bool{}
	var res []string
	for _, p := range found {
		name := p
		if r, ok := real[p]; ok && r != "" && pythonVersionedName.MatchString(path.Base(r)) {
			name = r
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		res = append(res, name)
	}
	sort.Strings(res)
	return res
}

// pythonRealPath returns the file p names once every link is followed, or p
// itself when it cannot be resolved.
func pythonRealPath(conn shared.Connection, p string) string {
	if r, ok := resolveTruststorePaths(conn, []string{p})[p]; ok && r != "" {
		return r
	}
	return p
}

// pythonDefaultInterpreterOf returns the real path of the asset's default
// interpreter, or "" when there is none or it cannot be determined (Windows).
func pythonDefaultInterpreterOf(conn shared.Connection) string {
	asset := conn.Asset()
	if asset == nil || asset.Platform == nil || asset.Platform.IsFamily("windows") {
		return ""
	}
	afs := &afero.Afero{Fs: conn.FileSystem()}
	return pythonDefaultInterpreter(afs, func(p string) string { return pythonRealPath(conn, p) }, asset.Platform.IsFamily("darwin"))
}

// pythonDefaultInterpreter returns the real path of what `python3` on the
// default PATH runs, or `python` when no python3 is on it. resolve follows
// every link in a path.
func pythonDefaultInterpreter(afs *afero.Afero, resolve func(string) string, darwin bool) string {
	for _, name := range []string{"python3", "python"} {
		for _, dir := range pythonDefaultPath {
			p := path.Join(dir, name)
			if ok, _ := afs.Exists(p); !ok {
				continue
			}
			r := resolve(p)
			if darwin && r == pythonMacStub {
				if ok, _ := afs.Exists(pythonMacCLTool); ok {
					return resolve(pythonMacCLTool)
				}
				// The stub only offers to install the Command Line Tools.
				continue
			}
			return r
		}
	}
	return ""
}

// pythonVenvRoot returns the virtual environment an executable belongs to,
// the directory above its bin directory when that holds a pyvenv.cfg, or "".
func pythonVenvRoot(afs *afero.Afero, exe string) string {
	root := path.Dir(path.Dir(exe))
	if ok, _ := afs.Exists(path.Join(root, "pyvenv.cfg")); ok {
		return root
	}
	return ""
}

// pythonVenvInterpreters returns the interpreter of every virtual environment
// whose lib/pythonX.Y directory the package search patterns reach, sorted.
func pythonVenvInterpreters(afs *afero.Afero, patterns []string) []string {
	roots := map[string]struct{}{}
	for _, pattern := range patterns {
		base, ok := strings.CutSuffix(pattern, "/lib/python*")
		if !ok {
			continue
		}
		matches, err := fsutil.Glob(afs.Fs, base+"/pyvenv.cfg")
		if err != nil {
			continue
		}
		for _, m := range matches {
			roots[path.Dir(m)] = struct{}{}
		}
	}

	var res []string
	for root := range roots {
		for _, name := range []string{"python3", "python"} {
			p := path.Join(root, "bin", name)
			if ok, _ := afs.Exists(p); ok {
				res = append(res, p)
				break
			}
		}
	}
	sort.Strings(res)
	return res
}

// pythonInterpreterVersion reads the version of the interpreter at exe from
// disk, or "" when nothing says. exe is the executable's real path, or a
// virtual environment's bin/python.
func pythonInterpreterVersion(afs *afero.Afero, exe string) string {
	if root := pythonVenvRoot(afs, exe); root != "" {
		if f, err := afs.Open(path.Join(root, "pyvenv.cfg")); err == nil {
			v := pythonVenvVersion(f)
			f.Close()
			if v != "" {
				return v
			}
		}
	}

	xy := pythonMajorMinor(exe)
	if xy == "" {
		return ""
	}
	prefix := path.Dir(path.Dir(exe))

	for _, inc := range []string{"python" + xy, "python" + xy + "t"} {
		data, err := afs.ReadFile(path.Join(prefix, "include", inc, "patchlevel.h"))
		if err == nil {
			if v := pythonPatchlevelVersion(data); v != "" {
				return v
			}
		}
	}

	// A shared build keeps the version string in libpython, and the
	// executable is a small launcher; a static build (Debian's) keeps it in
	// the executable.
	for _, p := range []string{
		path.Join(prefix, "lib", "libpython"+xy+".so.1.0"),
		path.Join(prefix, "lib64", "libpython"+xy+".so.1.0"),
		path.Join(prefix, "lib", "libpython"+xy+".dylib"),
		// a macOS framework's prefix is Versions/X.Y, which holds the library
		path.Join(prefix, "Python"),
		exe,
	} {
		if v := pythonBinaryVersion(afs, p, xy); v != "" {
			return v
		}
	}
	return xy
}

// pythonMajorMinor returns the X.Y of an interpreter path: from its name
// (python3.12), or from a framework's Versions/X.Y directory.
func pythonMajorMinor(exe string) string {
	if m := pythonVersionedName.FindStringSubmatch(path.Base(exe)); m != nil {
		return m[1] + "." + m[2]
	}
	if m := pythonFrameworkVersion.FindStringSubmatch(exe); m != nil {
		return m[1]
	}
	return ""
}

var pythonVenvVersionInfo = regexp.MustCompile(`^\d+\.\d+\.\d+`)

// pythonVenvVersion reads the interpreter version from a pyvenv.cfg: the
// `version` key the venv module writes, or `version_info`, which virtualenv
// (3.11.2.final.0) and uv (3.12.1) write.
func pythonVenvVersion(r io.Reader) string {
	values := map[string]string{}
	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		k, v, ok := strings.Cut(scanner.Text(), "=")
		if !ok {
			continue
		}
		values[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
	}
	if v := values["version"]; v != "" {
		return v
	}
	if v := values["version_info"]; v != "" {
		if m := pythonVenvVersionInfo.FindString(v); m != "" {
			return m
		}
		return v
	}
	return ""
}

var pythonPatchlevelRe = regexp.MustCompile(`(?m)^\s*#\s*define\s+PY_VERSION\s+"([^"]+)"`)

// pythonPatchlevelVersion reads PY_VERSION from a patchlevel.h.
func pythonPatchlevelVersion(data []byte) string {
	if m := pythonPatchlevelRe.FindSubmatch(data); m != nil {
		return string(m[1])
	}
	return ""
}

// pythonBinaryVersion finds the PY_VERSION string compiled into an
// interpreter or libpython: a NUL-terminated X.Y.Z for the expected X.Y,
// with an optional pre-release suffix. Other version-shaped strings in the
// binary belong to other things (Debian's python3.11 also holds 3.2.0), so
// only the interpreter's own X.Y is accepted.
func pythonBinaryVersion(afs *afero.Afero, p string, xy string) string {
	f, err := afs.Open(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	return pythonScanVersion(io.LimitReader(f, pythonMaxScanSize), xy)
}

// pythonScanVersion reads r in chunks and returns the first version string
// pythonVersionInBinary finds, so a large binary is never held in memory
// whole.
func pythonScanVersion(r io.Reader, xy string) string {
	buf := make([]byte, 0, pythonScanChunk+pythonScanOverlap)
	chunk := make([]byte, pythonScanChunk)
	for {
		n, err := io.ReadFull(r, chunk)
		buf = append(buf, chunk[:n]...)
		if v := pythonVersionInBinary(buf, xy); v != "" {
			return v
		}
		if err != nil {
			return ""
		}
		if len(buf) > pythonScanOverlap {
			buf = append(buf[:0], buf[len(buf)-pythonScanOverlap:]...)
		}
	}
}

func pythonVersionInBinary(data []byte, xy string) string {
	needle := []byte("\x00" + xy + ".")
	for off := 0; ; {
		i := bytes.Index(data[off:], needle)
		if i < 0 {
			return ""
		}
		start := off + i + 1
		end := bytes.IndexByte(data[start:], 0)
		if end > 0 && end <= 16 {
			s := string(data[start : start+end])
			if pythonBinaryVersionRe.MatchString(s) {
				return s
			}
		}
		off = start
	}
}

var pythonBinaryVersionRe = regexp.MustCompile(`^\d+\.\d+\.\d+((a|b|rc)\d+)?\+?$`)
