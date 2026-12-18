// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func pyFiles(t *testing.T, files map[string]string) *afero.Afero {
	t.Helper()
	fsys := afero.NewMemMapFs()
	for p, content := range files {
		require.NoError(t, afero.WriteFile(fsys, p, []byte(content), 0o755))
	}
	return &afero.Afero{Fs: fsys}
}

func pyResolve(links fakeLinks) func(string) string {
	return func(p string) string {
		r, err := resolveSymlinks(links, p)
		if err != nil {
			return p
		}
		return r
	}
}

// Measured: debian:12 with python3 installed, 2026-12-15. /usr/bin/python3
// links to python3.11, a static build whose version string, from
// `python3 --version`, is 3.11.2. The binary also holds an unrelated
// "\x003.2.0\x00", which must not be taken.
func TestPythonVersionInBinary(t *testing.T) {
	data := []byte("junk\x003.2.0\x00more\x003.11\x00x\x003.11.2\x00tail")
	assert.Equal(t, "3.11.2", pythonVersionInBinary(data, "3.11"))
	assert.Equal(t, "", pythonVersionInBinary(data, "3.12"))
}

// Synthetic: pre-release suffixes, a match too long to be a version, and a
// match at the very end without a terminating NUL; no target showed these.
func TestPythonVersionInBinaryEdgeCases(t *testing.T) {
	assert.Equal(t, "3.14.0rc1", pythonVersionInBinary([]byte("\x003.14.0rc1\x00"), "3.14"))
	assert.Equal(t, "3.13.0a2", pythonVersionInBinary([]byte("\x003.13.0a2\x00"), "3.13"))
	assert.Equal(t, "", pythonVersionInBinary([]byte("\x003.12.not-a-version-string\x00"), "3.12"))
	assert.Equal(t, "", pythonVersionInBinary([]byte("\x003.12.1"), "3.12"))
	assert.Equal(t, "3.12.4", pythonVersionInBinary([]byte("\x003.12.x\x00\x003.12.4\x00"), "3.12"))
}

// Measured: /usr/local/include/python3.12/patchlevel.h of python:3.12-slim,
// 2026-12-15 (`python3 --version` prints Python 3.12.16).
func TestPythonPatchlevelVersion(t *testing.T) {
	h := "#define PY_RELEASE_SERIAL       0\n\n/* Version as a string */\n#define PY_VERSION              \"3.12.16\"\n/*--end constants--*/\n"
	assert.Equal(t, "3.12.16", pythonPatchlevelVersion([]byte(h)))
	assert.Equal(t, "", pythonPatchlevelVersion([]byte("#define PY_MAJOR_VERSION 3\n")))
}

func TestPythonVenvVersion(t *testing.T) {
	// Measured: pyvenv.cfg written by `python3 -m venv` on python:3.12-slim, 2026-12-15.
	assert.Equal(t, "3.12.16", pythonVenvVersion(strings.NewReader("home = /usr/local/bin\ninclude-system-site-packages = false\nversion = 3.12.16\nexecutable = /usr/local/bin/python3.12\ncommand = /usr/local/bin/python3 -m venv /app/.venv\n")))
	// Synthetic: virtualenv's and uv's version_info forms, and a file with neither key.
	assert.Equal(t, "3.11.2", pythonVenvVersion(strings.NewReader("home = /usr/bin\nversion_info = 3.11.2.final.0\n")))
	assert.Equal(t, "3.12.1", pythonVenvVersion(strings.NewReader("home = /usr/bin\nimplementation = CPython\nuv = 0.5.1\nversion_info = 3.12.1\n")))
	assert.Equal(t, "", pythonVenvVersion(strings.NewReader("home = /usr/bin\n")))
}

func TestPythonMajorMinor(t *testing.T) {
	// Synthetic: the executable name forms and a macOS framework path.
	assert.Equal(t, "3.12", pythonMajorMinor("/usr/local/bin/python3.12"))
	assert.Equal(t, "3.13", pythonMajorMinor("/usr/bin/python3.13t"))
	assert.Equal(t, "3.9", pythonMajorMinor("/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3"))
	assert.Equal(t, "", pythonMajorMinor("/usr/bin/python3"))
	assert.Equal(t, "", pythonMajorMinor("/usr/bin/python3.12-config"))
}

// Measured: python:3.12-slim, 2026-12-15. /usr/local/bin/python3 links to
// python3.12, a 67 KB launcher; the version lives in
// /usr/local/lib/libpython3.12.so.1.0. Without the headers the library must be
// read, and the launcher holds no version string.
func TestPythonInterpreterVersionSharedBuild(t *testing.T) {
	afs := pyFiles(t, map[string]string{
		"/usr/local/bin/python3.12":           "launcher",
		"/usr/local/lib/libpython3.12.so.1.0": "elf\x003.12.16\x00",
	})
	assert.Equal(t, "3.12.16", pythonInterpreterVersion(afs, "/usr/local/bin/python3.12"))
}

// Synthetic: patchlevel.h wins over a disagreeing binary, a venv's pyvenv.cfg
// wins over everything, and with no source but the name only X.Y is known.
func TestPythonInterpreterVersionOrder(t *testing.T) {
	afs := pyFiles(t, map[string]string{
		"/usr/local/bin/python3.12":                  "\x003.12.1\x00",
		"/usr/local/include/python3.12/patchlevel.h": "#define PY_VERSION \"3.12.9\"\n",
		"/app/.venv/pyvenv.cfg":                      "version = 3.12.7\n",
		"/app/.venv/bin/python3":                     "",
		"/usr/bin/python3.10":                        "no version here",
		"/opt/odd/bin/python3":                       "",
	})
	assert.Equal(t, "3.12.9", pythonInterpreterVersion(afs, "/usr/local/bin/python3.12"))
	assert.Equal(t, "3.12.7", pythonInterpreterVersion(afs, "/app/.venv/bin/python3"))
	assert.Equal(t, "3.10", pythonInterpreterVersion(afs, "/usr/bin/python3.10"))
	assert.Equal(t, "", pythonInterpreterVersion(afs, "/opt/odd/bin/python3"))
}

// Measured: debian:12 with python3, 2026-12-15: /usr/bin/python3 ->
// python3.11, and /bin is a link to usr/bin. Fails if the merged-/usr names
// are reported twice or if python3 is listed beside python3.11.
func TestPythonInstalledInterpretersDebian(t *testing.T) {
	afs := pyFiles(t, map[string]string{
		"/usr/bin/python3":           "",
		"/usr/bin/python3.11":        "",
		"/bin/python3":               "",
		"/bin/python3.11":            "",
		"/usr/bin/python3.11-config": "",
	})
	links := fakeLinks{"/bin": "usr/bin", "/usr/bin/python3": "python3.11"}
	found := pythonInstalledCandidates(afs)
	assert.Equal(t, []string{"/bin/python3.11", "/usr/bin/python3.11"}, found)

	real := map[string]string{}
	for _, p := range found {
		real[p] = pyResolve(links)(p)
	}
	assert.Equal(t, []string{"/usr/bin/python3.11"}, dedupePythonInterpreters(found, real))
	assert.Equal(t, "/usr/bin/python3.11", pythonDefaultInterpreter(afs, pyResolve(links), false))
}

// Synthetic: the python:3.12-slim layout (measured 2026-12-15) with a
// distribution python3.11 added under /usr/bin, which that image does not
// carry. /usr/local/bin comes first on the default PATH, so its python3 is
// the default.
func TestPythonDefaultInterpreterPathOrder(t *testing.T) {
	afs := pyFiles(t, map[string]string{
		"/usr/local/bin/python3":    "",
		"/usr/local/bin/python3.12": "",
		"/usr/bin/python3":          "",
		"/usr/bin/python3.11":       "",
	})
	links := fakeLinks{"/usr/local/bin/python3": "python3.12", "/usr/bin/python3": "python3.11"}
	assert.Equal(t, "/usr/local/bin/python3.12", pythonDefaultInterpreter(afs, pyResolve(links), false))
}

// Synthetic: only Python 2's `python` exists, macOS's stub with and without
// the Command Line Tools, and no Python at all.
func TestPythonDefaultInterpreterFallbacks(t *testing.T) {
	afs := pyFiles(t, map[string]string{"/usr/bin/python": "", "/usr/bin/python2.7": ""})
	assert.Equal(t, "/usr/bin/python2.7", pythonDefaultInterpreter(afs, pyResolve(fakeLinks{"/usr/bin/python": "python2.7"}), false))

	mac := pyFiles(t, map[string]string{
		"/usr/bin/python3": "stub",
		"/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3": "",
		"/Library/Developer/CommandLineTools/usr/bin/python3":                                               "",
	})
	macLinks := fakeLinks{"/Library/Developer/CommandLineTools/usr/bin/python3": "../../Library/Frameworks/Python3.framework/Versions/3.9/bin/python3"}
	assert.Equal(t, "/Library/Developer/CommandLineTools/Library/Frameworks/Python3.framework/Versions/3.9/bin/python3", pythonDefaultInterpreter(mac, pyResolve(macLinks), true))

	noCLT := pyFiles(t, map[string]string{"/usr/bin/python3": "stub"})
	assert.Equal(t, "", pythonDefaultInterpreter(noCLT, pyResolve(nil), true))

	assert.Equal(t, "", pythonDefaultInterpreter(pyFiles(t, map[string]string{"/usr/bin/perl": ""}), pyResolve(nil), false))
}

// Synthetic: venvs in two of the package search locations, one with only
// bin/python, and a directory that looks like a venv but has no pyvenv.cfg.
func TestPythonVenvInterpreters(t *testing.T) {
	afs := pyFiles(t, map[string]string{
		"/app/.venv/pyvenv.cfg":        "version = 3.12.7\n",
		"/app/.venv/bin/python3":       "",
		"/opt/tool/venv/pyvenv.cfg":    "version_info = 3.11.2.final.0\n",
		"/opt/tool/venv/bin/python":    "",
		"/srv/notavenv/bin/python3":    "",
		"/srv/notavenv/lib/python3.12": "",
	})
	assert.Equal(t, []string{"/app/.venv/bin/python3", "/opt/tool/venv/bin/python"}, pythonVenvInterpreters(afs, unixPythonPaths))
}

// Synthetic: a version string that straddles the boundary between two read
// chunks, and one that sits past the first chunk.
func TestPythonScanVersionAcrossChunks(t *testing.T) {
	for _, at := range []int{pythonScanChunk - 4, pythonScanChunk + 1000, 0} {
		data := make([]byte, 3*pythonScanChunk)
		copy(data[at:], "\x003.12.16\x00")
		assert.Equal(t, "3.12.16", pythonScanVersion(bytes.NewReader(data), "3.12"), "at %d", at)
	}
	assert.Equal(t, "", pythonScanVersion(bytes.NewReader(make([]byte, 2*pythonScanChunk)), "3.12"))
}
