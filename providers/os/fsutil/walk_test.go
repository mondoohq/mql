// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package fsutil

import (
	"os"
	"path"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// windowsFs stands in for a Windows target's file system on any test runner:
// it accepts \ and / alike, as the WinRM file system and the local Windows
// file system both do, and counts how often each directory is opened, since
// over WinRM every open is a round trip.
type windowsFs struct {
	afero.Fs
	opens map[string]int
	// links are reported as junctions in directory listings
	links map[string]bool
}

func newWindowsFs() *windowsFs {
	return &windowsFs{Fs: afero.NewMemMapFs(), opens: map[string]int{}, links: map[string]bool{}}
}

type linkInfo struct{ os.FileInfo }

func (l linkInfo) Mode() os.FileMode { return l.FileInfo.Mode() | os.ModeSymlink }

type listingFile struct {
	afero.File
	w   *windowsFs
	dir string
}

func (f listingFile) Readdir(n int) ([]os.FileInfo, error) {
	entries, err := f.File.Readdir(n)
	for i, e := range entries {
		if f.w.links[path.Join(f.dir, e.Name())] {
			entries[i] = linkInfo{e}
		}
	}
	return entries, err
}

// key maps C:\Python39 and C:/Python39 onto /C:/Python39 in the backing fs.
// A drive-relative C:Python39 maps elsewhere, so it is not found.
func (w *windowsFs) key(name string) string {
	name = strings.ReplaceAll(name, `\`, "/")
	if hasVolumeName(name) && strings.HasPrefix(name[2:], "/") {
		return path.Clean("/" + name)
	}
	return path.Clean("/drive-relative/" + name)
}

func (w *windowsFs) Open(name string) (afero.File, error) {
	w.opens[w.key(name)]++
	f, err := w.Fs.Open(w.key(name))
	if err != nil {
		return nil, err
	}
	return listingFile{File: f, w: w, dir: w.key(name)}, nil
}

func (w *windowsFs) Stat(name string) (os.FileInfo, error) { return w.Fs.Stat(w.key(name)) }

func (w *windowsFs) mkdir(t *testing.T, name string) {
	t.Helper()
	require.NoError(t, w.Fs.MkdirAll(w.key(name), 0o755))
}

func (w *windowsFs) touch(t *testing.T, name string) {
	t.Helper()
	require.NoError(t, afero.WriteFile(w.Fs, w.key(name), nil, 0o644))
}

// Synthetic: the layout of the python.org installer's all-users default
// (C:\Python39), which the 2026-12-05 audit planted on Windows Server 2019 and
// default discovery did not find. afero.Glob cut C:\ down to the
// drive-relative C: for a wildcard in the first element.
func TestGlob_WindowsDriveRoot(t *testing.T) {
	fs := newWindowsFs()
	fs.mkdir(t, `C:\Python39\Lib\site-packages`)
	fs.mkdir(t, `C:\Program Files\Python312\Lib\site-packages`)
	fs.mkdir(t, `C:\Windows`)

	m, err := Glob(fs, `C:\Python*\Lib`)
	require.NoError(t, err)
	assert.Equal(t, []string{`C:\Python39\Lib`}, m)

	m, err = Glob(fs, `C:\*`)
	require.NoError(t, err)
	assert.Equal(t, []string{`C:\Program Files`, `C:\Python39`, `C:\Windows`}, m)

	// forward slashes are the same path on Windows
	m, err = Glob(fs, `C:/Program Files/Python*/Lib`)
	require.NoError(t, err)
	assert.Equal(t, []string{`C:\Program Files\Python312\Lib`}, m)
}

// Synthetic: Windows names compare case-insensitively.
func TestGlob_WindowsCaseInsensitive(t *testing.T) {
	fs := newWindowsFs()
	fs.mkdir(t, `C:\python311\Lib`)

	m, err := Glob(fs, `C:\Python*\Lib`)
	require.NoError(t, err)
	assert.Equal(t, []string{`C:\python311\Lib`}, m)
}

// Synthetic: patterns that share a prefix list it once. Over WinRM every
// listing is a round trip, and the Windows python patterns all start at
// C:\Users\*.
func TestWalkGlob_SharesListings(t *testing.T) {
	fs := newWindowsFs()
	fs.mkdir(t, `C:\Users\alice\.venv\Lib`)
	fs.mkdir(t, `C:\Users\bob\AppData\Local\Programs\Python\Python313\Lib`)
	fs.touch(t, `C:\Users\bob\NTUSER.DAT`)

	found := []string{}
	err := WalkGlob(fs, []string{
		`C:\Users\*\AppData\Local\Programs\Python\Python*\Lib`,
		`C:\Users\*\.venv\Lib`,
		`C:\Users\*\*\.venv\Lib`,
	}, func(_ afero.Fs, p string) error {
		found = append(found, p)
		return nil
	})
	require.NoError(t, err)
	assert.Equal(t, []string{
		`C:\Users\bob\AppData\Local\Programs\Python\Python313\Lib`,
		`C:\Users\alice\.venv\Lib`,
	}, found)
	assert.Equal(t, 1, fs.opens["/C:/Users"], "C:\\Users listed once for all three patterns")
	assert.Equal(t, 1, fs.opens["/C:/Users/bob"])
	// a file can't hold the elements after it, so NTUSER.DAT is never opened
	assert.Zero(t, fs.opens["/C:/Users/bob/NTUSER.DAT"])
}

// Measured: C:\Users and a profile on Windows Server 2019 (en-US), 2026-12-05.
// All Users, Default User and a profile's Application Data are junctions;
// Default User points at Default, which is searched under its own name. Over
// WinRM, following them cost about 45 of the 189 round trips of a python
// search.
func TestGlob_WindowsSkipsJunctionsMidPattern(t *testing.T) {
	fs := newWindowsFs()
	fs.mkdir(t, `C:\Users\Default\Documents`)
	fs.mkdir(t, `C:\Users\Default User\.venv\Lib`)
	fs.links["/C:/Users/Default User"] = true
	fs.mkdir(t, `C:\Users\Administrator\Application Data\.venv\Lib`)
	fs.links["/C:/Users/Administrator/Application Data"] = true
	fs.mkdir(t, `C:\Users\Administrator\proj\.venv\Lib`)

	m, err := Glob(fs, `C:\Users\*\*\.venv\Lib`)
	require.NoError(t, err)
	assert.Equal(t, []string{`C:\Users\Administrator\proj\.venv\Lib`}, m)
	assert.Zero(t, fs.opens["/C:/Users/Default User"])

	// a junction as the last element is still a match
	m, err = Glob(fs, `C:\Users\*`)
	require.NoError(t, err)
	assert.Contains(t, m, `C:\Users\Default User`)
}

// Synthetic: Unix patterns keep afero.Glob's semantics, which the python and
// npm search paths depend on.
func TestGlob_Unix(t *testing.T) {
	fs := afero.NewMemMapFs()
	require.NoError(t, fs.MkdirAll("/app/.venv/lib/python3.13", 0o755))
	require.NoError(t, fs.MkdirAll("/opt/weird/lib", 0o755))
	require.NoError(t, afero.WriteFile(fs, "/opt/weird/lib/python3.12", nil, 0o644))
	require.NoError(t, afero.WriteFile(fs, "/opt/file", nil, 0o644))

	// "*" matches a leading dot
	m, err := Glob(fs, "/app/*/lib/python*")
	require.NoError(t, err)
	assert.Equal(t, []string{"/app/.venv/lib/python3.13"}, m)

	// a file matches as the last element
	m, err = Glob(fs, "/opt/*/lib/python*")
	require.NoError(t, err)
	assert.Equal(t, []string{"/opt/weird/lib/python3.12"}, m)

	// a pattern without wildcards is returned only if it exists
	m, err = Glob(fs, "/app/.venv/lib")
	require.NoError(t, err)
	assert.Equal(t, []string{"/app/.venv/lib"}, m)
	m, err = Glob(fs, "/app/missing")
	require.NoError(t, err)
	assert.Nil(t, m)

	// a missing directory has no matches
	m, err = Glob(fs, "/nonexistent/*/lib")
	require.NoError(t, err)
	assert.Nil(t, m)

	_, err = Glob(fs, "/opt/[")
	assert.Error(t, err)
}
