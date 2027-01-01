// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package fsutil

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFindFilesMatcher(t *testing.T) {
	possibleTypes := []byte{'b', 'c', 'd', 'p', 'f', 'l', 's'}
	possibleModes := []fs.FileMode{
		fs.ModeDevice,
		fs.ModeDevice | fs.ModeCharDevice,
		fs.ModeDir,
		fs.ModeNamedPipe,
		fs.ModePerm,
		fs.ModeSymlink,
		fs.ModeSocket,
	}
	t.Run("type matching", func(t *testing.T) {
		testCases := []struct {
			typ     fs.FileMode
			matches byte
		}{
			{
				typ:     fs.ModeDir,
				matches: 'd',
			},
			{
				typ:     fs.ModePerm,
				matches: 'f',
			},
			{
				typ:     fs.ModeDevice | fs.ModeCharDevice,
				matches: 'c',
			},
			{
				typ:     fs.ModeDevice,
				matches: 'b',
			},
			{
				typ:     fs.ModeSymlink,
				matches: 'l',
			},
			{
				typ:     fs.ModeNamedPipe,
				matches: 'p',
			},
			{
				typ:     fs.ModeSocket,
				matches: 's',
			},
		}

		for _, tc := range testCases {
			excludeTypes := []string{}
			for _, b := range possibleTypes {
				if b != tc.matches {
					excludeTypes = append(excludeTypes, string(b))
				}
			}
			fs := afero.IOFS{Fs: afero.NewMemMapFs()}
			t.Run(fmt.Sprintf("%s matcher", string(tc.matches)), func(t *testing.T) {
				exclusionMatcher := createFindFilesMatcher(fs, strings.Join(excludeTypes, ","), "", nil, nil, nil)
				exactMatcher := createFindFilesMatcher(fs, string(tc.matches), "", nil, nil, nil)
				assert.True(t, exactMatcher.Match("/foo", tc.typ), "exact matcher failed to match")
				assert.False(t, exclusionMatcher.Match("/foo", tc.typ), "exclusion matcher matched")
			})
		}
	})

	t.Run("regex", func(t *testing.T) {
		t.Run("any type", func(t *testing.T) {
			fs := afero.IOFS{Fs: afero.NewMemMapFs()}
			exactMatcher := createFindFilesMatcher(fs, "", "", regexp.MustCompile("foo.*"), nil, nil)

			for _, m := range possibleModes {
				t.Run(fmt.Sprintf("mode %s", m.String()), func(t *testing.T) {
					assert.True(t, exactMatcher.Match("foobar", m))
					assert.True(t, exactMatcher.Match("foofoobar", m))
					assert.False(t, exactMatcher.Match("barfoo", m))
				})
			}
		})

		t.Run("specific type", func(t *testing.T) {
			exactMatcher := createFindFilesMatcher(afero.IOFS{Fs: afero.NewMemMapFs()}, "f", "", regexp.MustCompile("foo.*"), nil, nil)

			assert.False(t, exactMatcher.Match("foobar", fs.ModeDir))
			assert.True(t, exactMatcher.Match("foobar", fs.ModePerm))
		})
	})

	t.Run("no type or regex", func(t *testing.T) {
		testCases := []struct {
			typ     fs.FileMode
			matches byte
		}{
			{
				typ:     fs.ModeDir,
				matches: 'd',
			},
			{
				typ:     fs.ModePerm,
				matches: 'f',
			},
			{
				typ:     fs.ModeDevice | fs.ModeCharDevice,
				matches: 'c',
			},
			{
				typ:     fs.ModeDevice,
				matches: 'b',
			},
			{
				typ:     fs.ModeSymlink,
				matches: 'l',
			},
			{
				typ:     fs.ModeNamedPipe,
				matches: 'p',
			},
		}
		fs := afero.IOFS{Fs: afero.NewMemMapFs()}
		for _, tc := range testCases {
			t.Run(fmt.Sprintf("%s matcher", string(tc.matches)), func(t *testing.T) {
				exactMatcher := createFindFilesMatcher(fs, "", "", nil, nil, nil)
				assert.True(t, exactMatcher.Match("/foo", tc.typ), "matcher failed to match")
			})
		}
	})
}

func TestDepthMatcher(t *testing.T) {
	t.Run("depth 0", func(t *testing.T) {
		fs := afero.IOFS{Fs: afero.NewMemMapFs()}
		depth := 0
		depthMatcher := createFindFilesMatcher(fs, "", "root", nil, nil, &depth)
		assert.True(t, depthMatcher.DepthReached("root/foo"))
		assert.True(t, depthMatcher.DepthReached("root/foo/bar"))
	})

	t.Run("depth 1", func(t *testing.T) {
		fs := afero.IOFS{Fs: afero.NewMemMapFs()}
		depth := 1
		depthMatcher := createFindFilesMatcher(fs, "", "root/foo", nil, nil, &depth)
		assert.False(t, depthMatcher.DepthReached("root/foo"))
		assert.False(t, depthMatcher.DepthReached("root/foo/bar"))
		assert.True(t, depthMatcher.DepthReached("root/foo/bar/baz"))
	})
}

func TestFindFiles(t *testing.T) {
	fs := afero.NewMemMapFs()
	mkDir(t, fs, "root/a")
	mkDir(t, fs, "root/b")
	mkDir(t, fs, "root/c")
	mkDir(t, fs, "root/c/d")

	mkFile(t, fs, "root/file0")
	mkFile(t, fs, "root/a/file1")
	mkFile(t, fs, "root/a/file2")
	mkFile(t, fs, "root/b/file1")
	mkFile(t, fs, "root/c/file4")
	mkFile(t, fs, "root/c/d/file5")

	rootAFiles, err := FindFiles(afero.NewIOFS(fs), "root/a", nil, "f", nil, nil)
	require.NoError(t, err)
	assert.ElementsMatch(t, rootAFiles, []string{"root/a/file1", "root/a/file2"})

	rootAFilesAndDir, err := FindFiles(afero.NewIOFS(fs), "root/a", nil, "f,d", nil, nil)
	require.NoError(t, err)
	assert.ElementsMatch(t, rootAFilesAndDir, []string{"root/a", "root/a/file1", "root/a/file2"})

	rootBFiles, err := FindFiles(afero.NewIOFS(fs), "root", regexp.MustCompile("root/b.*"), "f", nil, nil)
	require.NoError(t, err)
	assert.ElementsMatch(t, rootBFiles, []string{"root/b/file1"})

	file1Files, err := FindFiles(afero.NewIOFS(fs), "root", regexp.MustCompile(".*/file1"), "f", nil, nil)
	require.NoError(t, err)
	assert.ElementsMatch(t, file1Files, []string{"root/b/file1", "root/a/file1"})

	depth := 0
	depthFiles, err := FindFiles(afero.NewIOFS(fs), "root", nil, "f", nil, &depth)
	require.NoError(t, err)
	assert.ElementsMatch(t, depthFiles, []string{"root/file0"})

	depth = 1
	depthFiles, err = FindFiles(afero.NewIOFS(fs), "root", nil, "f", nil, &depth)
	require.NoError(t, err)
	assert.ElementsMatch(t, depthFiles, []string{"root/file0", "root/a/file1", "root/a/file2", "root/b/file1", "root/c/file4"})

	depth = 2
	depthFiles, err = FindFiles(afero.NewIOFS(fs), "root", nil, "f", nil, &depth)
	require.NoError(t, err)
	assert.ElementsMatch(t, depthFiles, []string{"root/file0", "root/a/file1", "root/a/file2", "root/b/file1", "root/c/file4", "root/c/d/file5"})

	// relative roots
	depth = 0
	depthFiles, err = FindFiles(afero.NewIOFS(fs), "root/a", nil, "f", nil, &depth)
	require.NoError(t, err)
	assert.ElementsMatch(t, depthFiles, []string{"root/a/file1", "root/a/file2"})

	depth = 1
	depthFiles, err = FindFiles(afero.NewIOFS(fs), "root/c", nil, "f", nil, &depth)
	require.NoError(t, err)
	assert.ElementsMatch(t, depthFiles, []string{"root/c/file4", "root/c/d/file5"})

	depth = 0
	depthFiles, err = FindFiles(afero.NewIOFS(fs), "root/c/d", nil, "f", nil, &depth)
	require.NoError(t, err)
	assert.ElementsMatch(t, depthFiles, []string{"root/c/d/file5"})
}

// Synthetic: a local-only search passes the mount points of remote and pseudo
// filesystems as Prune; a pruned directory or file is neither reported nor
// entered, and a sibling sharing its name prefix still is.
func TestFindFilesPrune(t *testing.T) {
	fs := afero.NewMemMapFs()
	mkDir(t, fs, "/root/proc/1")
	mkDir(t, fs, "/root/procs")
	mkDir(t, fs, "/root/mnt/nfs/sub")
	mkFile(t, fs, "/root/proc/1/status")
	mkFile(t, fs, "/root/procs/keep")
	mkFile(t, fs, "/root/mnt/nfs/sub/remote")
	mkFile(t, fs, "/root/mnt/local")
	mkFile(t, fs, "/root/netns")

	found, err := FindFilesWithOptions(afero.NewIOFS(fs), "/root", nil, "", nil, nil, FindOptions{
		CrossFileSystems: true,
		Prune:            []string{"/root/proc", "/root/mnt/nfs", "/root/netns"},
	})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"/root", "/root/procs", "/root/procs/keep", "/root/mnt", "/root/mnt/local"}, found)

	// a prune of the start itself does not apply: the caller decides that
	found, err = FindFilesWithOptions(afero.NewIOFS(fs), "/root/proc", nil, "f", nil, nil, FindOptions{
		CrossFileSystems: true,
		Prune:            []string{"/root/proc"},
	})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"/root/proc/1/status"}, found)
}

func mkFile(t *testing.T, fs afero.Fs, name string) {
	t.Helper()
	f, err := fs.Create(name)
	require.NoError(t, err)
	err = f.Close()
	require.NoError(t, err)
}

func mkDir(t *testing.T, fs afero.Fs, name string) {
	t.Helper()
	err := fs.MkdirAll(name, os.ModePerm)
	require.NoError(t, err)
}

func TestFindFilesBudgets(t *testing.T) {
	f := afero.NewMemMapFs()
	mkDir(t, f, "root")
	mkFile(t, f, "root/a")
	mkFile(t, f, "root/b")
	for _, tc := range []struct {
		name    string
		options FindOptions
	}{
		{"visited", FindOptions{MaxEntries: 2}}, {"matches", FindOptions{MaxMatches: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found, err := FindFilesWithOptions(afero.NewIOFS(f), "root", nil, "file", nil, nil, tc.options)
			require.ErrorContains(t, err, "exceeds")
			require.Nil(t, found, "a partial list must never look complete")
		})
	}
	found, err := FindFilesWithOptions(afero.NewIOFS(f), "root", nil, "file", nil, nil, FindOptions{MaxEntries: 3, MaxMatches: 2})
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"root/a", "root/b"}, found)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	found, err = FindFilesWithOptions(afero.NewIOFS(f), "root", nil, "file", nil, nil, FindOptions{Context: ctx})
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, found)
}

type delayedFindFS struct{ fs.FS }

func (f delayedFindFS) ReadDir(name string) ([]fs.DirEntry, error) {
	time.Sleep(time.Second)
	return fs.ReadDir(f.FS, name)
}
func TestFindFilesDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := afero.NewMemMapFs()
		mkDir(t, f, "root")
		mkFile(t, f, "root/a")
		found, err := FindFilesWithOptions(delayedFindFS{afero.NewIOFS(f)}, "root", nil, "file", nil, nil, FindOptions{Timeout: time.Millisecond, SingleFileSystem: true})
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Nil(t, found)
	})
}

type unsupportedFindInfo struct{ fs.FileInfo }

func (unsupportedFindInfo) Sys() any { return struct{ Opaque bool }{true} }

type unsupportedFindFS struct{ fs.FS }

func (f unsupportedFindFS) Stat(name string) (fs.FileInfo, error) {
	info, err := fs.Stat(f.FS, name)
	if err != nil {
		return nil, err
	}
	return unsupportedFindInfo{info}, nil
}
func TestFindFilesRejectsUnknownMountMetadata(t *testing.T) {
	f := afero.NewMemMapFs()
	mkDir(t, f, "root")
	mkFile(t, f, "root/a")
	target := unsupportedFindFS{afero.NewIOFS(f)}
	found, err := FindFilesWithOptions(target, "root", nil, "file", nil, nil, FindOptions{})
	require.ErrorContains(t, err, "cannot enforce xdev:false")
	require.Nil(t, found)
	found, err = FindFilesWithOptions(target, "root", nil, "file", nil, nil, FindOptions{CrossFileSystems: true})
	require.NoError(t, err)
	require.Equal(t, []string{"root/a"}, found)
}

// statDeviceInfo is metadata that carries its device ID itself, the way a
// stat command run on the target reports it (shared.FileInfo).
type statDeviceInfo struct {
	fs.FileInfo
	device uint64
}

func (i statDeviceInfo) Sys() any                 { return i }
func (i statDeviceInfo) DeviceID() (uint64, bool) { return i.device, true }

type statDeviceEntry struct {
	fs.DirEntry
	info fs.FileInfo
}

func (e statDeviceEntry) Info() (fs.FileInfo, error) { return e.info, nil }

type statDeviceFS struct{ fs.FS }

func (f statDeviceFS) info(name string, info fs.FileInfo) fs.FileInfo {
	// Synthetic: a running container reports its overlay root as one device
	// and a volume mounted at root/mount as another.
	device := uint64(178)
	if name == "root/mount" || strings.HasPrefix(name, "root/mount/") {
		device = 65025
	}
	return statDeviceInfo{info, device}
}

func (f statDeviceFS) Stat(name string) (fs.FileInfo, error) {
	info, err := fs.Stat(f.FS, name)
	if err != nil {
		return nil, err
	}
	return f.info(name, info), nil
}

func (f statDeviceFS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(f.FS, name)
	for i, e := range entries {
		info, err := e.Info()
		if err != nil {
			return nil, err
		}
		entries[i] = statDeviceEntry{e, f.info(name+"/"+e.Name(), info)}
	}
	return entries, err
}

// A target reached through commands (a running container, SSH without sftp)
// has no syscall stat data, but its stat command reports the device. That is
// enough to keep a search on one filesystem.
func TestFindFilesDeviceFromStatMetadata(t *testing.T) {
	f := afero.NewMemMapFs()
	mkDir(t, f, "root/mount")
	mkFile(t, f, "root/local")
	mkFile(t, f, "root/mount/foreign")
	target := statDeviceFS{afero.NewIOFS(f)}

	found, err := FindFilesWithOptions(target, "root", nil, "file,directory", nil, nil, FindOptions{})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"root", "root/local", "root/mount"}, found)

	found, err = FindFilesWithOptions(target, "root", nil, "file,directory", nil, nil, FindOptions{CrossFileSystems: true})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"root", "root/local", "root/mount", "root/mount/foreign"}, found)
}

// statLinkInfo is what the stat command backend reports for a symlink to a
// regular file: the target's mode with the symlink bit kept.
type statLinkInfo struct{ fs.FileInfo }

func (i statLinkInfo) Mode() fs.FileMode { return i.FileInfo.Mode() | fs.ModeSymlink }

type statLinkEntry struct{ fs.DirEntry }

func (e statLinkEntry) Type() fs.FileMode { return fs.ModeSymlink }

type statLinkFS struct {
	fs.FS
	link string
}

func (f statLinkFS) Stat(name string) (fs.FileInfo, error) {
	info, err := fs.Stat(f.FS, name)
	if err != nil || name != f.link {
		return info, err
	}
	return statLinkInfo{info}, nil
}

func (f statLinkFS) ReadDir(name string) ([]fs.DirEntry, error) {
	entries, err := fs.ReadDir(f.FS, name)
	for i, e := range entries {
		if name+"/"+e.Name() == f.link {
			entries[i] = statLinkEntry{e}
		}
	}
	return entries, err
}

// type:"file" follows a symlink to a regular file also where the resolved
// mode keeps the symlink bit, as the stat command backend reports it.
func TestFindFilesFollowsSymlinkWithStatLinkBit(t *testing.T) {
	// Measured: registry.suse.com/bci/bci-micro:16.0 container, 2026-12-05.
	// /etc/products.d/baseproduct -> SLES.prod; linuxStatScript printed
	// "1.4084.81a4..." for it, a regular file with SL=1.
	f := afero.NewMemMapFs()
	mkFile(t, f, "etc/products.d/SLES.prod")
	mkFile(t, f, "etc/products.d/baseproduct")
	target := statLinkFS{afero.NewIOFS(f), "etc/products.d/baseproduct"}

	found, err := FindFilesWithOptions(target, "etc", nil, "file", nil, nil, FindOptions{CrossFileSystems: true})
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"etc/products.d/SLES.prod", "etc/products.d/baseproduct"}, found)

	found, err = FindFilesWithOptions(target, "etc", nil, "link", nil, nil, FindOptions{CrossFileSystems: true})
	require.NoError(t, err)
	assert.Equal(t, []string{"etc/products.d/baseproduct"}, found)
}

// opaqueFindFS hides the file metadata of the filesystem it wraps: every
// FileInfo it hands out has a nil Sys, as a wrapper with opaque metadata
// would. afero's MemMapFs returns a *syscall.Stat_t on Unix from v1.16, so
// the wrapper must strip it rather than rely on the filesystem underneath.
type opaqueFindFS struct{ fs.FS }

func (o opaqueFindFS) Open(name string) (fs.File, error) {
	f, err := o.FS.Open(name)
	if err != nil {
		return nil, err
	}
	return opaqueFile{f}, nil
}

type opaqueFile struct{ fs.File }

func (f opaqueFile) Stat() (fs.FileInfo, error) {
	info, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return opaqueInfo{info}, nil
}

func (f opaqueFile) ReadDir(n int) ([]fs.DirEntry, error) {
	dir, ok := f.File.(fs.ReadDirFile)
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Err: errors.New("not a directory")}
	}
	entries, err := dir.ReadDir(n)
	for i, e := range entries {
		entries[i] = opaqueEntry{e}
	}
	return entries, err
}

type opaqueEntry struct{ fs.DirEntry }

func (e opaqueEntry) Info() (fs.FileInfo, error) {
	info, err := e.DirEntry.Info()
	if err != nil {
		return nil, err
	}
	return opaqueInfo{info}, nil
}

type opaqueInfo struct{ fs.FileInfo }

func (opaqueInfo) Sys() any { return nil }

func TestFindFilesRejectsOpaqueNilStatMetadata(t *testing.T) {
	f := afero.NewMemMapFs()
	mkDir(t, f, "root")
	mkFile(t, f, "root/a")
	target := opaqueFindFS{afero.NewIOFS(f)}
	found, err := FindFilesWithOptions(target, "root", nil, "file", nil, nil, FindOptions{})
	require.ErrorContains(t, err, "cannot enforce xdev:false")
	require.Nil(t, found)
	found, err = FindFilesWithOptions(target, "root", nil, "file", nil, nil, FindOptions{SingleFileSystem: true})
	require.NoError(t, err)
	require.Equal(t, []string{"root/a"}, found)
}

type inaccessibleFindFS struct {
	fs.FS
	statError error
	readError error
}

func (f inaccessibleFindFS) Stat(name string) (fs.FileInfo, error) {
	if f.statError != nil {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: f.statError}
	}
	return fs.Stat(f.FS, name)
}

func (f inaccessibleFindFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if f.readError != nil {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: f.readError}
	}
	return fs.ReadDir(f.FS, name)
}

func TestFindFilesInaccessibleRoot(t *testing.T) {
	for _, cross := range []bool{false, true} {
		for _, phase := range []string{"stat", "read"} {
			t.Run(fmt.Sprintf("cross=%v/%s", cross, phase), func(t *testing.T) {
				f := afero.NewMemMapFs()
				mkDir(t, f, "root")
				mkFile(t, f, "root/a")
				target := inaccessibleFindFS{FS: afero.NewIOFS(f)}
				if phase == "stat" {
					target.statError = fs.ErrPermission
				} else {
					target.readError = fs.ErrPermission
				}
				found, err := FindFilesWithOptions(target, "root", nil, "file", nil, nil, FindOptions{
					CrossFileSystems: cross, SingleFileSystem: true,
				})
				require.ErrorIs(t, err, fs.ErrPermission)
				require.ErrorContains(t, err, `root "root"`)
				require.Nil(t, found, "an inaccessible root must not report a complete empty inventory")
			})
		}
	}
}

func TestFindFilesAbsentRoot(t *testing.T) {
	for _, cross := range []bool{false, true} {
		found, err := FindFilesWithOptions(afero.NewIOFS(afero.NewMemMapFs()), "absent", nil, "file", nil, nil, FindOptions{CrossFileSystems: cross})
		require.NoError(t, err)
		require.Empty(t, found)
	}
}

// Synthetic: modes set with chmod on an in-memory filesystem; no target
// showed these. MemMapFs.Chmod looks the name up without cleaning it,
// so on Windows it needs the native separators the file was stored under. Go keeps setuid, setgid and sticky outside Perm(), so a mask
// with any of them matched no file at all before UnixMode.
func TestFindFilesSpecialPermissionBits(t *testing.T) {
	fs := afero.NewMemMapFs()
	mode := map[string]os.FileMode{
		"root/bin/su":       0o755 | os.ModeSetuid,
		"root/bin/wall":     0o755 | os.ModeSetgid,
		"root/bin/both":     0o755 | os.ModeSetuid | os.ModeSetgid,
		"root/bin/ls":       0o755,
		"root/bin/everyone": 0o777,
	}
	for p, m := range mode {
		mkFile(t, fs, p)
		require.NoError(t, fs.Chmod(filepath.FromSlash(p), m))
	}
	mkDir(t, fs, "root/tmp")
	require.NoError(t, fs.Chmod(filepath.FromSlash("root/tmp"), 0o777|os.ModeSticky))

	find := func(mask uint32) []string {
		t.Helper()
		found, err := FindFiles(afero.NewIOFS(fs), "root", nil, "", &mask, nil)
		require.NoError(t, err)
		return found
	}
	assert.ElementsMatch(t, []string{"root/bin/su", "root/bin/both"}, find(0o4000))
	assert.ElementsMatch(t, []string{"root/bin/wall", "root/bin/both"}, find(0o2000))
	assert.ElementsMatch(t, []string{"root/tmp"}, find(0o1000))
	assert.ElementsMatch(t, []string{"root/bin/both"}, find(0o6000))
	assert.ElementsMatch(t, []string{"root/bin/su", "root/bin/both"}, find(0o4755))
	assert.ElementsMatch(t, []string{"root/tmp"}, find(0o1777))
	// the plain bits still work, and a 0755 file has no setuid
	assert.ElementsMatch(t, []string{"root/bin/everyone", "root/tmp"}, find(0o0002))
	assert.NotContains(t, find(0o4000), "root/bin/ls")
}

func TestUnixMode(t *testing.T) {
	// Synthetic: each special bit maps to its Unix value; no target showed this.
	assert.Equal(t, uint32(0o755), UnixMode(0o755))
	assert.Equal(t, uint32(0o4755), UnixMode(0o755|os.ModeSetuid))
	assert.Equal(t, uint32(0o2755), UnixMode(0o755|os.ModeSetgid))
	assert.Equal(t, uint32(0o1777), UnixMode(0o777|os.ModeSticky|os.ModeDir))
	assert.Equal(t, uint32(0o7000), UnixMode(os.ModeSetuid|os.ModeSetgid|os.ModeSticky))
}
