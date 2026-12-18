// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package filesfind

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requireGNUFind skips unless the local find understands -xtype and -prune
// like GNU find (GNU findutils, or bfs as on macOS runners).
func requireGNUFind(t *testing.T) {
	t.Helper()
	out, err := exec.Command("find", "--version").CombinedOutput()
	if err != nil || (!strings.Contains(string(out), "GNU findutils") && !strings.Contains(string(out), "bfs")) {
		t.Skip("needs GNU-compatible find")
	}
}

func writeSuid(t *testing.T, p string) {
	t.Helper()
	require.NoError(t, os.WriteFile(p, nil, 0o755))
	require.NoError(t, os.Chmod(p, 0o755|os.ModeSetuid))
}

// runFind reads the command's stdout, as files.find does. GNU find exits 1
// after reporting a symlink loop on stderr, with the right output.
func runFind(t *testing.T, cmd string) []string {
	t.Helper()
	out, err := exec.Command("sh", "-c", cmd).Output()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		require.NoError(t, err, cmd)
	}
	lines := strings.Fields(string(out))
	sort.Strings(lines)
	return lines
}

// On a usr-merged host /bin, /sbin and /lib are symlinks into /usr. The prune
// that keeps the walk out of symlinked directories (#11005) also pruned the
// start path when it was such a link, so files.find(from: "/bin") found
// nothing, and every suid check that starts there passed on an empty list.
func TestBuildFilesFindCmd_SymlinkStartIsWalked(t *testing.T) {
	requireGNUFind(t)

	root := t.TempDir()
	usrBin := filepath.Join(root, "usr", "bin")
	require.NoError(t, os.MkdirAll(filepath.Join(usrBin, "sub"), 0o755))
	writeSuid(t, filepath.Join(usrBin, "su"))
	require.NoError(t, os.WriteFile(filepath.Join(usrBin, "ls"), nil, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(usrBin, "sub", "f"), nil, 0o644))
	// a usr-merge style start path
	require.NoError(t, os.Symlink("usr/bin", filepath.Join(root, "bin")))
	// a symlinked directory below the start must still not be walked into
	require.NoError(t, os.MkdirAll(filepath.Join(root, "elsewhere"), 0o755))
	writeSuid(t, filepath.Join(root, "elsewhere", "hidden"))
	require.NoError(t, os.Symlink("../../elsewhere", filepath.Join(usrBin, "linkdir")))
	// glob characters in the start path must not break the start-path match
	weird := filepath.Join(root, "we*rd[1]")
	require.NoError(t, os.Symlink("usr/bin", weird))

	bin := filepath.Join(root, "bin")
	suid := runFind(t, BuildFilesFindCmd(bin, false, "file", "", 0o4000, "", nil, FindFlavor{GNU: true}, nil))
	assert.Equal(t, []string{filepath.Join(bin, "su")}, suid)

	all := runFind(t, BuildFilesFindCmd(bin, false, "", "", 0o777, "", nil, FindFlavor{GNU: true}, nil))
	assert.Equal(t, []string{
		bin,
		filepath.Join(bin, "linkdir"),
		filepath.Join(bin, "ls"),
		filepath.Join(bin, "su"),
		filepath.Join(bin, "sub"),
		filepath.Join(bin, "sub", "f"),
	}, all)

	weirdSuid := runFind(t, BuildFilesFindCmd(weird, false, "file", "", 0o4000, "", nil, FindFlavor{GNU: true}, nil))
	assert.Equal(t, []string{filepath.Join(weird, "su")}, weirdSuid)

	// a start path that is a real directory is unchanged
	real := runFind(t, BuildFilesFindCmd(usrBin, false, "file", "", 0o4000, "", nil, FindFlavor{GNU: true}, nil))
	assert.Equal(t, []string{filepath.Join(usrBin, "su")}, real)
}

// A search stays below from: a symlink is tested by its target and listed,
// but never walked into. Both command flavors must give the same answer.
//
// Measured: the tree mirrors the files.find fixture on Alpine 3.25
// (/srv/g05files/find, 2026-12-05): with BusyBox find, name "*.conf" returned
// the files of /etc through a/etc-link, and a link to ../.. returned the whole
// root filesystem. GNU find returned the 11 entries of the tree.
// Measured: alpine:3.25 with ca-certificates (2026-12-05): BusyBox find
// listed every certificate twice, once through /etc/ssl1.1/certs, a link to
// /etc/ssl/certs; the ssl and ssl1.1 directories below are that layout.
// Synthetic: the suid files, the link inside the linked directory (K15: GNU
// find with type "link" walked into a/etc-link) and the loop link up.
func TestBuildFilesFindCmd_NeverLeavesFrom(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "etc")
	require.NoError(t, os.MkdirAll(outside, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "doas.conf"), nil, 0o644))
	require.NoError(t, os.Symlink("doas.conf", filepath.Join(outside, "inner-link")))
	writeSuid(t, filepath.Join(outside, "hidden-suid"))

	from := filepath.Join(root, "find")
	require.NoError(t, os.MkdirAll(filepath.Join(from, "a", "b", "c"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(from, "one.conf"), nil, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(from, "two.conf"), nil, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(from, "a", "three.conf"), nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(from, "a", "b", "four.txt"), nil, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(from, "a", "b", "c", "five.conf"), nil, 0o644))
	require.NoError(t, os.Symlink(outside, filepath.Join(from, "a", "etc-link")))
	require.NoError(t, os.Symlink("../one.conf", filepath.Join(from, "a", "link.conf")))
	require.NoError(t, os.Symlink("../..", filepath.Join(from, "a", "b", "up")))
	writeSuid(t, filepath.Join(from, "a", "b", "suid"))
	require.NoError(t, os.Symlink("b/suid", filepath.Join(from, "a", "suid-link")))
	require.NoError(t, os.MkdirAll(filepath.Join(from, "ssl", "certs"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(from, "ssl", "certs", "ca.pem"), nil, 0o644))
	require.NoError(t, os.MkdirAll(filepath.Join(from, "ssl1.1"), 0o755))
	require.NoError(t, os.Symlink("../ssl/certs", filepath.Join(from, "ssl1.1", "certs")))

	p := func(rel ...string) string { return filepath.Join(append([]string{from}, rel...)...) }

	tests := []struct {
		name     string
		fileType string
		perm     int64
		search   string
		want     []string
	}{
		{
			name: "all",
			perm: 0o777,
			want: []string{
				from, p("a"), p("a", "b"), p("a", "b", "c"), p("a", "b", "c", "five.conf"),
				p("a", "b", "four.txt"), p("a", "b", "suid"), p("a", "b", "up"), p("a", "etc-link"),
				p("a", "link.conf"), p("a", "suid-link"), p("a", "three.conf"), p("one.conf"),
				p("ssl"), p("ssl", "certs"), p("ssl", "certs", "ca.pem"), p("ssl1.1"), p("ssl1.1", "certs"), p("two.conf"),
			},
		},
		{
			name:   "name",
			perm:   0o777,
			search: "*.conf",
			want: []string{
				p("a", "b", "c", "five.conf"), p("a", "link.conf"), p("a", "three.conf"), p("one.conf"), p("two.conf"),
			},
		},
		{
			// a link to a file is a file
			name:     "files",
			fileType: "file",
			perm:     0o777,
			want: []string{
				p("a", "b", "c", "five.conf"), p("a", "b", "four.txt"), p("a", "b", "suid"),
				p("a", "link.conf"), p("a", "suid-link"), p("a", "three.conf"), p("one.conf"),
				p("ssl", "certs", "ca.pem"), p("two.conf"),
			},
		},
		{
			// each certificate once, not again through ssl1.1/certs
			name:   "no duplicates",
			perm:   0o777,
			search: "*.pem",
			want:   []string{p("ssl", "certs", "ca.pem")},
		},
		{
			// a link to a directory is a directory
			name:     "directories",
			fileType: "directory",
			perm:     0o777,
			want: []string{
				from, p("a"), p("a", "b"), p("a", "b", "c"), p("a", "b", "up"), p("a", "etc-link"),
				p("ssl"), p("ssl", "certs"), p("ssl1.1"), p("ssl1.1", "certs"),
			},
		},
		{
			name:     "links",
			fileType: "link",
			perm:     0o777,
			want:     []string{p("a", "b", "up"), p("a", "etc-link"), p("a", "link.conf"), p("a", "suid-link"), p("ssl1.1", "certs")},
		},
		{
			// the permission is tested on the link's target
			name:     "suid",
			fileType: "file",
			perm:     0o4000,
			want:     []string{p("a", "b", "suid"), p("a", "suid-link")},
		},
		{
			name: "suid of any type",
			perm: 0o4000,
			want: []string{p("a", "b", "suid"), p("a", "suid-link")},
		},
	}

	flavors := []struct {
		name   string
		flavor FindFlavor
	}{
		// the POSIX command runs on any find: BSD, BusyBox, GNU
		{"posix", FindFlavor{}},
		{"gnu", FindFlavor{GNU: true}},
	}
	for _, f := range flavors {
		for _, tt := range tests {
			t.Run(f.name+"/"+tt.name, func(t *testing.T) {
				if f.flavor.GNU {
					requireGNUFind(t)
				}
				want := tt.want
				if f.flavor.GNU {
					// GNU find reports a link to an ancestor as a file system
					// loop on stderr and leaves it out. Neither walk goes
					// through it.
					want = slices.DeleteFunc(slices.Clone(want), func(s string) bool { return s == p("a", "b", "up") })
				}
				got := runFind(t, BuildFilesFindCmd(from, false, tt.fileType, "", tt.perm, tt.search, nil, f.flavor, nil))
				assert.Equal(t, want, got)
			})
		}
	}
}

// The pruned paths of a localOnly search are neither reported nor walked,
// whichever find runs the command, while everything beside them still is.
func TestBuildFilesFindCmd_Prune(t *testing.T) {
	// Synthetic: directories stand in for the mount points; find's -path
	// prune does not look at the filesystem type.
	root := t.TempDir()
	p := func(elem ...string) string { return filepath.Join(append([]string{root}, elem...)...) }
	for _, d := range []string{"keep", "remote", "proc", "a*b", "proc2"} {
		require.NoError(t, os.MkdirAll(p(d), 0o755))
		writeSuid(t, p(d, "suid"))
	}
	// a file mount point, as an nsfs mount is
	writeSuid(t, p("netns"))
	// a link to a pruned directory is reported by its own path, not walked
	require.NoError(t, os.Symlink("remote", p("remote-link")))

	prune := []string{p("a*b"), p("netns"), p("proc"), p("remote")}
	for _, f := range []struct {
		name   string
		flavor FindFlavor
	}{
		{"posix", FindFlavor{}},
		{"gnu", FindFlavor{GNU: true}},
	} {
		t.Run(f.name, func(t *testing.T) {
			if f.flavor.GNU {
				requireGNUFind(t)
			}
			all := runFind(t, BuildFilesFindCmd(root, true, "", "", 0o777, "", nil, f.flavor, prune))
			want := []string{root, p("keep"), p("keep", "suid"), p("proc2"), p("proc2", "suid"), p("remote-link")}
			sort.Strings(want)
			assert.Equal(t, want, all)

			suid := runFind(t, BuildFilesFindCmd(root, true, "file", "", 0o4000, "", nil, f.flavor, prune))
			assert.Equal(t, []string{p("keep", "suid"), p("proc2", "suid")}, suid)
		})
	}
}

func TestBuildFilesFindCmd_BrokenLink(t *testing.T) {
	// Synthetic: a dangling link, a link to a file, a link to a directory and
	// a link to another dangling link, created in a temporary directory.
	root := t.TempDir()
	p := func(elem ...string) string { return filepath.Join(append([]string{root}, elem...)...) }
	require.NoError(t, os.MkdirAll(p("dir"), 0o755))
	require.NoError(t, os.WriteFile(p("dir", "f"), nil, 0o644))
	require.NoError(t, os.Symlink("dir/f", p("ok-file")))
	require.NoError(t, os.Symlink("dir", p("ok-dir")))
	require.NoError(t, os.Symlink("missing", p("dangling")))
	require.NoError(t, os.Symlink("dangling", p("dir", "chain")))

	for _, f := range []struct {
		name   string
		flavor FindFlavor
	}{
		{"posix", FindFlavor{}},
		{"gnu", FindFlavor{GNU: true}},
	} {
		t.Run(f.name, func(t *testing.T) {
			if f.flavor.GNU {
				requireGNUFind(t)
			}
			broken := runFind(t, BuildFilesFindCmd(root, false, TypeBrokenLink, "", 0o777, "", nil, f.flavor, nil))
			assert.Equal(t, []string{p("dangling"), p("dir", "chain")}, broken)

			// every link, broken or not, is still a link
			links := runFind(t, BuildFilesFindCmd(root, false, "link", "", 0o777, "", nil, f.flavor, nil))
			assert.Equal(t, []string{p("dangling"), p("dir", "chain"), p("ok-dir"), p("ok-file")}, links)
		})
	}
}

// Unowned files need root to create, so this tests the BusyBox form of
// noUser and noGroup, which excludes the known IDs with -user and -group:
// the files of the current user are unowned only when its IDs are unknown.
func TestBuildFilesFindCmd_ExcludeKnownIDs(t *testing.T) {
	// Synthetic: files of the current user in a temporary directory.
	root := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(root, "f"), nil, 0o644))
	require.NoError(t, os.Symlink("f", filepath.Join(root, "link")))
	uid, gid := int64(os.Getuid()), int64(os.Getgid())
	other := uid + 4242

	flavor := FindFlavor{NoOwnerTests: true}
	find := func(tests FileTests) []string {
		return runFind(t, BuildFilesFindCmdWithTests(root, false, "file", "", 0o777, "", nil, flavor, nil, tests))
	}
	all := []string{filepath.Join(root, "f"), filepath.Join(root, "link")}

	assert.Empty(t, find(FileTests{NoUser: true, KnownUIDs: []int64{other, uid}}))
	assert.Equal(t, all, find(FileTests{NoUser: true, KnownUIDs: []int64{other}}))
	assert.Empty(t, find(FileTests{NoGroup: true, KnownGIDs: []int64{gid}}))
	assert.Equal(t, all, find(FileTests{NoGroup: true, KnownGIDs: []int64{gid + 4242}}))
}
