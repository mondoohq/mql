// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package filesfind

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/mount"
)

func TestUnixFilesCmdGeneration(t *testing.T) {
	tests := []struct {
		From        string
		Xdev        bool
		FileType    string
		Regex       string
		Permission  int64
		Search      string
		Depth       *int64
		HasGNUFind  bool
		NoMaxDepth  bool
		Prune       []string
		ExpectedCmd string
	}{
		{
			From:     "/Users/john/.aws",
			FileType: "file",
			ExpectedCmd: "find -H '/Users/john/.aws' -xdev ! -type l -type f -perm -0 -print; " +
				"find -H '/Users/john/.aws' -xdev -type l -exec sh -c 'find -L \"$@\" -prune -type f -perm -0 -print' sh {} +",
		},
		{
			// files.find passes the one-letter type; firefox and chrome use
			// it directly, and it used to add no -type at all
			From:     "/Users/john/.aws",
			FileType: "f",
			ExpectedCmd: "find -H '/Users/john/.aws' -xdev ! -type l -type f -perm -0 -print; " +
				"find -H '/Users/john/.aws' -xdev -type l -exec sh -c 'find -L \"$@\" -prune -type f -perm -0 -print' sh {} +",
		},
		{
			// -maxdepth must be decimal: depth 12 stays 12, not octal 14.
			From:     "/etc",
			FileType: "file",
			Depth:    new(int64(12)),
			ExpectedCmd: "find -H '/etc' -xdev -maxdepth 12 ! -type l -type f -perm -0 -print; " +
				"find -H '/etc' -xdev -maxdepth 12 -type l -exec sh -c 'find -L \"$@\" -prune -type f -perm -0 -print' sh {} +",
		},
		{
			// -name is single-quoted so glob characters reach find instead of being expanded by the shell.
			From:     "/etc",
			FileType: "file",
			Search:   "*.conf",
			ExpectedCmd: "find -H '/etc' -xdev -name '*.conf' ! -type l -type f -perm -0 -print; " +
				"find -H '/etc' -xdev -name '*.conf' -type l -exec sh -c 'find -L \"$@\" -prune -type f -perm -0 -print' sh {} +",
		},
		{
			// dotfile glob plus depth: the leading-dot pattern must reach find intact alongside -maxdepth.
			From:     "/home/user",
			FileType: "file",
			Search:   ".*",
			Depth:    new(int64(1)),
			ExpectedCmd: "find -H '/home/user' -xdev -name '.*' -maxdepth 1 ! -type l -type f -perm -0 -print; " +
				"find -H '/home/user' -xdev -name '.*' -maxdepth 1 -type l -exec sh -c 'find -L \"$@\" -prune -type f -perm -0 -print' sh {} +",
		},
		{
			// single quotes prevent shell variable/command expansion of the name pattern.
			From:     "/etc",
			FileType: "file",
			Search:   "$HOME*",
			ExpectedCmd: "find -H '/etc' -xdev -name '$HOME*' ! -type l -type f -perm -0 -print; " +
				"find -H '/etc' -xdev -name '$HOME*' -type l -exec sh -c 'find -L \"$@\" -prune -type f -perm -0 -print' sh {} +",
		},
		{
			// an embedded single quote is escaped with the '\'' idiom.
			From:     "/etc",
			FileType: "file",
			Search:   "a'b",
			ExpectedCmd: "find -H '/etc' -xdev -name 'a'\\''b' ! -type l -type f -perm -0 -print; " +
				"find -H '/etc' -xdev -name 'a'\\''b' -type l -exec sh -c 'find -L \"$@\" -prune -type f -perm -0 -print' sh {} +",
		},
		{
			// regex is single-quoted as well (previously an unaddressed TODO).
			From:     "/etc",
			FileType: "file",
			Regex:    ".*\\.conf$",
			ExpectedCmd: "find -H '/etc' -xdev -regex '.*\\.conf$' ! -type l -type f -perm -0 -print; " +
				"find -H '/etc' -xdev -regex '.*\\.conf$' -type l -exec sh -c 'find -L \"$@\" -prune -type f -perm -0 -print' sh {} +",
		},
		{
			// a symlink to a world-writable directory is tested by its target
			From:       "/",
			FileType:   "directory",
			Permission: 0o002,
			ExpectedCmd: "find -H '/' -xdev ! -type l -type d -perm -2 -print; " +
				"find -H '/' -xdev -type l -exec sh -c 'find -L \"$@\" -prune -type d -perm -2 -print' sh {} +",
		},
		{
			// BSD/macOS: -H follows only command-line symlinks so -type l
			// still works, unlike -L which resolves all links.
			From:        "/home/user",
			FileType:    "link",
			HasGNUFind:  false,
			ExpectedCmd: "find -H '/home/user' -xdev -type l -perm -0 -print",
		},
		{
			// GNU/Linux: under -L, -xtype l finds the links, and the prune
			// keeps the walk out of the directories they point to.
			From:        "/home/user",
			FileType:    "link",
			HasGNUFind:  true,
			ExpectedCmd: "find -L '/home/user' -xdev \\( -path '/home/user' -o -xtype l -prune -o -true \\) -xtype l -perm -0 -print",
		},
		{
			// GNU find resolves symlinks with -L so authselect's symlinked
			// /etc/pam.d/system-auth is a "file" (mql#8467), and prunes on
			// -xtype l so it never walks into a symlinked directory.
			From:        "/etc/pam.d",
			FileType:    "file",
			HasGNUFind:  true,
			ExpectedCmd: "find -L '/etc/pam.d' -xdev \\( -path '/etc/pam.d' -o -xtype l -prune -o -true \\) -type f -perm -0 -print",
		},
		{
			// -perm tests the target under -L. Without it, every symlinked
			// directory (/bin, /lib on merged-usr) matched -perm -2, because a
			// symlink's own mode is 0777.
			From:        "/",
			FileType:    "directory",
			Permission:  0o002,
			HasGNUFind:  true,
			ExpectedCmd: "find -L '/' -xdev \\( -path '/' -o -xtype l -prune -o -true \\) -type d -perm -2 -print",
		},
		{
			From:        "/etc",
			HasGNUFind:  true,
			Search:      "*.conf",
			Depth:       new(int64(1)),
			ExpectedCmd: "find -L '/etc' -xdev \\( -path '/etc' -o -xtype l -prune -o -true \\) -perm -0 -name '*.conf' -maxdepth 1 -print",
		},
		{
			// AIX find has no -maxdepth ("find: bad option -maxdepth") and
			// printed nothing; pruning below the depth is POSIX.
			From:        "/etc",
			Search:      "passwd",
			Depth:       new(int64(1)),
			NoMaxDepth:  true,
			ExpectedCmd: "find -H '/etc' -xdev -path '/etc/?*/?*' -prune -o -name 'passwd' -perm -0 -print",
		},
		{
			From:       "/",
			FileType:   "directory",
			Depth:      new(int64(0)),
			NoMaxDepth: true,
			ExpectedCmd: "find -H '/' -xdev -path '/?*' -prune -o ! -type l -type d -perm -0 -print; " +
				"find -H '/' -xdev -path '/?*' -prune -o -type l -exec sh -c 'find -L \"$@\" -prune -type d -perm -0 -print' sh {} +",
		},
		{
			// glob characters in the start path match themselves
			From:        "/opt/a*b/",
			Depth:       new(int64(2)),
			NoMaxDepth:  true,
			ExpectedCmd: "find -H '/opt/a*b/' -xdev -path '/opt/a\\*b/?*/?*/?*' -prune -o -perm -0 -print",
		},
		{
			// localOnly: mount points are pruned before every test, glob
			// characters and quotes in them match themselves
			From:       "/",
			Xdev:       true,
			FileType:   "file",
			Permission: 0o4000,
			HasGNUFind: true,
			Prune:      []string{"/mnt/a*b", "/mnt/it's", "/proc"},
			ExpectedCmd: "find -L '/' \\( -path '/' -o -xtype l -prune -o -true \\)" +
				" \\( -path '/mnt/a\\*b' -o -path '/mnt/it'\\''s' -o -path '/proc' \\) -prune -o -type f -perm -4000 -print",
		},
		{
			// the POSIX command prunes in both walks; the depth prune follows
			From:       "/",
			Xdev:       true,
			FileType:   "file",
			Permission: 0o4000,
			Depth:      new(int64(3)),
			NoMaxDepth: true,
			Prune:      []string{"/proc"},
			ExpectedCmd: "find -H '/' \\( -path '/proc' \\) -prune -o -path '/?*/?*/?*/?*' -prune -o ! -type l -type f -perm -4000 -print; " +
				"find -H '/' \\( -path '/proc' \\) -prune -o -path '/?*/?*/?*/?*' -prune -o -type l -exec sh -c 'find -L \"$@\" -prune -type f -perm -4000 -print' sh {} +",
		},
		{
			// with xdev false the prune still applies on the start filesystem
			From:        "/srv",
			Prune:       []string{"/srv/share"},
			ExpectedCmd: "find -H '/srv' -xdev \\( -path '/srv/share' \\) -prune -o -perm -0 -print",
		},
		{
			// Synthetic: a start path from the mount table (localOnly walks
			// local mounts below pruned ones) can carry a disk label chosen
			// by whoever made the disk; command substitution stays literal
			From:        "/media/u/$(touch x)",
			HasGNUFind:  true,
			ExpectedCmd: "find -L '/media/u/$(touch x)' -xdev \\( -path '/media/u/$(touch x)' -o -xtype l -prune -o -true \\) -perm -0 -print",
		},
		{
			// Synthetic: a single quote, a backtick and a space in the start path
			From:        "/media/u/it's `id` x",
			ExpectedCmd: "find -H '/media/u/it'\\''s `id` x' -xdev -perm -0 -print",
		},
		{
			// Synthetic: a relative start with a leading dash is not an option
			From:        "-delete",
			ExpectedCmd: "find -H './-delete' -xdev -perm -0 -print",
		},
	}

	for _, tt := range tests {
		cmd := BuildFilesFindCmd(tt.From, tt.Xdev, tt.FileType, tt.Regex, tt.Permission, tt.Search, tt.Depth, FindFlavor{GNU: tt.HasGNUFind, NoMaxDepth: tt.NoMaxDepth}, tt.Prune)
		assert.Equal(t, tt.ExpectedCmd, cmd)
	}
}

func TestUnixFilesCmdGenerationFileTests(t *testing.T) {
	tests := []struct {
		name        string
		fileType    string
		flavor      FindFlavor
		tests       FileTests
		expectedCmd string
	}{
		{
			// Synthetic: GNU find tests owner and group itself
			name:        "gnu noUser noGroup",
			flavor:      FindFlavor{GNU: true},
			tests:       FileTests{NoUser: true, NoGroup: true},
			expectedCmd: "find -L '/' -xdev \\( -path '/' -o -xtype l -prune -o -true \\) -nouser -nogroup -print",
		},
		{
			// Synthetic: under -L, only a link that cannot be followed is type l
			name:        "gnu brokenLink",
			fileType:    TypeBrokenLink,
			flavor:      FindFlavor{GNU: true},
			expectedCmd: "find -L '/' -xdev \\( -path '/' -o -xtype l -prune -o -true \\) -type l -print",
		},
		{
			// Synthetic: a link is tested by its target, in the second walk
			name:  "posix noUser",
			tests: FileTests{NoUser: true},
			expectedCmd: "find -H '/' -xdev ! -type l -nouser -print; " +
				"find -H '/' -xdev -type l -exec sh -c 'find -L \"$@\" -prune -nouser -print' sh {} +",
		},
		{
			// Synthetic: Solaris find has -xattr
			name:     "posix xattr file",
			fileType: "file",
			flavor:   FindFlavor{NoMaxDepth: true},
			tests:    FileTests{Xattr: true},
			expectedCmd: "find -H '/' -xdev ! -type l -type f -xattr -print; " +
				"find -H '/' -xdev -type l -exec sh -c 'find -L \"$@\" -prune -type f -xattr -print' sh {} +",
		},
		{
			// Synthetic: only links reach the -L test that finds the broken ones
			name:        "posix brokenLink",
			fileType:    TypeBrokenLink,
			expectedCmd: "find -H '/' -xdev -type l -exec sh -c 'find -L \"$@\" -prune -type l -print' sh {} +",
		},
		{
			// Synthetic: BusyBox find has no -nouser, so the known IDs are excluded
			name:   "busybox noUser noGroup",
			flavor: FindFlavor{NoOwnerTests: true},
			tests:  FileTests{NoUser: true, NoGroup: true, KnownUIDs: []int64{0, 65534}, KnownGIDs: []int64{0}},
			expectedCmd: "find -H '/' -xdev ! -type l ! \\( -user 0 -o -user 65534 \\) ! \\( -group 0 \\) -print; " +
				"find -H '/' -xdev -type l -exec sh -c 'find -L \"$@\" -prune ! \\( -user 0 -o -user 65534 \\) ! \\( -group 0 \\) -print' sh {} +",
		},
		{
			// Synthetic: without a known account every file is unowned
			name:        "busybox noUser without accounts",
			flavor:      FindFlavor{NoOwnerTests: true},
			tests:       FileTests{NoUser: true},
			expectedCmd: "find -H '/' -xdev -print",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := BuildFilesFindCmdWithTests("/", false, tt.fileType, "", 0o777, "", nil, tt.flavor, nil, tt.tests)
			assert.Equal(t, tt.expectedCmd, cmd)
		})
	}
}

func TestParseAccountIDs(t *testing.T) {
	// Measured: /etc/passwd of the debian:stable-slim image, 2026-12-15 (first lines)
	passwd := `root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
bin:x:2:2:bin:/bin:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
`
	assert.Equal(t, []int64{0, 1, 2, 65534}, ParseAccountIDs(passwd))

	// Measured: /etc/group of the alpine image, 2026-12-15 (first lines)
	group := `root:x:0:root
bin:x:1:root,bin,daemon
daemon:x:2:root,bin,daemon
`
	assert.Equal(t, []int64{0, 1, 2}, ParseAccountIDs(group))

	// Synthetic: comments, NIS compat entries, short and non-numeric lines,
	// a duplicate ID and CRLF line ends are skipped or folded.
	odd := "# comment\r\n+::::::\n-baduser::::::\nshort:x\nbad:x:abc:0::\nneg:x:-1:0::\nb:x:5:0::\r\na:x:5:0::\n\n"
	assert.Equal(t, []int64{5}, ParseAccountIDs(odd))
	assert.Empty(t, ParseAccountIDs(""))
}

func readProcMounts(t *testing.T, name string) []mount.MountPoint {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	require.NoError(t, err)
	defer f.Close()
	return mount.ParseLinuxProcMount(f)
}

// /proc/self/mounts of a SLES 16 host, whose root is a Btrfs subvolume with
// eleven more subvolumes mounted below it, and of a SLES 15 SP7 host, whose
// root is XFS. Both carry the same extra mounts under /mnt, /tank and /mpool.
func TestMountPrunes(t *testing.T) {
	sles16 := readProcMounts(t, "sles16-proc-mounts.txt")
	sles15 := readProcMounts(t, "sles15-proc-mounts.txt")

	tests := []struct {
		name   string
		mounts []mount.MountPoint
		from   string
		prunes []string
		ok     bool
	}{
		{
			name: "btrfs root, from /", mounts: sles16, from: "/", ok: true,
			prunes: []string{
				"/.snapshots", "/boot/efi", "/boot/grub2/i386-pc", "/boot/grub2/x86_64-efi", "/boot/writable",
				"/dev", "/home", "/mnt/btr/a", "/mnt/btr/b", "/mnt/btrtop", "/mnt/crypt", "/mnt/lvlin", "/mnt/md",
				"/mnt/nfs3", "/mnt/nfs4", "/mnt/over", "/mnt/ro", "/mnt/sp ace", "/mnt/thin", "/mpool", "/opt",
				"/proc", "/root", "/run", "/srv", "/sys", "/tank", "/tmp", "/usr/local", "/var",
			},
		},
		// The subvolume holding the fixture is mounted at /srv, and the nested
		// subvolume below it is not mounted: nothing is pruned.
		{name: "btrfs, no mount below", mounts: sles16, from: "/srv/g05files", ok: true, prunes: []string{}},
		{name: "trailing slash", mounts: sles16, from: "/srv/g05files/", ok: true, prunes: []string{}},
		{name: "btrfs subvolume mount", mounts: sles16, from: "/var", ok: true, prunes: []string{"/var/lib/nfs/rpc_pipefs"}},
		{name: "directory on btrfs root", mounts: sles16, from: "/mnt/btr", ok: true, prunes: []string{"/mnt/btr/a", "/mnt/btr/b"}},
		{name: "second btrfs filesystem", mounts: sles16, from: "/mnt/btrtop/sub", ok: true, prunes: []string{}},
		// Longest mount wins: tmpfs on a btrfs root is not btrfs.
		{name: "tmpfs with an escaped space", mounts: sles16, from: "/mnt/sp ace", ok: false},
		{name: "zfs", mounts: sles16, from: "/tank", ok: false},
		{name: "ext4", mounts: sles16, from: "/mnt/lvlin/data", ok: false},
		{name: "xfs root", mounts: sles15, from: "/", ok: false},
		{name: "xfs root, /etc", mounts: sles15, from: "/etc", ok: false},
		{name: "relative path", mounts: sles16, from: "etc", ok: false},
		{name: "no mount table", mounts: nil, from: "/etc", ok: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			prunes, ok := MountPrunes(tt.from, tt.mounts)
			assert.Equal(t, tt.ok, ok)
			if tt.ok {
				assert.Equal(t, tt.prunes, prunes)
			} else {
				assert.Empty(t, prunes)
			}
		})
	}
}

func TestMountPrunesTooLong(t *testing.T) {
	// Synthetic: a btrfs root with more mount points below it than one
	// argument can carry, as on a Kubernetes node with many pod volumes.
	mounts := []mount.MountPoint{{MountPoint: "/", FSType: "btrfs"}}
	for i := 0; i < 1000; i++ {
		mounts = append(mounts, mount.MountPoint{MountPoint: fmt.Sprintf("/var/lib/kubelet/pods/%036d/volumes/kubernetes.io~projected/kube-api-access", i), FSType: "tmpfs"})
	}
	prunes, ok := MountPrunes("/", mounts)
	assert.False(t, ok)
	assert.Empty(t, prunes)

	// the same search with a tenth of the mounts fits
	prunes, ok = MountPrunes("/", mounts[:101])
	assert.True(t, ok)
	assert.Len(t, prunes, 100)
}

func TestBuildFilesFindCmdPruningMounts(t *testing.T) {
	// The mount points are matched literally: a space stays inside the quotes
	// and glob characters are escaped. from is cleaned so that the paths find
	// prints line up with the mount points.
	cmd := BuildFilesFindCmdPruningMounts("/srv/", []string{"/srv/a b", "/srv/x*[1]?"}, "file", "", 0o002, "", nil, FindFlavor{GNU: true}, nil, FileTests{})
	assert.Equal(t, `find -L '/srv' \( -type d \( -path '/srv/a b' -o -path '/srv/x\*\[1\]\?' \) -prune -o -true \) \( -path '/srv' -o -xtype l -prune -o -true \) -type f -perm -2 -print`, cmd)

	// a link search prunes the mount points as well
	cmd = BuildFilesFindCmdPruningMounts("/", []string{"/proc"}, "link", "", 0o777, "", nil, FindFlavor{GNU: true}, nil, FileTests{})
	assert.Equal(t, `find -L '/' \( -type d \( -path '/proc' \) -prune -o -true \) \( -path '/' -o -xtype l -prune -o -true \) -xtype l -print`, cmd)

	// with nothing to prune it is a plain search without -xdev
	cmd = BuildFilesFindCmdPruningMounts("/srv/g05files", nil, "file", "", 0o777, "g05-nested-marker", nil, FindFlavor{GNU: true}, nil, FileTests{})
	assert.Equal(t, `find -L '/srv/g05files' \( -path '/srv/g05files' -o -xtype l -prune -o -true \) -type f -name 'g05-nested-marker' -print`, cmd)
}
