// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package groups

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func TestParseLinuxEtcGroups(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/debian.toml"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := mock.FileSystem().Open("/etc/group")
	if err != nil {
		t.Fatal(err)
	}
	assert.Nil(t, err)
	defer f.Close()

	m, err := ParseEtcGroup(f)
	assert.Nil(t, err)
	assert.Equal(t, 23, len(m), "detected the right amount of services")

	assert.Equal(t, "root", m[0].Name, "detected user name")
	assert.Equal(t, "0", m[0].ID, "detected id")
	assert.Equal(t, int64(0), m[0].Gid, "detected gid")
	assert.Equal(t, "", m[22].Sid, "detected sid")
	assert.Equal(t, []string{}, m[0].Members, "user description")

	assert.Equal(t, "vagrant", m[22].Name, "detected user name")
	assert.Equal(t, "1000", m[22].ID, "detected id")
	assert.Equal(t, int64(1000), m[22].Gid, "detected gid")
	assert.Equal(t, "", m[22].Sid, "detected sid")
	assert.Equal(t, []string{"vagrant"}, m[22].Members, "user description")
}

func TestParseFreebsd12EtcGroups(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/freebsd12.toml"))
	if err != nil {
		t.Fatal(err)
	}
	f, err := mock.FileSystem().Open("/etc/group")
	if err != nil {
		t.Fatal(err)
	}
	assert.Nil(t, err)
	defer f.Close()

	m, err := ParseEtcGroup(f)
	assert.Nil(t, err)
	assert.Equal(t, 36, len(m), "detected the right amount of services")

	assert.Equal(t, "wheel", m[0].Name, "detected user name")
	assert.Equal(t, "0", m[0].ID, "detected id")
	assert.Equal(t, int64(0), m[0].Gid, "detected gid")
	assert.Equal(t, "", m[0].Sid, "detected sid")
	assert.Equal(t, []string{"root", "vagrant"}, m[0].Members, "user description")

	assert.Equal(t, "vagrant", m[35].Name, "detected user name")
	assert.Equal(t, "1001", m[35].ID, "detected id")
	assert.Equal(t, int64(1001), m[35].Gid, "detected gid")
	assert.Equal(t, "", m[35].Sid, "detected sid")
	assert.Equal(t, []string{}, m[35].Members, "user description")
}

func TestUnixGroupManager(t *testing.T) {
	mock, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{
			Family: []string{"unix"},
		},
	}, mock.WithPath("./testdata/debian.toml"))
	require.NoError(t, err)
	gm := &UnixGroupManager{
		conn: mock,
	}

	groups, err := gm.List()
	require.NoError(t, err)

	var vagrantGroup *Group
	for _, g := range groups {
		if g.Name == "vagrant" {
			vagrantGroup = g
			break
		}
	}

	require.NotNil(t, vagrantGroup)
	assert.Equal(t, "vagrant", vagrantGroup.Name)
	assert.Equal(t, int64(1000), vagrantGroup.Gid)
	assert.Equal(t, "1000", vagrantGroup.ID)
	assert.Equal(t, []string{"vagrant"}, vagrantGroup.Members)
}

// glibc reads /etc/group with no line limit. A group with thousands of
// members is one line well over 64 KiB, and the groups after it must still be
// reported.
// FreeBSD's getent leaves out the members field, colon included, when a group
// has no members (usr.bin/getent/getent.c prints "%s:%s:%u" and a ':' only
// before the first member), where glibc prints a trailing colon.
func TestParseEtcGroupFreeBSDGetentOutput(t *testing.T) {
	// Measured: daemon, sshd, www and nogroup are lines of `getent group` on
	// FreeBSD 15.2-RELEASE, amd64 (2026-12-30). The wheel and
	// operator lines are synthetic: FreeBSD's default /etc/group entries
	// (testdata/freebsd12.toml), as getent prints a group with members.
	input := "wheel:*:0:root\n" +
		"daemon:*:1\n" +
		"operator:*:5:root\n" +
		"sshd:*:22\n" +
		"www:*:80\n" +
		"nogroup:*:65533\n"

	groups, err := ParseEtcGroup(strings.NewReader(input))
	require.NoError(t, err)

	names := make([]string, 0, len(groups))
	for _, g := range groups {
		names = append(names, g.Name)
	}
	assert.Equal(t, []string{"wheel", "daemon", "operator", "sshd", "www", "nogroup"}, names)

	assert.Equal(t, int64(1), groups[1].Gid)
	assert.Equal(t, "1", groups[1].ID)
	assert.Equal(t, []string{}, groups[1].Members)
	assert.Equal(t, int64(0), groups[0].Gid)
	assert.Equal(t, []string{"root"}, groups[0].Members)
}

// Synthetic: fewer than three fields is not a group entry, on any platform.
func TestParseEtcGroupSkipsLinesWithoutGid(t *testing.T) {
	groups, err := ParseEtcGroup(strings.NewReader("broken:*\nroot:x:0:\n"))
	require.NoError(t, err)
	require.Len(t, groups, 1)
	assert.Equal(t, "root", groups[0].Name)
}

// On FreeBSD the group manager reads `getent group`. Every user's primary
// group must resolve, and a duplicate gid among groups without members must
// stay visible to groups.list.duplicates(gid).
func TestUnixGroupManagerFreeBSDGetentGroup(t *testing.T) {
	// Synthetic, in the shape of FreeBSD's getent output (see
	// TestParseEtcGroupFreeBSDGetentOutput): www and dup share gid 80.
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "freebsd", Family: []string{"bsd", "unix", "os"}},
	}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			"getent passwd": {Stdout: "root:*:0:0:Charlie &:/root:/bin/sh\n" +
				"daemon:*:1:1:Owner of many system processes:/root:/usr/sbin/nologin\n" +
				"www:*:80:80:World Wide Web Owner:/nonexistent:/usr/sbin/nologin\n"},
			"getent group": {Stdout: "wheel:*:0:root\ndaemon:*:1\nwww:*:80\ndup:*:80\n"},
		},
		Files: map[string]*mock.MockFileData{
			"/etc/group": {Path: "/etc/group", Content: "wheel:*:0:root\ndaemon:*:1:\nwww:*:80:\ndup:*:80:\n"},
		},
	}))
	require.NoError(t, err)
	gm := &UnixGroupManager{conn: conn}

	for _, gid := range []string{"0", "1", "80"} {
		g, err := gm.Group(gid)
		require.NoError(t, err, "gid %s", gid)
		require.NotNil(t, g, "gid %s", gid)
	}

	groups, err := gm.List()
	require.NoError(t, err)
	byGid := map[int64][]string{}
	for _, g := range groups {
		byGid[g.Gid] = append(byGid[g.Gid], g.Name)
	}
	assert.Equal(t, []string{"www", "dup"}, byGid[80])
}

func TestParseEtcGroupKeepsGroupsAfterLongLine(t *testing.T) {
	members := make([]string, 7000)
	for i := range members {
		members[i] = fmt.Sprintf("mqlhuge%05d", i)
	}
	group := "root:x:0:\n" +
		"mqlg_huge:x:5000:" + strings.Join(members, ",") + "\n" +
		"mqlg_after:x:5001:alice\n"
	require.Greater(t, len(group), 64*1024)

	m, err := ParseEtcGroup(strings.NewReader(group))
	require.NoError(t, err)
	require.Len(t, m, 3)
	assert.Equal(t, "mqlg_huge", m[1].Name)
	assert.Len(t, m[1].Members, 7000)
	assert.Equal(t, "mqlg_after", m[2].Name)
	assert.Equal(t, int64(5001), m[2].Gid)
}

// glibc ignores a group line whose gid is not a number (getent group <name>
// finds nothing). Reporting it with gid 0 invents a second root group.
func TestParseEtcGroupSkipsNonNumericGid(t *testing.T) {
	group := "root:x:0:\nmqlg_badgid:x:abc:alice\nwheel:x:10:alice\n"

	m, err := ParseEtcGroup(strings.NewReader(group))
	require.NoError(t, err)
	require.Len(t, m, 2)
	assert.Equal(t, "root", m[0].Name)
	assert.Equal(t, "wheel", m[1].Name)
}

// A read error must fail the parse rather than return a partial list.
func TestParseEtcGroupReturnsReadError(t *testing.T) {
	r := io.MultiReader(strings.NewReader("root:x:0:\n"), iotest.ErrReader(errors.New("read failed")))
	_, err := ParseEtcGroup(r)
	require.Error(t, err)
}

// A line over maxLineBytes must fail the parse, not end it quietly with the
// groups read so far.
func TestParseEtcGroupLineOverCapFails(t *testing.T) {
	group := "root:x:0:\nmqlg_huge:x:5000:" + strings.Repeat("m", maxLineBytes) + "\nmqlg_after:x:5001:\n"
	_, err := ParseEtcGroup(strings.NewReader(group))
	require.Error(t, err)
}

// The group manager reads the same source as the users manager. A systemd
// DynamicUser= service has a user and a group that only nss-systemd knows:
// `getent` lists them, /etc/passwd and /etc/group do not.
func TestUnixGroupManagerReadsGetentGroup(t *testing.T) {
	// Measured: the dyn-repro lines are `getent passwd` and `getent group`
	// output on Rocky Linux 9 (aarch64) while `systemd-run -p DynamicUser=yes`
	// ran, as reported in #11050. The root lines are synthetic.
	getentPasswd := "root:x:0:0:root:/root:/bin/bash\n" +
		"dyn-repro:x:62800:62800:Dynamic User:/:/usr/sbin/nologin\n"
	etcGroup := "root:x:0:\nfilesonly:x:1500:alice\n"

	tests := []struct {
		name        string
		getentGroup *mock.Command
		want        []string
	}{
		{
			name:        "getent group lists the NSS-only group",
			getentGroup: &mock.Command{Stdout: "root:x:0:\ndyn-repro:x:62800:\n"},
			want:        []string{"root", "dyn-repro"},
		},
		{
			// Synthetic: no getent on the target (the mock answers a missing
			// command with exit status 1 and no output).
			name: "getent group cannot run, /etc/group is read",
			want: []string{"root", "filesonly"},
		},
		{
			// Synthetic: getent ran and listed nothing.
			name:        "getent group lists nothing, /etc/group is read",
			getentGroup: &mock.Command{Stdout: ""},
			want:        []string{"root", "filesonly"},
		},
		{
			// Synthetic: a failed getent is not trusted even when it printed
			// something.
			name:        "getent group fails, its output is ignored",
			getentGroup: &mock.Command{Stdout: "partial:x:42:\n", ExitStatus: 2},
			want:        []string{"root", "filesonly"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := &mock.TomlData{
				Commands: map[string]*mock.Command{
					"getent passwd": {Stdout: getentPasswd},
				},
				Files: map[string]*mock.MockFileData{
					"/etc/group": {Path: "/etc/group", Content: etcGroup},
				},
			}
			if tt.getentGroup != nil {
				data.Commands["getent group"] = tt.getentGroup
			}
			conn, err := mock.New(0, &inventory.Asset{
				Platform: &inventory.Platform{Family: []string{"unix"}},
			}, mock.WithData(data))
			require.NoError(t, err)

			groups, err := (&UnixGroupManager{conn: conn}).List()
			require.NoError(t, err)

			names := make([]string, 0, len(groups))
			for _, g := range groups {
				names = append(names, g.Name)
			}
			assert.Equal(t, tt.want, names)
		})
	}

	// The user's primary group now resolves, and the user is its member.
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Family: []string{"unix"}},
	}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			"getent passwd": {Stdout: getentPasswd},
			"getent group":  {Stdout: "root:x:0:\ndyn-repro:x:62800:\n"},
		},
		Files: map[string]*mock.MockFileData{
			"/etc/group": {Path: "/etc/group", Content: etcGroup},
		},
	}))
	require.NoError(t, err)
	g, err := (&UnixGroupManager{conn: conn}).Group("62800")
	require.NoError(t, err)
	assert.Equal(t, "dyn-repro", g.Name)
	assert.Equal(t, int64(62800), g.Gid)
	assert.Equal(t, []string{"dyn-repro"}, g.Members)
}
