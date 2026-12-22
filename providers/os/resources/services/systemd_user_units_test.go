// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/mountedfs"
)

type unitFacts struct {
	path            string
	enabled, masked bool
}

func userUnitFacts(units []*SystemdUserUnit) map[string]unitFacts {
	res := map[string]unitFacts{}
	for _, u := range units {
		res[u.Name] = unitFacts{u.Path, u.Enabled, u.Masked}
	}
	return res
}

// Synthetic: unit files laid out the way `systemctl --user enable`, `mask`
// and `--global enable` leave them.
func TestReadSystemdUserUnits(t *testing.T) {
	if runtime.GOOS == "windows" {
		// Windows stores the link targets with backslashes, so /dev/null and
		// the unit paths are not recognized
		t.Skip("the test needs Unix symlinks")
	}
	root := t.TempDir()
	write := func(p, content string) {
		p = filepath.Join(root, p)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
	}
	link := func(target, p string) {
		p = filepath.Join(root, p)
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.Symlink(target, p))
	}
	const conf = "home/alice/.config/systemd/user/"
	write("usr/lib/systemd/user/shared.service", "[Unit]\nDescription=Shared\n[Service]\nExecStart=/usr/bin/shared\n")
	write("usr/lib/systemd/user/sync@.service", "[Service]\nExecStart=/usr/bin/sync %i\n")
	write("usr/lib/systemd/user/agent.service", "[Unit]\nDescription=Packaged agent\n")
	write("usr/lib/systemd/user/aliased.service", "[Install]\nAlias=dbus-aliased.service\n")
	write("usr/lib/systemd/user/gone.service", "[Unit]\nDescription=Masked for everyone\n")
	write("usr/lib/systemd/user/some.socket", "[Socket]\n")
	link("/dev/null", "etc/systemd/user/gone.service")
	link("/usr/lib/systemd/user/shared.service", "etc/systemd/user/default.target.wants/shared.service")
	// a link a package ships does not enable a unit
	link("../agent.service", "usr/lib/systemd/user/default.target.wants/agent.service")

	write(conf+"agent.service", "[Unit]\nDescription=Agent of %p\n[Service]\nExecStart=%h/bin/agent\n")
	write(conf+"agent.timer", "[Timer]\nOnCalendar=daily\n[Install]\nWantedBy=timers.target\n")
	write(conf+"agent.timer.d/10-more.conf", "[Timer]\nOnCalendar=\nOnCalendar=hourly\nOnCalendar=weekly\n")
	write(conf+"other.timer", "[Timer]\nOnBootSec=5min\nUnit=agent.service\n")
	write(conf+"empty.service", "")
	link(conf+"agent.timer", conf+"timers.target.wants/agent.timer")
	link("/usr/lib/systemd/user/sync@.service", conf+"default.target.wants/sync@home.service")
	link("/usr/lib/systemd/user/aliased.service", conf+"dbus-aliased.service")
	link("/usr/lib/systemd/user/removed.service", conf+"default.target.wants/removed.service")

	write("opt/tool/tool-1.2.service", "[Service]\nExecStart=/opt/tool/run\n")
	link("../../../../../opt/tool/tool-1.2.service", conf+"tool.service")

	fs := mountedfs.NewMountedFs(root)
	global, unreadable := ReadGlobalSystemdUserUnits(fs)
	assert.Empty(t, unreadable)
	assert.Equal(t, map[string]unitFacts{
		"shared.service":  {"/usr/lib/systemd/user/shared.service", true, false},
		"sync@.service":   {"/usr/lib/systemd/user/sync@.service", false, false},
		"agent.service":   {"/usr/lib/systemd/user/agent.service", false, false},
		"aliased.service": {"/usr/lib/systemd/user/aliased.service", false, false},
		"gone.service":    {"/etc/systemd/user/gone.service", false, true},
	}, userUnitFacts(global))

	units, unreadable := ReadHomeSystemdUserUnits(fs, "/home/alice", global)
	assert.Empty(t, unreadable)
	assert.Equal(t, map[string]unitFacts{
		"agent.service":     {"/" + conf + "agent.service", false, false},
		"agent.timer":       {"/" + conf + "agent.timer", true, false},
		"other.timer":       {"/" + conf + "other.timer", false, false},
		"tool.service":      {"/" + conf + "tool.service", false, false},
		"empty.service":     {"/" + conf + "empty.service", false, true},
		"sync@home.service": {"/usr/lib/systemd/user/sync@.service", true, false},
		"aliased.service":   {"/usr/lib/systemd/user/aliased.service", true, false},
	}, userUnitFacts(units))

	settings := map[string]SystemdUserUnitSettings{}
	for _, u := range units {
		s, err := u.Settings(fs)
		require.NoError(t, err)
		settings[u.Name] = *s
	}
	assert.Equal(t, SystemdUserUnitSettings{Description: "Agent of agent"}, settings["agent.service"])
	assert.Equal(t, SystemdUserUnitSettings{OnCalendar: "hourly\nweekly", Activates: "agent.service"}, settings["agent.timer"])
	assert.Equal(t, SystemdUserUnitSettings{Activates: "agent.service"}, settings["other.timer"])
	assert.Equal(t, SystemdUserUnitSettings{}, settings["empty.service"])
}

type deniedDirFs struct {
	afero.Fs
	dir string
}

func (d deniedDirFs) Open(name string) (afero.File, error) {
	if name == d.dir {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrPermission}
	}
	return d.Fs.Open(name)
}

// Synthetic: a home the scan may not list is named, not taken for an empty
// one.
func TestReadHomeSystemdUserUnitsUnreadable(t *testing.T) {
	const dir = "/home/bob/.config/systemd/user"
	fs := deniedDirFs{afero.NewMemMapFs(), dir}
	require.NoError(t, afero.WriteFile(fs.Fs, dir+"/agent.service", []byte("[Service]\n"), 0o644))
	units, unreadable := ReadHomeSystemdUserUnits(fs, "/home/bob", nil)
	assert.Empty(t, units)
	assert.Equal(t, []string{dir}, unreadable)
}

// maskedHomeFs calls everything in a home absent, as a file system that reads
// through commands does for a home it may not enter.
type maskedHomeFs struct {
	afero.Fs
	home string
}

func (m maskedHomeFs) Open(name string) (afero.File, error) {
	if strings.HasPrefix(name, m.home+"/") {
		return nil, &os.PathError{Op: "open", Path: name, Err: os.ErrNotExist}
	}
	return m.Fs.Open(name)
}

func (m maskedHomeFs) Stat(name string) (os.FileInfo, error) {
	if strings.HasPrefix(name, m.home+"/") {
		return nil, &os.PathError{Op: "stat", Path: name, Err: os.ErrNotExist}
	}
	return m.Fs.Stat(name)
}

// Synthetic: the same home over a file system that hides the refusal.
func TestReadHomeSystemdUserUnitsMasked(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, mem.MkdirAll("/home/bob/.config/systemd/user", 0o755))
	units, unreadable := ReadHomeSystemdUserUnits(maskedHomeFs{mem, "/home/bob"}, "/home/bob", nil)
	assert.Empty(t, units)
	assert.Equal(t, []string{"/home/bob/.config/systemd/user.control", "/home/bob/.config/systemd/user", "/home/bob/.local/share/systemd/user"}, unreadable)

	_, unreadable = ReadHomeSystemdUserUnits(mem, "/home/bob", nil)
	assert.Empty(t, unreadable)
}
