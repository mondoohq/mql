// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/resources/internal/elftest"
	"go.mondoo.com/mql/providers/os/resources/umask"
)

func newTestUmask(t *testing.T, mem afero.Fs) *mqlUmask {
	t.Helper()
	// pam.conf lists /etc/pam.d with files.find, which needs a platform
	return newTestUmaskOn(t, mem, &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}})
}

func newTestUmaskOn(t *testing.T, mem afero.Fs, platform *inventory.Platform) *mqlUmask {
	t.Helper()
	rt := memFSRuntimeOn(t, mem, platform)
	args, _, err := initUmask(rt, map[string]*llx.RawData{})
	require.NoError(t, err)
	raw, err := CreateResource(rt, "umask", args)
	require.NoError(t, err)
	return raw.(*mqlUmask)
}

// umaskSettingSummary is what a check reads from a setting.
type umaskSettingSummary struct {
	Source      string
	Path        string
	Line        int64
	Value       string
	Octal       string
	Conditional bool
	LoginClass  string
}

func umaskSettings(t *testing.T, u *mqlUmask) []umaskSettingSummary {
	t.Helper()
	settings := u.GetSettings()
	require.NoError(t, settings.Error)
	var res []umaskSettingSummary
	for _, raw := range settings.Data {
		s := raw.(*mqlUmaskSetting)
		res = append(res, umaskSettingSummary{
			Source:      s.Source.Data,
			Path:        s.File.Data.Path.Data,
			Line:        s.Line.Data,
			Value:       s.Value.Data,
			Octal:       s.Octal.Data,
			Conditional: s.Conditional.Data,
			LoginClass:  s.LoginClass.Data,
		})
	}
	return res
}

func TestUmaskSettings(t *testing.T) {
	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, "/etc/login.defs", []byte("# UMASK 000\nUMASK\t\t022\nPASS_MAX_DAYS 90\nUMASK 027\n"))
	writeMemFSFile(t, mem, "/etc/default/login", []byte("UMASK=077\n"))
	writeMemFSFile(t, mem, "/etc/profile", []byte("export PATH\n#umask 022\n"))
	writeMemFSFile(t, mem, "/etc/profile.d/b.sh", []byte("umask u=rwx,g=rx,o=\n"))
	writeMemFSFile(t, mem, "/etc/profile.d/a.sh", []byte("umask 0027\n"))
	writeMemFSFile(t, mem, "/etc/profile.d/c.csh", []byte("umask 000\n"))
	writeMemFSFile(t, mem, "/etc/profile.d/sh.local", []byte("umask 077\n"))
	writeMemFSFile(t, mem, "/etc/bashrc", []byte("if [ $UID -gt 199 ]; then\n  umask 002\nfi\n[ `umask` -eq 0 ] && umask 022\n"))
	writeMemFSFile(t, mem, "/etc/pam.d/common-session", []byte("session optional pam_umask.so umask=0077 usergroups\n"))
	u := newTestUmask(t, mem)

	assert.Equal(t, []umaskSettingSummary{
		{Source: "login.defs", Path: "/etc/login.defs", Line: 2, Value: "022", Octal: "0022"},
		{Source: "login.defs", Path: "/etc/login.defs", Line: 4, Value: "027", Octal: "0027"},
		{Source: "default-login", Path: "/etc/default/login", Line: 1, Value: "077", Octal: "0077"},
		{Source: "pam", Path: "/etc/pam.d/common-session", Line: 1, Value: "0077", Octal: "0077"},
		// /etc/profile.d in name order, then sh.local; not the csh file
		{Source: "shell", Path: "/etc/profile.d/a.sh", Line: 1, Value: "0027", Octal: "0027"},
		{Source: "shell", Path: "/etc/profile.d/b.sh", Line: 1, Value: "u=rwx,g=rx,o=", Octal: "0027"},
		{Source: "shell", Path: "/etc/profile.d/sh.local", Line: 1, Value: "077", Octal: "0077"},
		{Source: "shell", Path: "/etc/bashrc", Line: 2, Value: "002", Octal: "0002", Conditional: true},
		{Source: "shell", Path: "/etc/bashrc", Line: 4, Value: "022", Octal: "0022", Conditional: true},
	}, umaskSettings(t, u))

	files := u.GetFiles()
	require.NoError(t, files.Error)
	var paths []string
	for _, f := range files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	assert.Equal(t, []string{
		"/etc/login.defs", "/etc/default/login", "/etc/profile",
		"/etc/profile.d/a.sh", "/etc/profile.d/b.sh", "/etc/profile.d/sh.local", "/etc/bashrc",
	}, paths, "the files that exist, without the PAM service files")

	ld := u.GetLoginDefs()
	require.NoError(t, ld.Error)
	require.NotNil(t, ld.Data)
	assert.Equal(t, int64(4), ld.Data.Line.Data, "the last UMASK line wins")
	assert.Equal(t, int64(0o027), ld.Data.Mode.Data)
	assert.True(t, ld.Data.UserWriteable.Data)
	assert.True(t, ld.Data.GroupReadable.Data)
	assert.False(t, ld.Data.GroupWriteable.Data)
	assert.False(t, ld.Data.OtherReadable.Data)
	assert.False(t, ld.Data.OtherExecutable.Data)
}

func TestUmaskSettingFields(t *testing.T) {
	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, "/etc/profile", []byte("umask g=rx,o=\numask $UMASK\n"))
	u := newTestUmask(t, mem)

	settings := u.GetSettings()
	require.NoError(t, settings.Error)
	require.Len(t, settings.Data, 2)

	relative := settings.Data[0].(*mqlUmaskSetting)
	assert.True(t, relative.Relative.Data, "g=rx,o= keeps the user bits of the umask before it")
	assert.Equal(t, int64(0o027), relative.Mode.Data)
	assert.True(t, relative.UserReadable.Data)

	unknown := settings.Data[1].(*mqlUmaskSetting)
	assert.Equal(t, "$UMASK", unknown.Value.Data)
	assert.True(t, unknown.Mode.IsNull(), "an expanded value is not a known mask")
	assert.True(t, unknown.Octal.IsNull())
	assert.True(t, unknown.Relative.IsNull(), "an unknown mask is neither relative nor absolute")
	assert.True(t, unknown.GroupWriteable.IsNull())
	assert.True(t, unknown.OtherReadable.IsNull())
}

func TestUmaskPam(t *testing.T) {
	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, "/etc/login.defs", []byte("UMASK 027\n"))
	writeMemFSFile(t, mem, "/etc/pam.d/common-session", []byte("session optional pam_umask.so umask=0077 usergroups\n"))
	writeMemFSFile(t, mem, "/etc/pam.d/postlogin", []byte("auth optional pam_umask.so\nsession optional pam_umask.so silent usergroups nousergroups\n"))
	u := newTestUmask(t, mem)

	pam := u.GetPam()
	require.NoError(t, pam.Error)
	require.Len(t, pam.Data, 2, "session lines only")

	withArg := pam.Data[0].(*mqlUmaskPamModule)
	assert.Equal(t, "/etc/pam.d/common-session", withArg.Service.Data)
	assert.True(t, withArg.Usergroups.Data)
	assert.Equal(t, "pam", withArg.Setting.Data.Source.Data)
	assert.Equal(t, "0077", withArg.Setting.Data.Octal.Data)

	fallback := pam.Data[1].(*mqlUmaskPamModule)
	assert.Equal(t, "/etc/pam.d/postlogin", fallback.Service.Data)
	assert.Equal(t, int64(1), fallback.LineNumber.Data)
	assert.False(t, fallback.Usergroups.Data, "the later nousergroups wins")
	assert.Equal(t, "login.defs", fallback.Setting.Data.Source.Data, "without umask= pam_umask reads login.defs")
	assert.Equal(t, "0027", fallback.Setting.Data.Octal.Data)
}

func TestUmaskPamFallbacks(t *testing.T) {
	t.Run("default/login", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/etc/login.defs", []byte("PASS_MAX_DAYS 90\n"))
		writeMemFSFile(t, mem, "/etc/default/login", []byte("UMASK=077\n"))
		writeMemFSFile(t, mem, "/etc/pam.d/common-session", []byte("session optional pam_umask.so\n"))
		u := newTestUmask(t, mem)

		ld := u.GetLoginDefs()
		require.NoError(t, ld.Error)
		assert.True(t, ld.IsNull(), "login.defs sets no UMASK")

		pam := u.GetPam()
		require.NoError(t, pam.Error)
		require.Len(t, pam.Data, 1)
		setting := pam.Data[0].(*mqlUmaskPamModule).Setting.Data
		require.NotNil(t, setting)
		assert.Equal(t, "default-login", setting.Source.Data)
	})

	t.Run("none", func(t *testing.T) {
		// Debian 13: no UMASK in login.defs, so pam_umask leaves the umask alone
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/etc/login.defs", []byte("PASS_MAX_DAYS 90\n"))
		writeMemFSFile(t, mem, "/etc/pam.d/common-session", []byte("session optional\t\t\tpam_umask.so\n"))
		u := newTestUmask(t, mem)

		pam := u.GetPam()
		require.NoError(t, pam.Error)
		require.Len(t, pam.Data, 1)
		mod := pam.Data[0].(*mqlUmaskPamModule)
		assert.True(t, mod.Setting.IsNull())
	})

	t.Run("no PAM", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/etc/profile", []byte("umask 022\n"))
		u := newTestUmask(t, mem)

		pam := u.GetPam()
		require.NoError(t, pam.Error)
		assert.Empty(t, pam.Data)
	})
}

func TestUmaskPamSkipsLeftoverPamFiles(t *testing.T) {
	// Measured: SLES 15 SP5, from the issue report: pam-config links
	// common-session to common-session-pc and keeps the file it replaced as
	// common-session.pam-config-backup, with a bare pam_umask line. A
	// directory on disk, since the in-memory file system has no symlinks.
	root := t.TempDir()
	disk := afero.NewBasePathFs(afero.NewOsFs(), root)
	writeMemFSFile(t, disk, "/etc/login.defs", []byte("UMASK\t\t022\n"))
	writeMemFSFile(t, disk, "/etc/pam.d/common-session-pc", []byte("session optional\tpam_umask.so umask=0027\n"))
	writeMemFSFile(t, disk, "/etc/pam.d/common-session.pam-config-backup", []byte("session optional\tpam_umask.so\n"))
	require.NoError(t, os.Symlink("common-session-pc", filepath.Join(root, "etc/pam.d/common-session")))
	u := newTestUmask(t, disk)

	pam := u.GetPam()
	require.NoError(t, pam.Error)
	require.Len(t, pam.Data, 1, "the backup is skipped and the link target is listed once")
	mod := pam.Data[0].(*mqlUmaskPamModule)
	assert.Equal(t, "/etc/pam.d/common-session", mod.Service.Data, "under the name services include")
	assert.Equal(t, "0027", mod.Setting.Data.Octal.Data)
}

func TestUmaskPamLoginDefsDropIns(t *testing.T) {
	sles := &inventory.Platform{Name: "sles", Family: []string{"suse", "linux", "unix", "os"}}
	useradd := elftest.Build(t, "libeconf.so.0", "libc.so.6")
	// DT_NEEDED entries of pam_umask.so and libpam.so.0, measured on the
	// registry.suse.com/bci/bci-base 15.5 and 16.0 images
	pamUmask := elftest.Build(t, "libpam.so.0", "libc.so.6")
	libpam15 := elftest.Build(t, "libaudit.so.1", "libdl.so.2", "libc.so.6")
	libpam16 := elftest.Build(t, "libaudit.so.1", "libeconf.so.0", "libc.so.6")

	pamSetting := func(t *testing.T, u *mqlUmask) *mqlUmaskSetting {
		t.Helper()
		pam := u.GetPam()
		require.NoError(t, pam.Error)
		require.Len(t, pam.Data, 1)
		return pam.Data[0].(*mqlUmaskPamModule).Setting.Data
	}

	t.Run("SLES 15 pam_umask without libeconf", func(t *testing.T) {
		// Measured: SLES 15 SP5, from the issue report, and the
		// registry.suse.com/bci/bci-base:15.5 image: useradd links libeconf,
		// pam_umask and libpam (Linux-PAM 1.3.0) do not, and
		// `su t1 -c umask` prints 0022 with the drop-in in place
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/usr/sbin/useradd", useradd)
		writeMemFSFile(t, mem, "/lib64/security/pam_umask.so", pamUmask)
		writeMemFSFile(t, mem, "/lib64/libpam.so.0", libpam15)
		writeMemFSFile(t, mem, "/etc/login.defs", []byte("UMASK\t\t022\n"))
		writeMemFSFile(t, mem, "/etc/login.defs.d/60-umask.defs", []byte("UMASK 077\n"))
		writeMemFSFile(t, mem, "/etc/pam.d/common-session", []byte("session optional\tpam_umask.so\n"))
		u := newTestUmaskOn(t, mem, sles)

		ld := u.GetLoginDefs()
		require.NoError(t, ld.Error)
		assert.Equal(t, "0077", ld.Data.Octal.Data, "useradd applies the drop-in")

		setting := pamSetting(t, u)
		require.NotNil(t, setting)
		assert.Equal(t, "0022", setting.Octal.Data)
		assert.Equal(t, "/etc/login.defs", setting.File.Data.Path.Data)
	})

	t.Run("SLES 16 pam_umask with libeconf", func(t *testing.T) {
		// Measured: registry.suse.com/bci/bci-base:16.0: libpam
		// (Linux-PAM 1.7.1) links libeconf, login.defs is in /usr/etc, and
		// `su t1 -c umask` prints 0077 with the drop-in in place
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/usr/sbin/useradd", useradd)
		writeMemFSFile(t, mem, "/usr/lib64/security/pam_umask.so", pamUmask)
		writeMemFSFile(t, mem, "/usr/lib64/libpam.so.0", libpam16)
		writeMemFSFile(t, mem, "/usr/etc/login.defs", []byte("UMASK\t\t022\n"))
		writeMemFSFile(t, mem, "/etc/login.defs.d/60-umask.defs", []byte("UMASK 077\n"))
		writeMemFSFile(t, mem, "/usr/lib/pam.d/common-session", []byte("session optional\tpam_umask.so\n"))
		u := newTestUmaskOn(t, mem, sles)

		setting := pamSetting(t, u)
		require.NotNil(t, setting)
		assert.Equal(t, "0077", setting.Octal.Data)
		assert.Equal(t, "/etc/login.defs.d/60-umask.defs", setting.File.Data.Path.Data)
	})

	rhel := &inventory.Platform{Name: "redhat", Family: []string{"redhat", "linux", "unix", "os"}}
	// Measured: DT_NEEDED entries, .rodata */pam.d/%s formats and libeconf
	// exports of the RHEL 9.6 and 10.0 binaries
	useraddRHEL9 := elftest.Build(t, "libaudit.so.1", "libselinux.so.1", "libsemanage.so.2", "libacl.so.1", "libc.so.6")
	libpamRHEL9 := elftest.BuildFile(t, elftest.File{
		Needed: []string{"libaudit.so.1", "libeconf.so.0", "libm.so.6", "libc.so.6"},
		Rodata: []string{"/etc/pam.d/%s", "/usr/lib/pam.d/%s", "/usr/share/pam.d/%s"},
	})
	libpamRHEL10 := elftest.BuildFile(t, elftest.File{
		Needed: []string{"libaudit.so.1", "libeconf.so.0", "libm.so.6", "libc.so.6"},
		Rodata: []string{"/etc/pam.d/%s", "/usr/lib/pam.d/%s"},
	})
	libeconf041 := elftest.BuildFile(t, elftest.File{Needed: []string{"libc.so.6"}, Exports: []string{"econf_readDirs"}})
	libeconf062 := elftest.BuildFile(t, elftest.File{Needed: []string{"libc.so.6"}, Exports: []string{"econf_readDirs", "econf_readDirsWithCallback", "econf_set_conf_dirs"}})
	rhelSystem := func(t *testing.T, useradd, libpam, libeconf []byte) afero.Fs {
		t.Helper()
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/usr/sbin/useradd", useradd)
		writeMemFSFile(t, mem, "/usr/lib64/security/pam_umask.so", pamUmask)
		writeMemFSFile(t, mem, "/usr/lib64/libpam.so.0", libpam)
		writeMemFSFile(t, mem, "/usr/lib64/libeconf.so.0", libeconf)
		writeMemFSFile(t, mem, "/etc/login.defs", []byte("UMASK\t\t022\n"))
		writeMemFSFile(t, mem, "/etc/login.defs.d/60-fixumask.defs", []byte("UMASK 027\n"))
		writeMemFSFile(t, mem, "/etc/pam.d/postlogin", []byte("session     optional                   pam_umask.so silent\n"))
		return mem
	}

	t.Run("RHEL 9 pam_umask reads the drop-ins useradd ignores", func(t *testing.T) {
		// Measured: RHEL 9.6 and 9.8 (Linux-PAM 1.5.1, libeconf 0.4.1,
		// shadow-utils 4.9): `su -s /bin/sh -c umask` prints 0027 with this
		// drop-in, useradd reads /etc/login.defs alone
		u := newTestUmaskOn(t, rhelSystem(t, useraddRHEL9, libpamRHEL9, libeconf041), rhel)

		ld := u.GetLoginDefs()
		require.NoError(t, ld.Error)
		assert.Equal(t, "0022", ld.Data.Octal.Data)
		assert.Equal(t, "/etc/login.defs", ld.Data.File.Data.Path.Data)

		setting := pamSetting(t, u)
		require.NotNil(t, setting)
		assert.Equal(t, "0027", setting.Octal.Data)
		assert.Equal(t, "/etc/login.defs.d/60-fixumask.defs", setting.File.Data.Path.Data)
	})

	t.Run("RHEL 10 pam_umask ignores the drop-ins useradd reads", func(t *testing.T) {
		// Measured: RHEL 10.0 and 10.2 (Linux-PAM 1.6.1, libeconf 0.6.2,
		// shadow-utils 4.15): `su -s /bin/sh -c umask` prints 0022 with this
		// drop-in, useradd applies it
		u := newTestUmaskOn(t, rhelSystem(t, useradd, libpamRHEL10, libeconf062), rhel)

		ld := u.GetLoginDefs()
		require.NoError(t, ld.Error)
		assert.Equal(t, "0027", ld.Data.Octal.Data)

		setting := pamSetting(t, u)
		require.NotNil(t, setting)
		assert.Equal(t, "0022", setting.Octal.Data)
		assert.Equal(t, "/etc/login.defs", setting.File.Data.Path.Data)
	})

	t.Run("Debian multiarch pam_umask with libeconf", func(t *testing.T) {
		// Synthetic: the probe finds pam_umask and libpam in the multiarch
		// directory
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/usr/sbin/useradd", useradd)
		writeMemFSFile(t, mem, "/usr/lib/x86_64-linux-gnu/security/pam_umask.so", pamUmask)
		writeMemFSFile(t, mem, "/usr/lib/x86_64-linux-gnu/libpam.so.0", libpam16)
		writeMemFSFile(t, mem, "/etc/login.defs", []byte("UMASK 022\n"))
		writeMemFSFile(t, mem, "/etc/login.defs.d/60-umask.defs", []byte("UMASK 077\n"))
		writeMemFSFile(t, mem, "/etc/pam.d/common-session", []byte("session optional pam_umask.so\n"))
		u := newTestUmaskOn(t, mem, sles)

		setting := pamSetting(t, u)
		require.NotNil(t, setting)
		assert.Equal(t, "0077", setting.Octal.Data)
	})

	t.Run("UMASK only in a drop-in", func(t *testing.T) {
		// Synthetic: pam_umask without libeconf finds no UMASK in
		// /etc/login.defs and falls back to /etc/default/login
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/usr/sbin/useradd", useradd)
		writeMemFSFile(t, mem, "/lib64/security/pam_umask.so", pamUmask)
		writeMemFSFile(t, mem, "/lib64/libpam.so.0", libpam15)
		writeMemFSFile(t, mem, "/etc/login.defs", []byte("PASS_MAX_DAYS 90\n"))
		writeMemFSFile(t, mem, "/etc/login.defs.d/60-umask.defs", []byte("UMASK 077\n"))
		writeMemFSFile(t, mem, "/etc/default/login", []byte("UMASK=027\n"))
		writeMemFSFile(t, mem, "/etc/pam.d/common-session", []byte("session optional pam_umask.so\n"))
		u := newTestUmaskOn(t, mem, sles)

		setting := pamSetting(t, u)
		require.NotNil(t, setting)
		assert.Equal(t, "default-login", setting.Source.Data)
		assert.Equal(t, "0027", setting.Octal.Data)
	})

	t.Run("no pam_umask.so to probe", func(t *testing.T) {
		// Synthetic: without a pam_umask.so to probe, /etc/login.defs alone
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/usr/sbin/useradd", useradd)
		writeMemFSFile(t, mem, "/etc/login.defs", []byte("UMASK 022\n"))
		writeMemFSFile(t, mem, "/etc/login.defs.d/60-umask.defs", []byte("UMASK 077\n"))
		writeMemFSFile(t, mem, "/etc/pam.d/common-session", []byte("session optional pam_umask.so\n"))
		u := newTestUmaskOn(t, mem, sles)

		setting := pamSetting(t, u)
		require.NotNil(t, setting)
		assert.Equal(t, "0022", setting.Octal.Data)
	})
}

// SUSE reads the packaged /usr/etc/profile.d files unless /etc/profile.d has
// one of the same name, and /usr/etc/bash.bashrc when /etc has none.
func TestUmaskVendorFiles(t *testing.T) {
	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, "/usr/etc/login.defs", []byte("UMASK 022\n"))
	writeMemFSFile(t, mem, "/usr/etc/profile.d/a.sh", []byte("umask 022\n"))
	writeMemFSFile(t, mem, "/usr/etc/profile.d/b.sh", []byte("umask 002\n"))
	writeMemFSFile(t, mem, "/etc/profile.d/b.sh", []byte("umask 077\n"))
	writeMemFSFile(t, mem, "/usr/etc/bash.bashrc", []byte("umask 027\n"))
	u := newTestUmask(t, mem)

	assert.Equal(t, []umaskSettingSummary{
		{Source: "login.defs", Path: "/usr/etc/login.defs", Line: 1, Value: "022", Octal: "0022"},
		{Source: "shell", Path: "/usr/etc/profile.d/a.sh", Line: 1, Value: "022", Octal: "0022"},
		{Source: "shell", Path: "/etc/profile.d/b.sh", Line: 1, Value: "077", Octal: "0077"},
		{Source: "shell", Path: "/usr/etc/bash.bashrc", Line: 1, Value: "027", Octal: "0027"},
	}, umaskSettings(t, u))
}

func TestUmaskLocalFiles(t *testing.T) {
	sles := &inventory.Platform{Name: "sles", Family: []string{"suse", "linux", "unix", "os"}}

	t.Run("not sourced", func(t *testing.T) {
		// Measured: Ubuntu 26.10 and CentOS Stream 10, no file names
		// /etc/profile.local; with `umask 077` only there, `su - user -c
		// umask` prints 0002 (Ubuntu) and 0022 (CentOS)
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/etc/profile", []byte("# /etc/profile: system-wide .profile file\nif [ -d /etc/profile.d ]; then\n  for i in /etc/profile.d/*.sh; do . $i; done\nfi\n"))
		writeMemFSFile(t, mem, "/etc/bash.bashrc", []byte("[ -z \"$PS1\" ] && return\n"))
		writeMemFSFile(t, mem, "/etc/profile.local", []byte("umask 077\n"))
		writeMemFSFile(t, mem, "/etc/bash.bashrc.local", []byte("umask 077\n"))
		u := newTestUmask(t, mem)
		assert.Empty(t, umaskSettings(t, u))
	})

	t.Run("sourced by SUSE's profile and bash.bashrc", func(t *testing.T) {
		// Measured: the lines of SLES 16.0 and 16.1 /etc/profile (4, 305) and
		// /etc/bash.bashrc (4, 430) that name the files
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/etc/profile", []byte("# will be lost during system upgrades. Instead use /etc/profile.local for\n    test -s /etc/profile.local && . /etc/profile.local\n"))
		writeMemFSFile(t, mem, "/etc/bash.bashrc", []byte("# will be lost during system upgrades.  Instead use /etc/bash.bashrc.local\nbash) test -s /etc/bash.bashrc.local && . /etc/bash.bashrc.local ;;\n"))
		writeMemFSFile(t, mem, "/etc/profile.local", []byte("umask 077\n"))
		writeMemFSFile(t, mem, "/etc/bash.bashrc.local", []byte("umask 027\n"))
		u := newTestUmaskOn(t, mem, sles)
		assert.Equal(t, []umaskSettingSummary{
			{Source: "shell", Path: "/etc/profile.local", Line: 1, Value: "077", Octal: "0077"},
			{Source: "shell", Path: "/etc/bash.bashrc.local", Line: 1, Value: "027", Octal: "0027"},
		}, umaskSettings(t, u))
	})

	t.Run("no profile or bash.bashrc", func(t *testing.T) {
		// Synthetic: a minimal image with neither parent file; nothing can
		// source the .local files, and the missing parents are not an error
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/etc/profile.local", []byte("umask 077\n"))
		writeMemFSFile(t, mem, "/etc/bash.bashrc.local", []byte("umask 027\n"))
		writeMemFSFile(t, mem, "/etc/profile.d/a.sh", []byte("umask 022\n"))
		u := newTestUmaskOn(t, mem, sles)
		assert.Equal(t, []umaskSettingSummary{
			{Source: "shell", Path: "/etc/profile.d/a.sh", Line: 1, Value: "022", Octal: "0022"},
		}, umaskSettings(t, u))
	})
}

func TestShellSourcesFile(t *testing.T) {
	// Measured: SLES 16.0 /etc/profile line 305
	assert.True(t, shellSourcesFile("    test -s /etc/profile.local && . /etc/profile.local\n", "/etc/profile.local"))
	// Measured: SLES 16.0 /etc/profile line 4, a comment
	assert.False(t, shellSourcesFile("# will be lost during system upgrades. Instead use /etc/profile.local for\n", "/etc/profile.local"))
	// Synthetic: no line names the file, or the content is empty
	assert.False(t, shellSourcesFile(". /etc/profile.d/sh.local\n", "/etc/profile.local"))
	assert.False(t, shellSourcesFile("", "/etc/profile.local"))
	// Synthetic: a line that names the file without sourcing it
	assert.False(t, shellSourcesFile("PROFILE_LOCAL=/etc/profile.local\n", "/etc/profile.local"))
	assert.False(t, shellSourcesFile("test -s /etc/profile.local\n", "/etc/profile.local"))
	// Synthetic: other ways a shell sources it
	assert.True(t, shellSourcesFile("if [ -r /etc/profile.local ]; then source \"/etc/profile.local\"; fi\n", "/etc/profile.local"))
	assert.True(t, shellSourcesFile("[ -s /etc/profile.local ]&&. /etc/profile.local\n", "/etc/profile.local"))
}

func TestUmaskPamOptions(t *testing.T) {
	value, usergroups := umaskPamOptions([]string{"debug", "umask=0022", "UserGroups", "umask=0077"}, false)
	assert.Equal(t, "0077", value, "the last umask= wins")
	assert.True(t, usergroups, "options are case-insensitive")

	value, usergroups = umaskPamOptions([]string{"silent"}, false)
	assert.Equal(t, "", value)
	assert.False(t, usergroups)

	_, usergroups = umaskPamOptions([]string{"silent"}, true)
	assert.True(t, usergroups, "the default the module was built with")

	_, usergroups = umaskPamOptions([]string{"NoUserGroups"}, true)
	assert.False(t, usergroups, "nousergroups turns the built-in default off")
}

// ubuntuPamUmaskSystem writes the pam_umask.so and libpam-modules package of
// Ubuntu 27.04 into mem.
// Measured: Ubuntu 27.04 daily, 2026-12-10, Linux-PAM 1.7.0-8ubuntu1 (the
// DT_NEEDED and .rodata strings of pam_umask.so, the Version of the
// libpam-modules stanza of /var/lib/dpkg/status).
func ubuntuPamUmaskSystem(t *testing.T, mem afero.Fs, version string) {
	t.Helper()
	writeMemFSFile(t, mem, "/lib/x86_64-linux-gnu/security/pam_umask.so", elftest.BuildFile(t, elftest.File{
		Needed: []string{"libpam.so.0", "libc.so.6"},
		Rodata: []string{"UMASK", "/etc/login.defs", "/etc/default/login", "USERGROUPS_ENAB"},
	}))
	writeMemFSFile(t, mem, "/lib/x86_64-linux-gnu/libpam.so.0", elftest.Build(t, "libaudit.so.1", "libc.so.6"))
	writeMemFSFile(t, mem, "/var/lib/dpkg/status", []byte("Package: libpam-modules\nStatus: install ok installed\nSource: pam\nVersion: "+version+"\n\n"))
}

func umaskPamUsergroups(t *testing.T, u *mqlUmask) []bool {
	t.Helper()
	pam := u.GetPam()
	require.NoError(t, pam.Error)
	var res []bool
	for _, raw := range pam.Data {
		res = append(res, raw.(*mqlUmaskPamModule).Usergroups.Data)
	}
	return res
}

func TestUmaskPamUsergroups(t *testing.T) {
	// one service with a pam_umask line per argument list
	service := []byte("session optional pam_umask.so\n" +
		"session optional pam_umask.so nousergroups\n" +
		"session optional pam_umask.so umask=0027\n" +
		"session optional pam_umask.so umask=0027 nousergroups\n" +
		"session optional pam_umask.so usergroups\n")

	t.Run("Ubuntu 27.04: built with usergroups on, no UMASK in login.defs", func(t *testing.T) {
		// Measured: Ubuntu 27.04 daily, 2026-12-10. /etc/login.defs sets
		// USERGROUPS_ENAB yes and no UMASK. pamtester open_session from
		// umask 0022, for a user whose primary group has its name: 0002,
		// 0022, 0007, 0027 (the last line was not run)
		mem := afero.NewMemMapFs()
		ubuntuPamUmaskSystem(t, mem, "1.7.0-8ubuntu1")
		writeMemFSFile(t, mem, "/etc/login.defs", []byte("USERGROUPS_ENAB yes\n"))
		writeMemFSFile(t, mem, "/etc/pam.d/mqlumask", service)
		assert.Equal(t, []bool{true, false, true, false, true}, umaskPamUsergroups(t, newTestUmask(t, mem)))
	})

	t.Run("Ubuntu: USERGROUPS_ENAB decides when login.defs sets UMASK", func(t *testing.T) {
		// Synthetic: Ubuntu's pam_umask_usergroups_from_login.defs.patch sets
		// usergroups from USERGROUPS_ENAB after the arguments are parsed,
		// when there is no umask= argument and login.defs sets UMASK (Ubuntu
		// 24.04's login.defs sets UMASK 022 and USERGROUPS_ENAB yes)
		mem := afero.NewMemMapFs()
		ubuntuPamUmaskSystem(t, mem, "1.5.3-5ubuntu5.7")
		writeMemFSFile(t, mem, "/etc/login.defs", []byte("UMASK 022\nUSERGROUPS_ENAB yes\n"))
		writeMemFSFile(t, mem, "/etc/pam.d/mqlumask", service)
		assert.Equal(t, []bool{true, true, true, false, true}, umaskPamUsergroups(t, newTestUmask(t, mem)),
			"nousergroups without umask= is overridden")

		mem = afero.NewMemMapFs()
		ubuntuPamUmaskSystem(t, mem, "1.5.3-5ubuntu5.7")
		writeMemFSFile(t, mem, "/etc/login.defs", []byte("UMASK 022\nUSERGROUPS_ENAB no\n"))
		writeMemFSFile(t, mem, "/etc/pam.d/mqlumask", service)
		assert.Equal(t, []bool{false, false, true, false, false}, umaskPamUsergroups(t, newTestUmask(t, mem)),
			"usergroups without umask= is overridden")
	})

	t.Run("Ubuntu 22.04: built with usergroups off", func(t *testing.T) {
		// Synthetic: Linux-PAM 1.4.0-11ubuntu2.8 has the patch and is built
		// without --enable-usergroups (its debian/rules)
		mem := afero.NewMemMapFs()
		ubuntuPamUmaskSystem(t, mem, "1.4.0-11ubuntu2.8")
		writeMemFSFile(t, mem, "/etc/login.defs", []byte("UMASK 022\nUSERGROUPS_ENAB yes\n"))
		writeMemFSFile(t, mem, "/etc/pam.d/mqlumask", service)
		assert.Equal(t, []bool{true, true, false, false, true}, umaskPamUsergroups(t, newTestUmask(t, mem)))
	})
}

func TestIsUmaskModule(t *testing.T) {
	assert.True(t, isUmaskModule("pam_umask.so"))
	assert.True(t, isUmaskModule("/lib/x86_64-linux-gnu/security/pam_umask.so"))
	assert.False(t, isUmaskModule("pam_unix.so"))
	assert.False(t, isUmaskModule("pam_umask.so.bak"))
}

// Measured: /etc/security/user of AIX 7.3 TL4 SP2 (aix/testdata), whose
// default stanza sets umask = 022 on line 17 and the esaadmin stanza
// umask = 22 on line 98. lsuser -a umask on AIX 7.1, 7.2 and 7.3 prints the
// default as 22, and a login shell's umask prints 022.
func TestUmaskAixSecurityUser(t *testing.T) {
	user, err := os.ReadFile("aix/testdata/security_user_aix73.txt")
	require.NoError(t, err)
	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, "/etc/security/user", user)
	writeMemFSFile(t, mem, "/etc/profile", []byte("export PATH\n"))
	u := newTestUmaskOn(t, mem, aixPlatform)

	assert.Equal(t, []umaskSettingSummary{
		{Source: "aix-security-user", Path: "/etc/security/user", Line: 17, Value: "022", Octal: "0022"},
	}, umaskSettings(t, u))
	ld := u.GetLoginDefs()
	require.NoError(t, ld.Error)
	assert.Nil(t, ld.Data, "AIX has no login.defs")

	// Synthetic: the same /etc/security/user on a Linux host is not read;
	// no Linux target has one.
	linux := newTestUmask(t, mem)
	assert.Empty(t, umaskSettings(t, linux))
}

func TestUmaskFreeBSD(t *testing.T) {
	// Measured: /etc/login.conf and /root/.cshrc of FreeBSD 14.3, from the
	// release/14.3.0 tag of the source tree; its /etc/csh.cshrc sets no umask
	loginConf, err := os.ReadFile("umask/testdata/freebsd14-login.conf")
	require.NoError(t, err)
	rootCshrc, err := os.ReadFile("umask/testdata/freebsd14-root-cshrc")
	require.NoError(t, err)
	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, "/etc/login.conf", loginConf)
	writeMemFSFile(t, mem, "/etc/csh.cshrc", []byte("#\n# System-wide .cshrc file for csh(1).\n"))
	writeMemFSFile(t, mem, "/root/.cshrc", rootCshrc)
	writeMemFSFile(t, mem, "/etc/passwd", []byte("root:*:0:0:Charlie &:/root:/bin/sh\n"))

	u := newTestUmaskOn(t, mem, freebsdPlatform)
	assert.Equal(t, []umaskSettingSummary{
		{Source: "login.conf", Path: "/etc/login.conf", Line: 50, Value: "022", Octal: "0022", LoginClass: "default"},
	}, umaskSettings(t, u))

	t.Run("user", func(t *testing.T) {
		rt := memFSRuntimeOn(t, mem, freebsdPlatform)
		args, _, err := initUmask(rt, map[string]*llx.RawData{"user": llx.StringData("root")})
		require.NoError(t, err)
		raw, err := CreateResource(rt, "umask", args)
		require.NoError(t, err)
		// csh reads `umask 22` as octal
		assert.Equal(t, []umaskSettingSummary{
			{Source: "login.conf", Path: "/etc/login.conf", Line: 50, Value: "022", Octal: "0022", LoginClass: "default"},
			{Source: "user", Path: "/root/.cshrc", Line: 19, Value: "22", Octal: "0022"},
		}, umaskSettings(t, raw.(*mqlUmask)))
	})
}

// Synthetic: decimal and invalid login.conf values, a user's ~/.login_conf,
// and csh files on Linux; no target showed these.
func TestUmaskLoginConfAndCsh(t *testing.T) {
	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, "/etc/login.conf", []byte("default:\\\n\t:umask=27:\n\nstaff:\\\n\t:umask=inherit:\\\n\t:tc=default:\n\nstrict:umask=077:umask=022:\n"))
	writeMemFSFile(t, mem, "/etc/csh.cshrc", []byte("if ( `umask` == 0 ) then\n    umask 022\nendif\numask u=rwx\n"))
	writeMemFSFile(t, mem, "/etc/csh.login", []byte("umask 077\n"))
	writeMemFSFile(t, mem, "/etc/profile", []byte("umask 027\n"))
	writeMemFSFile(t, mem, "/etc/passwd", []byte("alice:x:1000:1000::/home/alice:/bin/tcsh\n"))
	writeMemFSFile(t, mem, "/home/alice/.login_conf", []byte("me:\\\n\t:umask=077:\n"))
	writeMemFSFile(t, mem, "/home/alice/.profile", []byte("umask 022\n"))
	writeMemFSFile(t, mem, "/home/alice/.tcshrc", []byte("umask 002\n"))

	rt := memFSRuntimeOn(t, mem, freebsdPlatform)
	args, _, err := initUmask(rt, map[string]*llx.RawData{"user": llx.StringData("alice")})
	require.NoError(t, err)
	raw, err := CreateResource(rt, "umask", args)
	require.NoError(t, err)
	u := raw.(*mqlUmask)

	assert.Equal(t, []umaskSettingSummary{
		// 27 has no leading zero: decimal, the mask 0033
		{Source: "login.conf", Path: "/etc/login.conf", Line: 2, Value: "27", Octal: "0033", LoginClass: "default"},
		{Source: "login.conf", Path: "/etc/login.conf", Line: 5, Value: "inherit", LoginClass: "staff"},
		// two capabilities on one line are two settings, not one cached twice
		{Source: "login.conf", Path: "/etc/login.conf", Line: 8, Value: "077", Octal: "0077", LoginClass: "strict"},
		{Source: "login.conf", Path: "/etc/login.conf", Line: 8, Value: "022", Octal: "0022", LoginClass: "strict"},
		{Source: "shell", Path: "/etc/profile", Line: 1, Value: "027", Octal: "0027"},
		{Source: "csh", Path: "/etc/csh.cshrc", Line: 2, Value: "022", Octal: "0022", Conditional: true},
		// the csh umask builtin takes no symbolic mask
		{Source: "csh", Path: "/etc/csh.cshrc", Line: 4, Value: "u=rwx"},
		{Source: "csh", Path: "/etc/csh.login", Line: 1, Value: "077", Octal: "0077"},
		{Source: "user", Path: "/home/alice/.login_conf", Line: 2, Value: "077", Octal: "0077", LoginClass: "me"},
		{Source: "user", Path: "/home/alice/.profile", Line: 1, Value: "022", Octal: "0022"},
		{Source: "user", Path: "/home/alice/.tcshrc", Line: 1, Value: "002", Octal: "0002"},
	}, umaskSettings(t, u))

	files := u.GetFiles()
	require.NoError(t, files.Error)
	var paths []string
	for _, f := range files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	assert.Equal(t, []string{
		"/etc/login.conf", "/etc/profile", "/etc/csh.cshrc", "/etc/csh.login",
		"/home/alice/.login_conf", "/home/alice/.profile", "/home/alice/.tcshrc",
	}, paths)
}

func TestAixUmaskAssignments(t *testing.T) {
	user, err := os.ReadFile("aix/testdata/security_user_aix73.txt")
	require.NoError(t, err)

	// Measured: AIX 7.3 TL4 SP2, see TestUmaskAixSecurityUser
	got, err := aixUmaskAssignments(string(user), "")
	require.NoError(t, err)
	assert.Equal(t, []umask.Assignment{{Line: 17, Value: "022"}}, got)

	got, err = aixUmaskAssignments(string(user), "esaadmin")
	require.NoError(t, err)
	assert.Equal(t, []umask.Assignment{{Line: 17, Value: "022"}, {Line: 98, Value: "22"}}, got,
		"the user's stanza comes after the default it overrides")

	got, err = aixUmaskAssignments(string(user), "root")
	require.NoError(t, err)
	assert.Equal(t, []umask.Assignment{{Line: 17, Value: "022"}}, got, "root sets no umask of its own")

	// Synthetic: no default umask, as on a host where it was removed
	got, err = aixUmaskAssignments("default:\n\tadmin = false\n", "")
	require.NoError(t, err)
	assert.Empty(t, got)
}
