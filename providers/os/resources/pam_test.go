// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/fs"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/filesfind"
	"go.mondoo.com/mql/providers/os/resources/internal/elftest"
	"go.mondoo.com/mql/utils/syncx"
)

// newPamRuntimeWithFiles builds a runtime backed by a mock filesystem whose
// files have the given contents, so the full files -> entries pipeline runs.
func newPamRuntimeWithFiles(t *testing.T, files map[string]string) *plugin.Runtime {
	t.Helper()

	fileData := map[string]*mock.MockFileData{}
	for path, content := range files {
		fileData[path] = &mock.MockFileData{Path: path, Content: content}
	}

	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "arch", Family: []string{"arch", "linux"}},
	}, mock.WithData(&mock.TomlData{Files: fileData}))
	require.NoError(t, err)

	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

// newPamEntry builds a parsed service-entry resource directly for unit tests.
func newPamEntry(pamType, control, module string, options []any) *mqlPamConfServiceEntry {
	set := plugin.StateIsSet
	return &mqlPamConfServiceEntry{
		PamType: plugin.TValue[string]{Data: pamType, State: set},
		Control: plugin.TValue[string]{Data: control, State: set},
		Module:  plugin.TValue[string]{Data: module, State: set},
		Options: plugin.TValue[[]any]{Data: options, State: set},
	}
}

// newPamRuntime builds a runtime backed by a mock filesystem containing the
// given files, so pam.conf.exists can be exercised for both the present and
// absent cases without disturbing the shared LinuxMock recording.
func newPamRuntime(t *testing.T, files ...string) *plugin.Runtime {
	t.Helper()

	fileData := map[string]*mock.MockFileData{}
	for _, f := range files {
		fileData[f] = &mock.MockFileData{Path: f}
	}

	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "arch", Family: []string{"arch", "linux"}},
	}, mock.WithData(&mock.TomlData{Files: fileData}))
	require.NoError(t, err)

	return &plugin.Runtime{
		Connection: conn,
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

func TestPamConfExists(t *testing.T) {
	t.Run("true when /etc/pam.conf is present", func(t *testing.T) {
		pam := &mqlPamConf{MqlRuntime: newPamRuntime(t, "/etc/pam.conf")}
		got, err := pam.exists()
		require.NoError(t, err)
		assert.True(t, got)
	})

	t.Run("true when the /etc/pam.d directory is present", func(t *testing.T) {
		pam := &mqlPamConf{MqlRuntime: newPamRuntime(t, "/etc/pam.d")}
		got, err := pam.exists()
		require.NoError(t, err)
		assert.True(t, got)
	})

	t.Run("false without erroring when no PAM config is present", func(t *testing.T) {
		pam := &mqlPamConf{MqlRuntime: newPamRuntime(t)}
		got, err := pam.exists()
		require.NoError(t, err)
		assert.False(t, got)
	})
}

// Synthetic: /etc/pam.d answers exists, so libpam, which is read only to
// find the vendor directories, is not opened.
func TestPamConfExistsSkipsLibpamWhenPamDExists(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, mem.MkdirAll(defaultPamDir, 0o755))
	writeMemFSFile(t, mem, "/usr/lib64/libpam.so.0", []byte("not read"))
	counting := &pathCountingFs{Fs: mem, path: "/usr/lib64/libpam.so.0"}

	pam := &mqlPamConf{MqlRuntime: memFSRuntime(t, counting)}
	got, err := pam.exists()
	require.NoError(t, err)
	assert.True(t, got)
	assert.Equal(t, int32(0), counting.opens.Load())
}

func TestPamConfPrefersPamDirOverPamConf(t *testing.T) {
	// When /etc/pam.d exists, Linux-PAM ignores /etc/pam.conf entirely. Our
	// parsing must do the same: only the pam.d files are read, and a service
	// defined only in /etc/pam.conf must not appear.
	findCmd := filesfind.BuildFilesFindCmd(defaultPamDir, false, "file", "", 0, "", nil, filesfind.FindFlavor{GNU: true}, nil)
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "arch", Family: []string{"arch", "linux", "unix"}},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			defaultPamDir:         {Path: defaultPamDir, StatData: mock.FileInfo{Mode: os.ModeDir | 0o755}},
			defaultPamDir + "/su": {Path: defaultPamDir + "/su", Content: "auth required pam_wheel.so use_uid\n"},
			defaultPamConf:        {Path: defaultPamConf, Content: "login auth required pam_unix.so\n"},
		},
		Commands: map[string]*mock.Command{
			"find --version": {Stdout: "find (GNU findutils) 4.9.0\n"},
			findCmd:          {Stdout: defaultPamDir + "/su\n"},
		},
	}))
	require.NoError(t, err)
	rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	pam := &mqlPamConf{MqlRuntime: rt}

	files := pam.GetFiles()
	require.NoError(t, files.Error)
	paths := make([]string, 0, len(files.Data))
	for _, f := range files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	assert.Equal(t, []string{defaultPamDir + "/su"}, paths,
		"only /etc/pam.d files are read; /etc/pam.conf is ignored")

	entries := pam.GetEntries()
	require.NoError(t, entries.Error)
	_, hasPamDirService := entries.Data[defaultPamDir+"/su"]
	assert.True(t, hasPamDirService, "the pam.d service is parsed")
	_, hasPamConfService := entries.Data["login"]
	assert.False(t, hasPamConfService,
		"the /etc/pam.conf service must not be parsed while /etc/pam.d exists")
}

func TestPamConfServiceModules(t *testing.T) {
	svc := &mqlPamConfService{
		MqlRuntime: newPamRuntime(t),
		Name:       plugin.TValue[string]{Data: "su", State: plugin.StateIsSet},
		Entries: plugin.TValue[[]any]{Data: []any{
			newPamEntry("auth", "required", "pam_wheel.so", []any{"use_uid", "group=sugroup"}),
			newPamEntry("auth", "required", "pam_unix.so", []any{}),
		}, State: plugin.StateIsSet},
	}

	mods, err := svc.modules()
	require.NoError(t, err)

	wheel, ok := mods["pam_wheel"].(*mqlPamModule)
	require.True(t, ok, "pam_wheel keyed by canonical name (no .so)")
	assert.True(t, wheel.Enabled.Data)
	assert.Equal(t, "sugroup", wheel.Params.Data["group"])
	assert.Equal(t, "", wheel.Params.Data["use_uid"], "bare flag present as empty string")
	// Scoped cache key so a per-service module never collides with the global
	// pam.module aggregation across all services.
	assert.Equal(t, "pam.module/su/pam_wheel", wheel.__id)

	_, hasUnix := mods["pam_unix"]
	assert.True(t, hasUnix)
}

func TestPamConfServiceMissing(t *testing.T) {
	// No PAM configuration on the host: the service resolves to an empty husk
	// rather than erroring, so audits guarded by pam.conf.exists stay clean.
	args, res, err := initPamConfService(newPamRuntime(t), map[string]*llx.RawData{
		"name": llx.StringData("su"),
	})
	require.NoError(t, err)
	require.Nil(t, res)
	assert.Equal(t, "su", args["name"].Value)
	assert.Equal(t, "", args["path"].Value)
	assert.Empty(t, args["entries"].Value)
}

func TestPamConfSingleFile(t *testing.T) {
	// Legacy single-file /etc/pam.conf: every line is prefixed with the
	// service name. With no /etc/pam.d directory present, files() falls back
	// to this file and entries() must split off the service column.
	content := strings.Join([]string{
		"# legacy single-file pam.conf",
		"su    auth required pam_wheel.so use_uid group=sugroup",
		"su    auth required pam_unix.so",
		"sshd  auth required pam_unix.so",
		"",
	}, "\n")
	rt := newPamRuntimeWithFiles(t, map[string]string{"/etc/pam.conf": content})

	pam := &mqlPamConf{MqlRuntime: rt}
	entries := pam.GetEntries()
	require.NoError(t, entries.Error)

	// Keyed by service name (not the file path), one service per first column.
	suList, ok := entries.Data["su"].([]any)
	require.True(t, ok, "entries keyed by service name 'su'")
	assert.Len(t, suList, 2)
	_, hasSshd := entries.Data["sshd"]
	assert.True(t, hasSshd)
	assert.Equal(t, "auth", suList[0].(*mqlPamConfServiceEntry).PamType.Data,
		"service column stripped, not misparsed as pamType")

	// pam.conf.service resolves the single-file service and reports the
	// source file as its path. Run the init hook (as the executor does) then
	// create from the resolved args.
	args, _, err := initPamConfService(rt, map[string]*llx.RawData{
		"name": llx.StringData("su"),
	})
	require.NoError(t, err)
	res, err := CreateResource(rt, "pam.conf.service", args)
	require.NoError(t, err)
	svc := res.(*mqlPamConfService)
	assert.Equal(t, "/etc/pam.conf", svc.GetPath().Data)

	mods := svc.GetModules()
	require.NoError(t, mods.Error)
	wheel, ok := mods.Data["pam_wheel"].(*mqlPamModule)
	require.True(t, ok)
	assert.True(t, wheel.Enabled.Data)
	assert.Equal(t, "sugroup", wheel.Params.Data["group"])
	assert.Equal(t, "", wheel.Params.Data["use_uid"])
}

func TestPamConfSkipsMalformedLine(t *testing.T) {
	// A single malformed line (too few fields for pam.ParseLine to accept)
	// must not abort parsing of the whole configuration. The bad line is
	// skipped and the valid entries around it are still returned, matching how
	// the other config parsers in this package (modprobe, rsyslog) behave.
	content := strings.Join([]string{
		"su auth required pam_env.so",
		"su auth required", // malformed: only two fields after the service column
		"su account required pam_permit.so",
		"",
	}, "\n")
	rt := newPamRuntimeWithFiles(t, map[string]string{"/etc/pam.conf": content})

	pam := &mqlPamConf{MqlRuntime: rt}
	entries := pam.GetEntries()
	require.NoError(t, entries.Error, "malformed line must not fail the whole parse")

	suList, ok := entries.Data["su"].([]any)
	require.True(t, ok, "expected entries for service 'su'")
	require.Len(t, suList, 2, "the two valid lines survive; the malformed one is skipped")

	modules := []string{
		suList[0].(*mqlPamConfServiceEntry).Module.Data,
		suList[1].(*mqlPamConfServiceEntry).Module.Data,
	}
	assert.ElementsMatch(t, []string{"pam_env.so", "pam_permit.so"}, modules)
}

func TestPamConfServiceEntryParams(t *testing.T) {
	se := &mqlPamConfServiceEntry{}

	t.Run("key=value and bare flags", func(t *testing.T) {
		got, err := se.params([]any{"use_uid", "group=wheel"})
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"use_uid": "", "group": "wheel"}, got)
	})

	t.Run("duplicate keys: last occurrence wins", func(t *testing.T) {
		got, err := se.params([]any{"group=wheel", "group=admin"})
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"group": "admin"}, got)
	})

	t.Run("no options yields an empty map", func(t *testing.T) {
		got, err := se.params([]any{})
		require.NoError(t, err)
		assert.Equal(t, map[string]any{}, got)
	})
}

func TestCanonicalizePamModuleName(t *testing.T) {
	cases := []struct {
		in       string
		expected string
	}{
		{"pam_unix.so", "pam_unix"},
		{"/lib/security/pam_faillock.so", "pam_faillock"},
		{"pam_unix", "pam_unix"},
		{"/lib64/security/pam_pwquality.so", "pam_pwquality"},
		{"", ""},
		{"pam_faillock", "pam_faillock"},
	}

	for _, tc := range cases {
		t.Run(tc.in, func(t *testing.T) {
			assert.Equal(t, tc.expected, canonicalizePamModuleName(tc.in))
		})
	}
}

func TestAggregatePamParams(t *testing.T) {
	t.Run("single entry simple key=value", func(t *testing.T) {
		got := aggregatePamParams([]any{"deny=5"})
		assert.Equal(t, map[string]any{"deny": "5"}, got)
	})

	t.Run("last-write-wins across entries", func(t *testing.T) {
		got := aggregatePamParams(
			[]any{"deny=3"},
			[]any{"deny=5"},
		)
		assert.Equal(t, map[string]any{"deny": "5"}, got)
	})

	t.Run("bare option recorded as existence marker", func(t *testing.T) {
		got := aggregatePamParams([]any{"use_authtok"})
		assert.Equal(t, map[string]any{"use_authtok": ""}, got)
	})

	t.Run("mixed bare and key=value", func(t *testing.T) {
		got := aggregatePamParams([]any{"use_authtok", "deny=5", "unlock_time=900"})
		assert.Equal(t, map[string]any{
			"use_authtok": "",
			"deny":        "5",
			"unlock_time": "900",
		}, got)
	})

	t.Run("case-normalized keys", func(t *testing.T) {
		got := aggregatePamParams([]any{"Deny=5"})
		assert.Equal(t, map[string]any{"deny": "5"}, got)
	})

	t.Run("empty input produces empty map", func(t *testing.T) {
		got := aggregatePamParams()
		assert.Equal(t, map[string]any{}, got)
	})

	t.Run("value contains equals sign is preserved", func(t *testing.T) {
		// Bracketed forms like `default=die` aren't options — they live in
		// the control column — but if a value itself contains an `=`, we
		// keep everything after the first `=` as the value.
		got := aggregatePamParams([]any{"group=admin,wheel"})
		assert.Equal(t, map[string]any{"group": "admin,wheel"}, got)
	})

	t.Run("multi-list aggregation in order", func(t *testing.T) {
		got := aggregatePamParams(
			[]any{"unlock_time=600", "deny=3"},
			[]any{"deny=5", "even_deny_root"},
		)
		assert.Equal(t, map[string]any{
			"unlock_time":    "600",
			"deny":           "5",
			"even_deny_root": "",
		}, got)
	})
}

func TestIsPamControlEnabled(t *testing.T) {
	cases := []struct {
		control  string
		expected bool
	}{
		{"required", true},
		{"requisite", true},
		{"sufficient", true},
		{"optional", true},
		{"substack", true},
		{"include", true},
		// pam-auth-update's pam_unix line on Debian and Ubuntu: a success
		// jumps, so the module decides the outcome.
		{"[success=2 default=ignore]", true},
		{"[success=1 default=ignore]", true},
		{"[success=done new_authtok_reqd=done default=ignore]", true},
		// authselect on Rocky Linux 9
		{"[default=1 ignore=ignore success=ok]", true},
		{"[default=bad success=ok user_unknown=ignore]", true},
		{"[default=1]", true},
		{"[default=die]", true},
		{"[success=ok default=bad]", true},
		// every return value ignored
		{"[default=ignore]", false},
		{"[success=ignore default=ignore]", false},
		{"[DEFAULT=IGNORE]", false},
		{"[default=skip]", false},
		// a value the control does not name counts as bad
		{"[success=ignore]", true},
		{"", false},
	}

	for _, tc := range cases {
		t.Run(tc.control, func(t *testing.T) {
			assert.Equal(t, tc.expected, isPamControlEnabled(tc.control))
		})
	}
}

// newPamDirRuntime builds a runtime whose /etc/pam.d directory contains a
// single "su" service, alongside a legacy /etc/pam.conf. It mirrors the mock
// wiring of TestPamConfPrefersPamDirOverPamConf so the path-selected and the
// default form can be compared against the same host.
func newPamDirRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()

	findCmd := filesfind.BuildFilesFindCmd(defaultPamDir, false, "file", "", 0, "", nil, filesfind.FindFlavor{GNU: true}, nil)
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "arch", Family: []string{"arch", "linux", "unix"}},
	}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			defaultPamDir:         {Path: defaultPamDir, StatData: mock.FileInfo{Mode: os.ModeDir | 0o755}},
			defaultPamDir + "/su": {Path: defaultPamDir + "/su", Content: "auth required pam_wheel.so use_uid\n"},
			defaultPamConf:        {Path: defaultPamConf, Content: "login auth required pam_unix.so\n"},
		},
		Commands: map[string]*mock.Command{
			"find --version": {Stdout: "find (GNU findutils) 4.9.0\n"},
			findCmd:          {Stdout: defaultPamDir + "/su\n"},
		},
	}))
	require.NoError(t, err)

	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

func pamPaths(t *testing.T, res plugin.Resource) []string {
	t.Helper()
	files := res.(*mqlPamConf).GetFiles()
	require.NoError(t, files.Error)
	paths := make([]string, 0, len(files.Data))
	for _, f := range files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	return paths
}

func TestPamConfPathSelectsSingleFile(t *testing.T) {
	// pam.conf("<path>") used to set an arg named 'file', which pam.conf does
	// not have (only files []file), so every parameterized use failed with
	// "cannot set 'file' in resource 'pam.conf', field not found".
	rt := newPamDirRuntime(t)

	res, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{
		"path": llx.StringData(defaultPamConf),
	})
	require.NoError(t, err)
	assert.Equal(t, []string{defaultPamConf}, pamPaths(t, res),
		"a path-selected pam.conf reads exactly the requested file")

	// The legacy single-file layout still parses: entries are keyed by the
	// service column rather than the file path.
	entries := res.(*mqlPamConf).GetEntries()
	require.NoError(t, entries.Error)
	_, hasLogin := entries.Data["login"]
	assert.True(t, hasLogin, "the /etc/pam.conf 'login' service is parsed")
}

func TestPamConfPathDoesNotHijackDefault(t *testing.T) {
	// The parameterized form must not change what the bare pam.conf reads,
	// and the two must not share a cache key.
	rt := newPamDirRuntime(t)

	selected, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{
		"path": llx.StringData(defaultPamConf),
	})
	require.NoError(t, err)

	bare, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{})
	require.NoError(t, err)

	assert.Equal(t, []string{defaultPamDir + "/su"}, pamPaths(t, bare),
		"the bare form still enumerates /etc/pam.d and ignores /etc/pam.conf")
	assert.Equal(t, []string{defaultPamConf}, pamPaths(t, selected))
	assert.NotEqual(t, bare.MqlID(), selected.MqlID(),
		"a path-selected pam.conf must not collide with the default instance")
}

func TestPamConfPathMissingFile(t *testing.T) {
	// A path that does not exist still constructs; the absence surfaces as
	// exists == false rather than as an error, so guarded audits stay clean.
	rt := newPamRuntime(t)

	res, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{
		"path": llx.StringData("/etc/pam.d/does-not-exist"),
	})
	require.NoError(t, err)

	exists := res.(*mqlPamConf).GetExists()
	require.NoError(t, exists.Error)
	assert.False(t, exists.Data)
}

// newPamVendorRuntime builds a runtime whose per-service PAM directories hold
// the given service files (path -> content). Every directory named by a key
// is created, and the find listing for it is recorded so getSortedPathFiles
// enumerates it. A legacy /etc/pam.conf is always present, so tests can prove
// it stays ignored in directory mode.
func newPamVendorRuntime(t *testing.T, services map[string]string) *plugin.Runtime {
	t.Helper()

	files := map[string]*mock.MockFileData{
		defaultPamConf: {Path: defaultPamConf, Content: "login auth required pam_unix.so\n"},
	}
	listings := map[string][]string{}
	for path, content := range services {
		files[path] = &mock.MockFileData{Path: path, Content: content}
		dir := filepath.Dir(path)
		listings[dir] = append(listings[dir], path)
	}
	commands := map[string]*mock.Command{
		"find --version": {Stdout: "find (GNU findutils) 4.9.0\n"},
	}
	for dir, paths := range listings {
		files[dir] = &mock.MockFileData{Path: dir, StatData: mock.FileInfo{Mode: os.ModeDir | 0o755}}
		findCmd := filesfind.BuildFilesFindCmd(dir, false, "file", "", 0, "", nil, filesfind.FindFlavor{GNU: true}, nil)
		commands[findCmd] = &mock.Command{Stdout: strings.Join(paths, "\n") + "\n"}
	}

	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "opensuse-leap", Family: []string{"suse", "linux", "unix"}},
	}, mock.WithData(&mock.TomlData{Files: files, Commands: commands}))
	require.NoError(t, err)

	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

func TestPamConfFallsBackToVendorDirs(t *testing.T) {
	// openSUSE Leap 16 ships su only as /usr/lib/pam.d/su. PAM loads the first
	// file named after the service across /etc/pam.d, /usr/lib/pam.d and
	// /usr/etc/pam.d, so an /etc/pam.d copy shadows the vendor one.
	rt := newPamVendorRuntime(t, map[string]string{
		"/etc/pam.d/login":     "auth required pam_faillock.so deny=3\n",
		"/usr/lib/pam.d/login": "auth required pam_unix.so\n",
		"/usr/lib/pam.d/su":    "auth required pam_wheel.so use_uid\n",
		"/usr/etc/pam.d/su":    "auth sufficient pam_rootok.so\n",
		"/usr/etc/pam.d/sshd":  "auth include common-auth\n",
	})

	res, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Equal(t, []string{
		"/etc/pam.d/login",
		"/usr/lib/pam.d/su",
		"/usr/etc/pam.d/sshd",
	}, pamPaths(t, res), "one file per service, first directory wins")

	entries := res.(*mqlPamConf).GetEntries()
	require.NoError(t, entries.Error)
	_, hasPamConfService := entries.Data["login"]
	assert.False(t, hasPamConfService,
		"/etc/pam.conf must not be parsed while a pam.d directory exists")

	svc, err := NewResource(rt, "pam.conf.service", map[string]*llx.RawData{
		"name": llx.StringData("su"),
	})
	require.NoError(t, err)
	su := svc.(*mqlPamConfService)
	assert.Equal(t, "/usr/lib/pam.d/su", su.Path.Data)
	mods := su.GetModules()
	require.NoError(t, mods.Error)
	wheel, ok := mods.Data["pam_wheel"].(*mqlPamModule)
	require.True(t, ok, "pam_wheel from the vendor su file is visible")
	assert.Equal(t, map[string]any{"use_uid": ""}, wheel.Params.Data)
	_, hasRootok := mods.Data["pam_rootok"]
	assert.False(t, hasRootok, "the shadowed /usr/etc/pam.d/su is not read")
}

func TestPamConfReadsLibpamVendorDir(t *testing.T) {
	// Measured: Alpine 3.25, linux-pam 1.7.3-r0. libpam.so.0 holds
	// /etc/pam.d/%s, /usr/lib/pam.d/%s and /usr/share/pam/pam.d/%s, and
	// pam_start("mqlsharevendor") authenticates with the file that exists only
	// in /usr/share/pam/pam.d, 2026-12-05
	libpam := elftest.BuildFile(t, elftest.File{
		Needed: []string{"libc.so.6"},
		Rodata: []string{"/etc/pam.d/%s", "/usr/lib/pam.d/%s", "/usr/share/pam/pam.d/%s"},
	})
	rt := newPamVendorRuntime(t, map[string]string{
		"/usr/lib/libpam.so.0":                string(libpam),
		"/etc/pam.d/mqltest":                  "auth required pam_unix.so\n",
		"/usr/lib/pam.d/login":                "auth include base-auth\n",
		"/usr/share/pam/pam.d/mqlsharevendor": "auth required pam_permit.so\n",
		// Synthetic: shadowed by /usr/lib/pam.d/login
		"/usr/share/pam/pam.d/login": "auth required pam_deny.so\n",
		// Synthetic: a vendor directory this libpam was not built with
		"/usr/etc/pam.d/notthislibpam": "auth required pam_deny.so\n",
	})

	res, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Equal(t, []string{
		"/etc/pam.d/mqltest",
		"/usr/lib/pam.d/login",
		"/usr/share/pam/pam.d/mqlsharevendor",
	}, pamPaths(t, res))

	svc, err := NewResource(rt, "pam.conf.service", map[string]*llx.RawData{
		"name": llx.StringData("mqlsharevendor"),
	})
	require.NoError(t, err)
	vendor := svc.(*mqlPamConfService)
	assert.Equal(t, "/usr/share/pam/pam.d/mqlsharevendor", vendor.Path.Data)
	require.Len(t, vendor.Entries.Data, 1)
	assert.Equal(t, "pam_permit.so", vendor.Entries.Data[0].(*mqlPamConfServiceEntry).Module.Data)
}

func TestPamConfVendorDirWithoutEtcPamD(t *testing.T) {
	// With no /etc/pam.d at all, PAM still runs in directory mode when a
	// vendor directory exists, and /etc/pam.conf stays ignored.
	rt := newPamVendorRuntime(t, map[string]string{
		"/usr/lib/pam.d/su": "auth required pam_wheel.so use_uid\n",
	})

	res, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{})
	require.NoError(t, err)
	pam := res.(*mqlPamConf)

	exists := pam.GetExists()
	require.NoError(t, exists.Error)
	assert.True(t, exists.Data)
	assert.Equal(t, []string{"/usr/lib/pam.d/su"}, pamPaths(t, res))
}

func TestPamConfPathSelectsVendorFile(t *testing.T) {
	// A path-selected vendor file is a per-service file, not the single-file
	// layout: its lines carry no leading service column.
	rt := newPamVendorRuntime(t, map[string]string{
		"/usr/lib/pam.d/su": "auth required pam_wheel.so use_uid\n",
	})

	res, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{
		"path": llx.StringData("/usr/lib/pam.d/su"),
	})
	require.NoError(t, err)
	entries := res.(*mqlPamConf).GetEntries()
	require.NoError(t, entries.Error)
	list, ok := entries.Data["/usr/lib/pam.d/su"].([]any)
	require.True(t, ok)
	require.Len(t, list, 1)
	assert.Equal(t, "pam_wheel.so", list[0].(*mqlPamConfServiceEntry).Module.Data)
}

func TestIsPamServiceDir(t *testing.T) {
	assert.True(t, isPamServiceDir("/etc/pam.d/su"))
	assert.True(t, isPamServiceDir("/usr/lib/pam.d/su"))
	assert.True(t, isPamServiceDir("/usr/etc/pam.d/su"))
	assert.True(t, isPamServiceDir("/usr/share/pam/pam.d/su"))
	assert.False(t, isPamServiceDir("/etc/pam.conf"))
	assert.False(t, isPamServiceDir("/etc/pam.d/sub/su"))
}

// stackModules returns "<file>:<module>" for every entry of a service's stack.
func stackModules(t *testing.T, rt *plugin.Runtime, name string) []string {
	t.Helper()
	res, err := NewResource(rt, "pam.conf.service", map[string]*llx.RawData{"name": llx.StringData(name)})
	require.NoError(t, err)
	stack := res.(*mqlPamConfService).GetStack()
	require.NoError(t, stack.Error)
	out := []string{}
	for _, e := range stack.Data {
		entry := e.(*mqlPamConfServiceEntry)
		out = append(out, filepath.Base(entry.Service.Data)+":"+entry.PamType.Data+":"+canonicalizePamModuleName(entry.Module.Data))
	}
	return out
}

// Debian 12 with openssh-server: sshd's authentication comes from
// common-auth through @include, which brings in every line of the file.
func TestPamConfServiceStackDebianInclude(t *testing.T) {
	rt := newPamVendorRuntime(t, map[string]string{
		"/etc/pam.d/sshd": `@include common-auth
account    required     pam_nologin.so
@include common-account
session    optional     pam_motd.so motd=/run/motd.dynamic
`,
		"/etc/pam.d/common-auth": `auth	requisite			pam_faillock.so preauth
auth	[success=2 default=ignore]	pam_unix.so try_first_pass
auth	[default=die]			pam_faillock.so authfail
auth	requisite			pam_deny.so
auth	required			pam_permit.so
`,
		"/etc/pam.d/common-account": `account	[success=1 new_authtok_reqd=done default=ignore]	pam_unix.so
account	requisite			pam_deny.so
account	required			pam_permit.so
`,
	})

	assert.Equal(t, []string{
		"common-auth:auth:pam_faillock",
		"common-auth:auth:pam_unix",
		"common-auth:auth:pam_faillock",
		"common-auth:auth:pam_deny",
		"common-auth:auth:pam_permit",
		"sshd:account:pam_nologin",
		"common-account:account:pam_unix",
		"common-account:account:pam_deny",
		"common-account:account:pam_permit",
		"sshd:session:pam_motd",
	}, stackModules(t, rt, "sshd"))

	res, err := NewResource(rt, "pam.conf.service", map[string]*llx.RawData{"name": llx.StringData("sshd")})
	require.NoError(t, err)
	sshd := res.(*mqlPamConfService)
	assert.Len(t, sshd.GetEntries().Data, 4, "entries stay the lines of the sshd file")

	mods := sshd.GetModules()
	require.NoError(t, mods.Error)
	unix, ok := mods.Data["pam_unix"].(*mqlPamModule)
	require.True(t, ok, "pam_unix reached through @include common-auth is a module of sshd")
	assert.True(t, unix.Enabled.Data, "[success=2 default=ignore] runs pam_unix")
	assert.Contains(t, mods.Data, "pam_faillock")
	assert.NotContains(t, mods.Data, "common-auth")
}

// Rocky Linux 9 with authselect: sshd uses `auth substack password-auth` and
// `<type> include`, which bring in only that type's lines. An @include inside
// an included file keeps the type it was included for, as Linux-PAM does.
func TestPamConfServiceStackTypeFilter(t *testing.T) {
	rt := newPamVendorRuntime(t, map[string]string{
		"/etc/pam.d/sshd": `auth       substack     password-auth
auth       include      postlogin
account    required     pam_nologin.so
account    include      password-auth
session    include      postlogin
`,
		"/etc/pam.d/password-auth": `auth        required                                     pam_env.so
auth        sufficient                                   pam_unix.so nullok
auth        required                                     pam_deny.so
account     required                                     pam_unix.so
password    sufficient                                   pam_unix.so sha512 shadow nullok use_authtok
-session    optional                                     pam_systemd.so
session     required                                     pam_unix.so
`,
		"/etc/pam.d/postlogin": `session     optional                   pam_umask.so silent
@include postlogin-extra
`,
		"/etc/pam.d/postlogin-extra": `auth        required                   pam_faildelay.so delay=4000000
session     optional                   pam_lastlog.so silent noupdate showfailed
`,
	})

	assert.Equal(t, []string{
		"password-auth:auth:pam_env",
		"password-auth:auth:pam_unix",
		"password-auth:auth:pam_deny",
		// auth include postlogin: the @include in postlogin only brings auth
		"postlogin-extra:auth:pam_faildelay",
		"sshd:account:pam_nologin",
		"password-auth:account:pam_unix",
		"postlogin:session:pam_umask",
		"postlogin-extra:session:pam_lastlog",
	}, stackModules(t, rt, "sshd"))

	res, err := NewResource(rt, "pam.conf.service", map[string]*llx.RawData{"name": llx.StringData("sshd")})
	require.NoError(t, err)
	mods := res.(*mqlPamConfService).GetModules()
	require.NoError(t, mods.Error)
	assert.NotContains(t, mods.Data, "password-auth", "an include line names a file, not a module")
	assert.NotContains(t, mods.Data, "postlogin")
	assert.NotContains(t, mods.Data, "pam_systemd", "session lines of password-auth are not included by sshd")

	conf, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{})
	require.NoError(t, err)
	all := conf.(*mqlPamConf).GetModules()
	require.NoError(t, all.Error)
	names := []string{}
	for _, m := range all.Data {
		names = append(names, m.(*mqlPamModule).Name.Data)
	}
	assert.Contains(t, names, "pam_systemd")
	assert.NotContains(t, names, "password-auth")
	assert.NotContains(t, names, "postlogin")
}

func TestPamConfServiceStackErrors(t *testing.T) {
	t.Run("missing include", func(t *testing.T) {
		// Linux-PAM fails the whole service when an included file is missing.
		rt := newPamVendorRuntime(t, map[string]string{
			"/etc/pam.d/login": "auth include system-auth\naccount required pam_unix.so\n",
		})
		res, err := NewResource(rt, "pam.conf.service", map[string]*llx.RawData{"name": llx.StringData("login")})
		require.NoError(t, err)
		stack := res.(*mqlPamConfService).GetStack()
		require.Error(t, stack.Error)
		assert.ErrorIs(t, stack.Error, llx.ErrNotFound)
		assert.ErrorContains(t, stack.Error, "/etc/pam.d/login:1")
		assert.ErrorContains(t, stack.Error, "system-auth")
	})

	t.Run("include cycle", func(t *testing.T) {
		rt := newPamVendorRuntime(t, map[string]string{
			"/etc/pam.d/a": "@include b\n",
			"/etc/pam.d/b": "auth required pam_unix.so\n@include a\n",
		})
		res, err := NewResource(rt, "pam.conf.service", map[string]*llx.RawData{"name": llx.StringData("a")})
		require.NoError(t, err)
		stack := res.(*mqlPamConfService).GetStack()
		require.Error(t, stack.Error)
		assert.ErrorContains(t, stack.Error, "nest more than 16 levels")
	})

	t.Run("include fan-out", func(t *testing.T) {
		rt := newPamVendorRuntime(t, map[string]string{
			"/etc/pam.d/a":     strings.Repeat("@include empty\n", pamMaxIncludes+1),
			"/etc/pam.d/empty": "# nothing\n",
		})
		res, err := NewResource(rt, "pam.conf.service", map[string]*llx.RawData{"name": llx.StringData("a")})
		require.NoError(t, err)
		stack := res.(*mqlPamConfService).GetStack()
		assert.ErrorContains(t, stack.Error, "more than 1000 PAM include lines")
	})

	t.Run("include of a device", func(t *testing.T) {
		conn, err := mock.New(0, &inventory.Asset{
			Platform: &inventory.Platform{Name: "arch", Family: []string{"arch", "linux", "unix"}},
		}, mock.WithData(&mock.TomlData{
			Files: map[string]*mock.MockFileData{
				"/etc/pam.d/su": {Path: "/etc/pam.d/su", Content: "auth include /dev/zero\n"},
				"/dev/zero":     {Path: "/dev/zero", StatData: mock.FileInfo{Mode: os.ModeDevice | os.ModeCharDevice | 0o666}},
			},
		}))
		require.NoError(t, err)
		p := &pamStack{runtime: &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}, entries: map[string]any{}}
		_, _, err = p.load("/dev/zero")
		assert.ErrorContains(t, err, "/dev/zero is not a regular file")
	})

	t.Run("oversized include", func(t *testing.T) {
		rt := newPamVendorRuntime(t, map[string]string{
			"/etc/pam.d/login": "auth include /srv/big\n",
			"/srv/big":         strings.Repeat("#", pamMaxIncludedFileSize+1),
		})
		res, err := NewResource(rt, "pam.conf.service", map[string]*llx.RawData{"name": llx.StringData("login")})
		require.NoError(t, err)
		stack := res.(*mqlPamConfService).GetStack()
		assert.ErrorContains(t, stack.Error, "/srv/big is larger than 1048576 bytes")
	})
}

// An include names a file anywhere when it is absolute, and a relative name
// resolves in the pam.d directories in PAM's order, so a vendor file under
// /usr/lib/pam.d is found when /etc/pam.d has none.
func TestPamConfServiceStackIncludeLookup(t *testing.T) {
	rt := newPamVendorRuntime(t, map[string]string{
		"/etc/pam.d/login":                        "auth include /etc/authselect/custom/site/system-auth\naccount include common-account\n",
		"/etc/authselect/custom/site/system-auth": "auth required pam_faillock.so preauth\naccount required pam_access.so\n",
		"/usr/lib/pam.d/common-account":           "account required pam_unix.so\n",
	})
	assert.Equal(t, []string{
		"system-auth:auth:pam_faillock",
		"common-account:account:pam_unix",
	}, stackModules(t, rt, "login"))
}

func TestPamConfEntryIgnoreMissing(t *testing.T) {
	rt := newPamVendorRuntime(t, map[string]string{
		"/etc/pam.d/system-auth": "-session optional pam_systemd.so\nsession required pam_unix.so\n",
	})
	res, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{})
	require.NoError(t, err)
	entries := res.(*mqlPamConf).GetEntries()
	require.NoError(t, entries.Error)
	list := entries.Data["/etc/pam.d/system-auth"].([]any)
	require.Len(t, list, 2)
	systemd := list[0].(*mqlPamConfServiceEntry)
	assert.Equal(t, "session", systemd.PamType.Data)
	assert.True(t, systemd.IgnoreMissing.Data)
	assert.False(t, list[1].(*mqlPamConfServiceEntry).IgnoreMissing.Data)
}

// Linux-PAM joins a line that ends in a backslash with the next one. The
// continuation used to become an entry of its own, and the module got `\`
// as an argument.
func TestPamConfEntryContinuedLine(t *testing.T) {
	// Synthetic: the issue's pam_faillock line; Linux-PAM's joining of it was
	// measured with pam_exec.so (see pam.TestLines).
	rt := newPamVendorRuntime(t, map[string]string{
		"/etc/pam.d/system-auth": "auth required pam_faillock.so \\\n    preauth deny=5 unlock_time=900\nauth required pam_unix.so\n",
	})
	res, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{})
	require.NoError(t, err)
	entries := res.(*mqlPamConf).GetEntries()
	require.NoError(t, entries.Error)
	list := entries.Data["/etc/pam.d/system-auth"].([]any)
	require.Len(t, list, 2)
	faillock := list[0].(*mqlPamConfServiceEntry)
	assert.Equal(t, "pam_faillock.so", faillock.Module.Data)
	assert.Equal(t, []any{"preauth", "deny=5", "unlock_time=900"}, faillock.Options.Data)
	assert.Equal(t, int64(0), faillock.LineNumber.Data)
	unix := list[1].(*mqlPamConfServiceEntry)
	assert.Equal(t, "pam_unix.so", unix.Module.Data)
	assert.Equal(t, int64(2), unix.LineNumber.Data)

	services := res.(*mqlPamConf).GetServices()
	require.NoError(t, services.Error)
	assert.Equal(t, []any{
		"auth required pam_faillock.so      preauth deny=5 unlock_time=900",
		"auth required pam_unix.so",
	}, services.Data["/etc/pam.d/system-auth"])
}

// An authselect profile template is pam.d format outside a pam.d directory.
// It used to be read in the single-file layout, taking the type as the service.
func TestPamConfPathReadsPamDFormatOutsidePamD(t *testing.T) {
	const profile = "/etc/authselect/custom/site/system-auth"
	rt := newPamVendorRuntime(t, map[string]string{
		profile: "# a profile template\nauth        required      pam_env.so\n-auth       sufficient    pam_sss.so forward_pass\n",
	})
	res, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{"path": llx.StringData(profile)})
	require.NoError(t, err)
	entries := res.(*mqlPamConf).GetEntries()
	require.NoError(t, entries.Error)
	assert.NotContains(t, entries.Data, "auth")
	list, ok := entries.Data[profile].([]any)
	require.True(t, ok, "entries keyed by the file path")
	require.Len(t, list, 2)
	sss := list[1].(*mqlPamConfServiceEntry)
	assert.Equal(t, "auth", sss.PamType.Data)
	assert.Equal(t, "pam_sss.so", sss.Module.Data)
	assert.True(t, sss.IgnoreMissing.Data)
}

func TestIsPamSingleFileFormat(t *testing.T) {
	assert.False(t, isPamSingleFileFormat("/etc/pam.d/su", "su auth required pam_unix.so\n"), "a pam.d file is always pam.d format")
	assert.True(t, isPamSingleFileFormat("/etc/pam.conf", "# comment\n\nlogin auth required pam_unix.so\n"))
	assert.False(t, isPamSingleFileFormat("/etc/authselect/custom/p/system-auth", "# comment\nauth required pam_env.so\n"))
	assert.False(t, isPamSingleFileFormat("/srv/pam/x", "-session optional pam_systemd.so\n"))
	assert.False(t, isPamSingleFileFormat("/srv/pam/y", "@include common-auth\n"))
	// authselect's profile templates start with template directives
	assert.False(t, isPamSingleFileFormat("/etc/authselect/custom/site/system-auth",
		"{imply \"with-smartcard\" if \"with-smartcard-required\"}\nauth        required      pam_env.so\n"))
	assert.True(t, isPamSingleFileFormat("/srv/pam.conf", "other auth required pam_deny.so\n"))
	assert.True(t, isPamSingleFileFormat("/srv/empty.conf", "# nothing\n"), "an empty file keeps the single-file default")
}

func TestIsPamLeftoverFile(t *testing.T) {
	for _, name := range []string{
		// Measured: SLES 15 SP5, from the issue report: pam-config keeps the
		// file it replaced
		"common-session.pam-config-backup",
		// Synthetic: package manager, editor and hidden leftovers
		"login.rpmsave", "login.rpmnew", "login.rpmorig",
		"common-auth.dpkg-old", "common-auth.dpkg-dist", "common-auth.dpkg-new", "common-auth.dpkg-bak", "common-auth.dpkg-tmp",
		"common-auth.ucf-old", "common-auth.ucf-dist", "common-auth.ucf-new",
		"sshd.bak", "sshd.orig", "sshd~", ".sshd.swp", ".hidden",
	} {
		assert.True(t, isPamLeftoverFile(name), name)
	}
	for _, name := range []string{
		"common-session", "common-session-pc", "su-l", "sshd", "system-auth",
		"password-auth", "other", "backup", "orig-login", "sudo-i",
	} {
		assert.False(t, isPamLeftoverFile(name), name)
	}
}

func TestPamFilesWithoutLinkTargets(t *testing.T) {
	paths := []string{
		"/etc/pam.d/common-auth",
		"/etc/pam.d/common-auth-pc",
		"/etc/pam.d/common-session",
		"/etc/pam.d/common-session-pc",
		"/etc/pam.d/postlogin",
		"/etc/pam.d/su",
		"/etc/pam.d/system-auth",
	}
	links := map[string]string{
		// Measured: SLES 15 SP5, from the issue report: pam-config links
		// common-* to common-*-pc
		"/etc/pam.d/common-auth":    "common-auth-pc",
		"/etc/pam.d/common-session": "common-session-pc",
		// Synthetic: an absolute target in the same directory
		"/etc/pam.d/postlogin": "/etc/pam.d/su",
		// Synthetic: authselect's link to a file outside pam.d keeps the link
		"/etc/pam.d/system-auth": "/etc/authselect/system-auth",
	}
	keep := pamFilesWithoutLinkTargets(paths, links)
	var kept []string
	for i, p := range paths {
		if keep[i] {
			kept = append(kept, p)
		}
	}
	assert.Equal(t, []string{
		"/etc/pam.d/common-auth",
		"/etc/pam.d/common-session",
		"/etc/pam.d/postlogin",
		"/etc/pam.d/system-auth",
	}, kept)

	// Synthetic: no links, nothing dropped
	assert.Equal(t, []bool{true, true}, pamFilesWithoutLinkTargets([]string{"/etc/pam.d/a", "/etc/pam.d/b"}, nil))
}

func TestPamConfSkipsLeftoverFiles(t *testing.T) {
	// Synthetic: the mock connection reads no links, so only the leftover
	// names are dropped
	rt := newPamVendorRuntime(t, map[string]string{
		"/etc/pam.d/common-session-pc":                "session optional pam_umask.so umask=0027\n",
		"/etc/pam.d/common-session.pam-config-backup": "session optional pam_umask.so\n",
		"/etc/pam.d/.common-session-pc.swp":           "session optional pam_umask.so umask=0000\n",
		"/etc/pam.d/login.rpmnew":                     "auth required pam_nologin.so\n",
		"/etc/pam.d/login":                            "auth required pam_unix.so\n",
	})

	res, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Equal(t, []string{"/etc/pam.d/common-session-pc", "/etc/pam.d/login"}, pamPaths(t, res))

	mod, err := NewResource(rt, "pam.module", map[string]*llx.RawData{"name": llx.StringData("pam_umask")})
	require.NoError(t, err)
	entries := mod.(*mqlPamModule).GetEntries()
	require.NoError(t, entries.Error)
	require.Len(t, entries.Data, 1)
	assert.Equal(t, "/etc/pam.d/common-session-pc", entries.Data[0].(*mqlPamConfServiceEntry).Service.Data)

	mods := res.(*mqlPamConf).GetModules()
	require.NoError(t, mods.Error)
	var names []string
	for _, m := range mods.Data {
		names = append(names, m.(*mqlPamModule).Name.Data)
	}
	assert.ElementsMatch(t, []string{"pam_umask", "pam_unix"}, names, "login.rpmnew is not loaded")
}

func TestPamConfKeepsIncludedLeftoverFiles(t *testing.T) {
	// Synthetic: common-session includes a .bak-named file, so PAM runs its
	// lines; the backup nobody includes stays out
	rt := newPamVendorRuntime(t, map[string]string{
		"/etc/pam.d/common-session":                   "session include common-session-local.bak\n",
		"/etc/pam.d/common-session-local.bak":         "session optional pam_umask.so umask=0077\n@include nested~\n",
		"/etc/pam.d/nested~":                          "session optional pam_limits.so\n",
		"/etc/pam.d/common-session.pam-config-backup": "session optional pam_umask.so\n",
	})

	res, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Equal(t, []string{
		"/etc/pam.d/common-session",
		"/etc/pam.d/common-session-local.bak",
		"/etc/pam.d/nested~",
	}, pamPaths(t, res), "included leftovers are kept, through every level")
}

func TestPamIncludeTargets(t *testing.T) {
	// Synthetic: each include form names a file
	assert.Equal(t, []string{"common-auth", "/etc/pam.d/x.bak", "common-session"}, pamIncludeTargets(strings.Join([]string{
		"auth include common-auth",
		"account substack /etc/pam.d/x.bak",
		"@include common-session",
		"session optional pam_umask.so",
		"# auth include commented-out",
	}, "\n")))
}

// newPamDiskRuntime builds a runtime on a directory on disk, since the
// in-memory file system has no symlinks. links maps a link path to its
// target as written in the link.
func newPamDiskRuntime(t *testing.T, files map[string]string, links map[string]string) *plugin.Runtime {
	t.Helper()
	root := t.TempDir()
	disk := afero.NewBasePathFs(afero.NewOsFs(), root)
	for p, content := range files {
		writeMemFSFile(t, disk, p, []byte(content))
	}
	for link, target := range links {
		require.NoError(t, os.Symlink(target, filepath.Join(root, link)))
	}
	asset := &inventory.Asset{Platform: &inventory.Platform{Name: "sles", Family: []string{"suse", "linux", "unix", "os"}}}
	conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, asset, "", nil, disk)
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}, Callback: &providerCallbacks{}}
}

func TestPamConfLinkTargetLookups(t *testing.T) {
	// Synthetic: pam-config's common-session -> common-session-pc link; both
	// names resolve to the lines, and pam.module counts them once
	rt := newPamDiskRuntime(t,
		map[string]string{"/etc/pam.d/common-session-pc": "session optional pam_umask.so umask=0027\n"},
		map[string]string{"/etc/pam.d/common-session": "common-session-pc"})

	res, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Equal(t, []string{"/etc/pam.d/common-session", "/etc/pam.d/common-session-pc"}, pamPaths(t, res))

	for _, name := range []string{"common-session", "common-session-pc"} {
		args, _, err := initPamConfService(rt, map[string]*llx.RawData{"name": llx.StringData(name)})
		require.NoError(t, err)
		svc, err := CreateResource(rt, "pam.conf.service", args)
		require.NoError(t, err)
		assert.Len(t, svc.(*mqlPamConfService).Entries.Data, 1, name)
	}

	mod, err := NewResource(rt, "pam.module", map[string]*llx.RawData{"name": llx.StringData("pam_umask")})
	require.NoError(t, err)
	entries := mod.(*mqlPamModule).GetEntries()
	require.NoError(t, entries.Error)
	require.Len(t, entries.Data, 1)
	assert.Equal(t, "/etc/pam.d/common-session", entries.Data[0].(*mqlPamConfServiceEntry).Service.Data)
}

// newSolarisPamRuntime builds a Solaris runtime with the given files (path ->
// content). The find listing of /etc/pam.d is recorded when any key is in it.
func newSolarisPamRuntime(t *testing.T, contents map[string]string) *plugin.Runtime {
	t.Helper()

	files := map[string]*mock.MockFileData{}
	var pamd []string
	for path, content := range contents {
		files[path] = &mock.MockFileData{Path: path, Content: content}
		if filepath.Dir(path) == defaultPamDir {
			pamd = append(pamd, path)
		}
	}
	commands := map[string]*mock.Command{
		"find --version": {Stderr: "find: bad option --version", ExitStatus: 1},
	}
	if len(pamd) > 0 {
		files[defaultPamDir] = &mock.MockFileData{Path: defaultPamDir, StatData: mock.FileInfo{Mode: os.ModeDir | 0o755}}
		findCmd := filesfind.BuildFilesFindCmd(defaultPamDir, false, "file", "", 0, "", nil, filesfind.FindFlavor{NoMaxDepth: true}, nil)
		commands[findCmd] = &mock.Command{Stdout: strings.Join(pamd, "\n") + "\n"}
	}

	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Name: "solaris", Family: []string{"unix", "os"}},
	}, mock.WithData(&mock.TomlData{Files: files, Commands: commands}))
	require.NoError(t, err)

	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// Measured: Oracle Solaris 11.4.86 and 11.4.81, 2026-12-05 (comments
// trimmed). /etc/pam.d/other includes pam_authtok_common, which lives in
// /usr/lib/security and has the /etc/pam.conf layout.
var solarisPamFiles = map[string]string{
	"/etc/pam.conf": `# Any modifications to this file will be preserved on system update and
# will be referenced before the per-service files in /etc/pam.d.
`,
	"/etc/pam.d/login": `auth definitive		pam_user_policy.so.1
auth requisite		pam_authtok_get.so.1
auth required		pam_unix_auth.so.1
auth required		pam_unix_cred.so.1
`,
	"/etc/pam.d/other": `auth definitive		pam_user_policy.so.1
auth requisite		pam_authtok_get.so.1
auth required		pam_unix_auth.so.1
auth required		pam_unix_cred.so.1
account requisite	pam_roles.so.1
account definitive	pam_user_policy.so.1
account required	pam_unix_account.so.1
account required	pam_tsol_account.so.1
session definitive	pam_user_policy.so.1
session required	pam_unix_session.so.1
session optional	pam_fm_notify.so.1
password definitive	pam_user_policy.so.1
password include	pam_authtok_common
password required	pam_authtok_store.so.1
`,
	"/usr/lib/security/pam_authtok_common": `other	password requisite	pam_authtok_get.so.1
other	password requisite	pam_authtok_check.so.1 force_check
`,
}

func solarisPamRuntimeWith(t *testing.T, extra map[string]string) *plugin.Runtime {
	t.Helper()
	files := maps.Clone(solarisPamFiles)
	maps.Copy(files, extra)
	return newSolarisPamRuntime(t, files)
}

// stackLines returns "<file> <type> <module>" for every entry of a service's
// stack.
func stackLines(t *testing.T, rt *plugin.Runtime, name string) []string {
	t.Helper()
	res, err := NewResource(rt, "pam.conf.service", map[string]*llx.RawData{"name": llx.StringData(name)})
	require.NoError(t, err)
	stack := res.(*mqlPamConfService).GetStack()
	require.NoError(t, stack.Error)
	out := []string{}
	for _, e := range stack.Data {
		entry := e.(*mqlPamConfServiceEntry)
		out = append(out, entry.Service.Data+" "+entry.PamType.Data+" "+entry.Module.Data)
	}
	return out
}

// Solaris resolves a relative include in /usr/lib/security and reads an
// included file in the /etc/pam.conf layout for the lines of the service,
// else those of "other". Every service without password lines of its own
// gets pam_authtok_check this way.
func TestPamConfSolarisInclude(t *testing.T) {
	rt := newSolarisPamRuntime(t, solarisPamFiles)

	assert.Equal(t, []string{
		"/etc/pam.d/login auth pam_user_policy.so.1",
		"/etc/pam.d/login auth pam_authtok_get.so.1",
		"/etc/pam.d/login auth pam_unix_auth.so.1",
		"/etc/pam.d/login auth pam_unix_cred.so.1",
		"/etc/pam.d/other account pam_roles.so.1",
		"/etc/pam.d/other account pam_user_policy.so.1",
		"/etc/pam.d/other account pam_unix_account.so.1",
		"/etc/pam.d/other account pam_tsol_account.so.1",
		"/etc/pam.d/other session pam_user_policy.so.1",
		"/etc/pam.d/other session pam_unix_session.so.1",
		"/etc/pam.d/other session pam_fm_notify.so.1",
		"/etc/pam.d/other password pam_user_policy.so.1",
		"/usr/lib/security/pam_authtok_common password pam_authtok_get.so.1",
		"/usr/lib/security/pam_authtok_common password pam_authtok_check.so.1",
		"/etc/pam.d/other password pam_authtok_store.so.1",
	}, stackLines(t, rt, "login"))

	conf, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Equal(t, []string{
		"/etc/pam.conf",
		"/etc/pam.d/login",
		"/etc/pam.d/other",
		"/usr/lib/security/pam_authtok_common",
	}, pamPaths(t, conf))

	mods := conf.(*mqlPamConf).GetModules()
	require.NoError(t, mods.Error)
	var check *mqlPamModule
	for _, m := range mods.Data {
		if m.(*mqlPamModule).Name.Data == "pam_authtok_check.so.1" {
			check = m.(*mqlPamModule)
		}
	}
	require.NotNil(t, check, "pam_authtok_check from the included file is a module")
	assert.True(t, check.Enabled.Data)
	assert.Equal(t, map[string]any{"force_check": ""}, check.Params.Data)

	entries := conf.(*mqlPamConf).GetEntries()
	require.NoError(t, entries.Error)
	assert.Len(t, entries.Data["/usr/lib/security/pam_authtok_common"], 2,
		"an included file in the pam.conf layout is keyed by its path")
	assert.NotContains(t, entries.Data, "other",
		"its lines are not those of an /etc/pam.conf service")
}

// Solaris reads /etc/pam.conf before /etc/pam.d, one module type at a time.
// Measured with pam_start("mqltest") and pam_acct_mgmt on Solaris 11.4.86,
// 2026-12-05: "mqltest account required pam_deny.so.1" in /etc/pam.conf
// failed the account check although /etc/pam.d/mqltest allowed it, and with
// only an auth line for mqltest in /etc/pam.conf the account lines of
// /etc/pam.d/mqltest were used.
func TestPamConfSolarisPamConfFirst(t *testing.T) {
	rt := solarisPamRuntimeWith(t, map[string]string{
		"/etc/pam.conf": solarisPamFiles["/etc/pam.conf"] + `login	account required	pam_deny.so.1
mqlsvc	auth required	pam_deny.so.1
mqlsvc	password requisite	pam_authtok_check.so.1 force_check
`,
	})

	conf, err := NewResource(rt, "pam.conf", map[string]*llx.RawData{})
	require.NoError(t, err)
	entries := conf.(*mqlPamConf).GetEntries()
	require.NoError(t, entries.Error)
	assert.Len(t, entries.Data["mqlsvc"], 2, "/etc/pam.conf is read although /etc/pam.d exists")

	res, err := NewResource(rt, "pam.conf.service", map[string]*llx.RawData{"name": llx.StringData("mqlsvc")})
	require.NoError(t, err)
	svc := res.(*mqlPamConfService)
	assert.Equal(t, "/etc/pam.conf", svc.Path.Data)
	assert.Len(t, svc.Entries.Data, 2)
	assert.Equal(t, []string{
		"mqlsvc auth pam_deny.so.1",
		"/etc/pam.d/other account pam_roles.so.1",
		"/etc/pam.d/other account pam_user_policy.so.1",
		"/etc/pam.d/other account pam_unix_account.so.1",
		"/etc/pam.d/other account pam_tsol_account.so.1",
		"/etc/pam.d/other session pam_user_policy.so.1",
		"/etc/pam.d/other session pam_unix_session.so.1",
		"/etc/pam.d/other session pam_fm_notify.so.1",
		"mqlsvc password pam_authtok_check.so.1",
	}, stackLines(t, rt, "mqlsvc"))

	// login: auth from /etc/pam.d/login, account from /etc/pam.conf
	res, err = NewResource(rt, "pam.conf.service", map[string]*llx.RawData{"name": llx.StringData("login")})
	require.NoError(t, err)
	login := res.(*mqlPamConfService)
	assert.Equal(t, "/etc/pam.conf", login.Path.Data)
	assert.Len(t, login.Entries.Data, 5)
	stack := stackLines(t, rt, "login")
	assert.Equal(t, "/etc/pam.d/login auth pam_user_policy.so.1", stack[0])
	assert.Contains(t, stack, "login account pam_deny.so.1")
	assert.NotContains(t, stack, "/etc/pam.d/other account pam_roles.so.1")
}

// Measured with pam_start("mqltest") and pam_acct_mgmt on Solaris 11.4.86,
// 2026-12-05, /etc/pam.d/mqltest holding "account include mqlinc": the
// lines of /usr/lib/security/mqlinc naming mqltest decided when there were
// any for the type, else those naming other; a file in the pam.d layout
// was used as it is.
func TestPamConfSolarisIncludeSelection(t *testing.T) {
	cases := []struct {
		name   string
		mqlinc string
		want   string
	}{
		{"own service", "mqltest account required pam_allow.so.1\nother account required pam_deny.so.1\n", "pam_allow.so.1"},
		{"other", "other account required pam_deny.so.1\n", "pam_deny.so.1"},
		{"pam.d layout", "account required pam_deny.so.1\n", "pam_deny.so.1"},
		{"own service for another type", "mqltest auth required pam_allow.so.1\nother account required pam_deny.so.1\n", "pam_deny.so.1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rt := solarisPamRuntimeWith(t, map[string]string{
				"/etc/pam.d/mqltest":       "account include mqlinc\n",
				"/usr/lib/security/mqlinc": c.mqlinc,
			})
			stack := stackLines(t, rt, "mqltest")
			assert.Contains(t, stack, "/usr/lib/security/mqlinc account "+c.want)
			for _, l := range stack {
				if strings.Contains(l, " account ") {
					assert.Equal(t, "/usr/lib/security/mqlinc account "+c.want, l)
				}
			}
		})
	}

	t.Run("missing include", func(t *testing.T) {
		rt := solarisPamRuntimeWith(t, map[string]string{"/etc/pam.d/mqltest": "account include nope\n"})
		res, err := NewResource(rt, "pam.conf.service", map[string]*llx.RawData{"name": llx.StringData("mqltest")})
		require.NoError(t, err)
		stack := res.(*mqlPamConfService).GetStack()
		assert.ErrorIs(t, stack.Error, llx.ErrNotFound)
		assert.ErrorContains(t, stack.Error, "/etc/pam.d/mqltest:1: included PAM file /usr/lib/security/nope not found")
	})
}
