// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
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
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/filesfind"
	"go.mondoo.com/mql/utils/syncx"
)

func TestSolarisUserAttributes(t *testing.T) {
	// Synthetic: entries shaped like the user_attr(5) examples of Oracle
	// Solaris 11.4 and the root role entry `usermod -K type=role root`
	// writes ("Securing Users and Processes in Oracle Solaris 11.4");
	// fragment names as packages install them. No target showed this.
	mockFS := afero.NewMemMapFs()
	writeMemFSFile(t, mockFS, "/etc/user_attr", []byte(`# local entries
root::::type=role;auths=solaris.*;profiles=All;lock_after_retries=no
jdoe::::roles=root;profiles=File System Management,Basic Solaris User
broken:::
`))
	writeMemFSFile(t, mockFS, "/etc/user_attr.d/core-os", []byte(`root::::type=normal;defaultpriv=basic,proc_info;audit_flags=lo\:no
daemon::RO::auths=solaris.smf.manage
`))
	require.NoError(t, mockFS.MkdirAll("/etc/user_attr.d/subdir", 0o755))
	writeMemFSFile(t, mockFS, "/etc/passwd", []byte("root:x:0:0:Super-User:/root:/usr/bin/bash\njdoe:x:101:10::/export/home/jdoe:/usr/bin/bash\n"))

	runtime := memFSRuntimeOn(t, mockFS, &inventory.Platform{Name: "solaris", Family: []string{"unix", "os"}})
	obj, err := CreateResource(runtime, "solaris.userAttributes", nil)
	require.NoError(t, err)
	uas := obj.(*mqlSolarisUserAttributes)

	list := uas.GetList()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 3)
	assert.Equal(t, int64(1), uas.GetMalformedEntries().Data)

	root := list.Data[0].(*mqlSolarisUserAttribute)
	assert.Equal(t, "root", root.Name.Data)
	assert.Equal(t, "role", root.Type.Data, "/etc/user_attr wins over the fragment")
	assert.Equal(t, []any{"solaris.*"}, root.Authorizations.Data)
	assert.Equal(t, []any{"All"}, root.Profiles.Data)
	assert.Equal(t, []any{"basic", "proc_info"}, root.DefaultPrivileges.Data, "a key only the fragment sets is merged")
	assert.Equal(t, "lo:no", root.AuditFlags.Data)
	assert.Equal(t, "no", root.LockAfterRetries.Data)
	assert.True(t, root.LimitPrivileges.IsNull(), "unset privilege sets are null")
	assert.True(t, root.Project.IsNull())
	assert.Empty(t, root.Roles.Data)
	assert.False(t, root.Roles.IsNull(), "unset roles are an empty list")
	require.Len(t, root.Files.Data, 2)
	assert.Equal(t, "/etc/user_attr", root.Files.Data[0].(*mqlFile).Path.Data)
	assert.Equal(t, "/etc/user_attr.d/core-os", root.Files.Data[1].(*mqlFile).Path.Data)

	jdoe := list.Data[1].(*mqlSolarisUserAttribute)
	assert.Equal(t, "normal", jdoe.Type.Data, "an entry without type is a normal user")
	assert.Equal(t, []any{"root"}, jdoe.Roles.Data)
	assert.Equal(t, []any{"File System Management", "Basic Solaris User"}, jdoe.Profiles.Data)
	_, hasType := jdoe.Attributes.Data["type"]
	assert.False(t, hasType, "attributes holds only what the files set")

	daemon := list.Data[2].(*mqlSolarisUserAttribute)
	assert.Equal(t, map[string]any{"auths": "solaris.smf.manage"}, daemon.Attributes.Data)

	usr := jdoe.GetUser()
	require.NoError(t, usr.Error)
	require.NotNil(t, usr.Data)
	assert.Equal(t, int64(101), usr.Data.Uid.Data)
	usr = daemon.GetUser()
	require.NoError(t, usr.Error)
	assert.True(t, usr.IsNull(), "no passwd account named daemon")

	r, err := NewResource(runtime, "solaris.userAttribute", map[string]*llx.RawData{"name": llx.StringData("jdoe")})
	require.NoError(t, err)
	assert.Same(t, jdoe, r)

	_, err = NewResource(runtime, "solaris.userAttribute", map[string]*llx.RawData{"name": llx.StringData("nobody")})
	assert.ErrorContains(t, err, `solaris.userAttribute with name "nobody" not found`)
}

func TestSolarisUserAttributesMeasured(t *testing.T) {
	// Measured: Oracle Solaris 11.4.86, OCI, 2026-12-10. The files of
	// solarisadmin/testdata/user_attr under their real names (colons
	// restored). /etc/user_attr.d/local-entries is a symbolic link to
	// ../user_attr there; the memory filesystem has no links, so it is a
	// copy, which reads the same through the file resource.
	mockFS := afero.NewMemMapFs()
	dir := filepath.Join("solarisadmin", "testdata", "user_attr")
	local, err := os.ReadFile(filepath.Join(dir, "user_attr"))
	require.NoError(t, err)
	writeMemFSFile(t, mockFS, "/etc/user_attr", local)
	writeMemFSFile(t, mockFS, "/etc/user_attr.d/local-entries", local)
	entries, err := os.ReadDir(filepath.Join(dir, "user_attr.d"))
	require.NoError(t, err)
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, "user_attr.d", e.Name()))
		require.NoError(t, err)
		name := strings.ReplaceAll(e.Name(), "_", ":")
		if e.Name() == "_ntp" {
			name = "_ntp"
		}
		writeMemFSFile(t, mockFS, "/etc/user_attr.d/"+name, b)
	}

	runtime := memFSRuntimeOn(t, mockFS, &inventory.Platform{Name: "solaris", Family: []string{"unix", "os"}})
	obj, err := CreateResource(runtime, "solaris.userAttributes", nil)
	require.NoError(t, err)
	uas := obj.(*mqlSolarisUserAttributes)
	list := uas.GetList()
	require.NoError(t, list.Error)
	assert.Len(t, list.Data, 12)
	assert.Equal(t, int64(0), uas.GetMalformedEntries().Data)

	r, err := NewResource(runtime, "solaris.userAttribute", map[string]*llx.RawData{"name": llx.StringData("root")})
	require.NoError(t, err)
	root := r.(*mqlSolarisUserAttribute)
	assert.Equal(t, "role", root.Type.Data, "userattr type root printed role")
	assert.Equal(t, []any{"solaris.*"}, root.Authorizations.Data)
	assert.Equal(t, "lo:no", root.AuditFlags.Data)
	paths := []string{}
	for _, f := range root.Files.Data {
		paths = append(paths, f.(*mqlFile).Path.Data)
	}
	assert.Equal(t, []string{"/etc/user_attr", "/etc/user_attr.d/system:core-os"}, paths,
		"local-entries is /etc/user_attr again and is not read twice")

	r, err = NewResource(runtime, "solaris.userAttribute", map[string]*llx.RawData{"name": llx.StringData("opc")})
	require.NoError(t, err)
	opc := r.(*mqlSolarisUserAttribute)
	assert.Equal(t, "normal", opc.Type.Data, "userattr type opc printed nothing: not a role")
	assert.Equal(t, []any{"root"}, opc.Roles.Data)
	assert.Equal(t, []any{"System Administrator"}, opc.Profiles.Data)

	r, err = NewResource(runtime, "solaris.userAttribute", map[string]*llx.RawData{"name": llx.StringData("netadm")})
	require.NoError(t, err)
	assert.Equal(t, []any{"Network Autoconf Admin", "Network Management", "Service Management", "InfiniBand Management", "dhcp-eventhook"},
		r.(*mqlSolarisUserAttribute).Profiles.Data)
}

func TestSolarisUserAttributesFindCommand(t *testing.T) {
	// Measured: Oracle Solaris 11.4.86, OCI, 2026-12-10. Over SSH the
	// connection reads files with scp, which cannot list a directory, so
	// /etc/user_attr.d is listed with Solaris find (no -maxdepth). The mock
	// connection has no FindFile capability, so files.find runs the command;
	// /etc/user_attr.d/stray exists only in the mock file index, so reading
	// it would mean the directory was listed another way.
	dir := filepath.Join("solarisadmin", "testdata", "user_attr")
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		return string(b)
	}
	local := read("user_attr")
	files := map[string]*mock.MockFileData{
		"/etc/user_attr":                      {Path: "/etc/user_attr", Content: local},
		"/etc/user_attr.d":                    {Path: "/etc/user_attr.d", StatData: mock.FileInfo{IsDir: true, Mode: os.ModeDir | 0o755}},
		"/etc/user_attr.d/local-entries":      {Path: "/etc/user_attr.d/local-entries", Content: local},
		"/etc/user_attr.d/system:core-os":     {Path: "/etc/user_attr.d/system:core-os", Content: read("user_attr.d/system_core-os")},
		"/etc/user_attr.d/system:network:ike": {Path: "/etc/user_attr.d/system:network:ike", Content: read("user_attr.d/system_network_ike")},
		"/etc/user_attr.d/stray":              {Path: "/etc/user_attr.d/stray", Content: "stray::::type=role\n"},
	}
	depth := int64(1)
	findCmd := filesfind.BuildFilesFindCmd("/etc/user_attr.d", false, "file", "", 0o777, "", &depth, filesfind.FindFlavor{NoMaxDepth: true}, nil)
	commands := map[string]*mock.Command{
		findCmd: {Stdout: "/etc/user_attr.d/system:network:ike\n/etc/user_attr.d/local-entries\n/etc/user_attr.d/system:core-os\n"},
	}
	pf := &inventory.Platform{Name: "solaris", Version: "11.4", Family: []string{"unix", "os"}}
	conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithData(&mock.TomlData{Files: files, Commands: commands}))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	obj, err := CreateResource(runtime, "solaris.userAttributes", nil)
	require.NoError(t, err)
	list := obj.(*mqlSolarisUserAttributes).GetList()
	require.NoError(t, list.Error)
	names := []string{}
	for _, r := range list.Data {
		names = append(names, r.(*mqlSolarisUserAttribute).Name.Data)
	}
	assert.Equal(t, []string{"root", "opc", "adm", "dladm", "daemon", "netadm", "netcfg", "ikeuser"}, names,
		"fragments are read in name order, local-entries is skipped, stray is not listed")

	r, err := NewResource(runtime, "solaris.userAttribute", map[string]*llx.RawData{"name": llx.StringData("root")})
	require.NoError(t, err)
	assert.Equal(t, "role", r.(*mqlSolarisUserAttribute).Type.Data)
}

func TestSolarisUserAttributesNoFragments(t *testing.T) {
	// Synthetic: a system without /etc/user_attr.d; no target showed this.
	mockFS := afero.NewMemMapFs()
	writeMemFSFile(t, mockFS, "/etc/user_attr", []byte("root::::type=role\n"))
	runtime := memFSRuntimeOn(t, mockFS, &inventory.Platform{Name: "solaris"})
	obj, err := CreateResource(runtime, "solaris.userAttributes", nil)
	require.NoError(t, err)
	list := obj.(*mqlSolarisUserAttributes).GetList()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	assert.Equal(t, "role", list.Data[0].(*mqlSolarisUserAttribute).Type.Data)
}

func TestSolarisUserAttributesNotSolaris(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	writeMemFSFile(t, mockFS, "/etc/user_attr", []byte("root::::type=role\n"))
	runtime := memFSRuntimeOn(t, mockFS, &inventory.Platform{Name: "ubuntu"})
	obj, err := CreateResource(runtime, "solaris.userAttributes", nil)
	require.NoError(t, err)
	list := obj.(*mqlSolarisUserAttributes).GetList()
	assert.True(t, errors.Is(list.Error, llx.ErrNotApplicable))
}
