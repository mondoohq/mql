// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/utils/syncx"
)

// statDeniedConn refuses to stat any path, as a path under a directory the
// scanning account can't list does.
type statDeniedConn struct {
	*mock.Connection
}

func (c *statDeniedConn) FileInfo(path string) (shared.FileInfoDetails, error) {
	return shared.FileInfoDetails{}, &os.PathError{Op: "stat", Path: path, Err: os.ErrPermission}
}

func windowsACLTestFile(t *testing.T, path string, wrap func(*mock.Connection) shared.Connection) *mqlFile {
	t.Helper()
	pf := &inventory.Platform{Name: "windows", Family: []string{"windows", "os"}}
	conn, err := mock.New(0, &inventory.Asset{Platform: pf}, mock.WithData(&mock.TomlData{
		Files: map[string]*mock.MockFileData{
			`C:\ProgramData\ssh\ssh_host_ed25519_key`: {Path: `C:\ProgramData\ssh\ssh_host_ed25519_key`, StatData: mock.FileInfo{Mode: 0o600}},
		},
	}))
	require.NoError(t, err)
	var c shared.Connection = conn
	if wrap != nil {
		c = wrap(conn)
	}
	runtime := &plugin.Runtime{Connection: c, Resources: &syncx.Map[plugin.Resource]{}}
	f, err := CreateResource(runtime, "file", map[string]*llx.RawData{"path": llx.StringData(path)})
	require.NoError(t, err)
	return f.(*mqlFile)
}

func TestFileACL(t *testing.T) {
	t.Run("missing file", func(t *testing.T) {
		// Measured: C:\ProgramData\ssh\sshd_config is absent on Windows Server
		// 2016 without OpenSSH, and Get-Acl fails on it with
		// GetAcl_PathNotFound. The file has no ACL, so acl is null and a block
		// keeps exists: false.
		f := windowsACLTestFile(t, `C:\ProgramData\ssh\sshd_config`, nil)
		acl, err := f.acl(f.Path.Data)
		require.NoError(t, err)
		assert.Nil(t, acl)
		assert.True(t, f.Acl.IsSet())
		assert.True(t, f.Acl.IsNull())

		exists := f.GetExists()
		require.NoError(t, exists.Error)
		assert.False(t, exists.Data)
	})

	t.Run("existing file", func(t *testing.T) {
		// Synthetic: a file the mock stats; no Get-Acl runs until a field of
		// the ACL is read.
		f := windowsACLTestFile(t, `C:\ProgramData\ssh\ssh_host_ed25519_key`, nil)
		acl, err := f.acl(f.Path.Data)
		require.NoError(t, err)
		require.NotNil(t, acl)
		assert.Equal(t, `C:\ProgramData\ssh\ssh_host_ed25519_key`, acl.Path.Data)
	})

	t.Run("existence refused", func(t *testing.T) {
		// Synthetic: the stat is refused; no audit host showed this. Not
		// knowing whether the file exists is an error, not an absent ACL.
		f := windowsACLTestFile(t, `C:\Users\other\secret.txt`, func(c *mock.Connection) shared.Connection {
			return &statDeniedConn{Connection: c}
		})
		acl, err := f.acl(f.Path.Data)
		require.Error(t, err)
		assert.ErrorIs(t, err, os.ErrPermission)
		assert.Nil(t, acl)
	})
}
