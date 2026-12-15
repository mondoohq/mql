// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/syncx"
)

// Measured: Rocky Linux 9.9, quota 4.09, 2026-12-15. An ext4 file system
// mounted with usrquota,grpquota after `quotaon -u`, and an XFS file system
// mounted with uquota,pquota.
const (
	quotaonExt4 = "group quota on /quota-ext4 (/dev/loop0) is off\n" +
		"user quota on /quota-ext4 (/dev/loop0) is on\n" +
		"project quota on /quota-ext4 (/dev/loop0) is off\n"
	quotaonXfs = "group quota on /quota-xfs (/dev/loop1) is off\n" +
		"user quota on /quota-xfs (/dev/loop1) is on\n" +
		"project quota on /quota-xfs (/dev/loop1) is on\n"
)

func TestParseQuotaonState(t *testing.T) {
	assert.Equal(t, map[string]bool{"user": true, "group": false, "project": false}, parseQuotaonState(quotaonExt4))
	assert.Equal(t, map[string]bool{"user": true, "group": false, "project": true}, parseQuotaonState(quotaonXfs))

	// Measured: Rocky Linux 9.9, a file system mounted without quota options.
	// quotaon prints its message on stderr and nothing on stdout.
	assert.Empty(t, parseQuotaonState(""))

	// Synthetic: a mount point with spaces, and lines that are not quota states.
	assert.Equal(t, map[string]bool{"user": false},
		parseQuotaonState("user quota on /srv/my data (/dev/sdb1) is off\nquotaon: warning\nweird quota on /x (/dev/y) is on\n"))
}

func TestMountPointQuotaEnabled(t *testing.T) {
	rocky := &inventory.Asset{
		Platform: &inventory.Platform{Name: "rocky", Version: "9.9", Family: []string{"redhat", "linux", "unix"}},
	}
	newMount := func(t *testing.T, path string, cmd *mock.Command) *mqlMountPoint {
		conn, err := mock.New(0, rocky, mock.WithData(&mock.TomlData{
			Commands: map[string]*mock.Command{quotaonCmd(path): cmd},
		}))
		require.NoError(t, err)
		rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
		res, err := CreateResource(rt, "mount.point", map[string]*llx.RawData{
			"__id":    llx.StringData(path),
			"device":  llx.StringData("/dev/loop0"),
			"path":    llx.StringData(path),
			"fstype":  llx.StringData("ext4"),
			"options": llx.MapData(map[string]any{"usrquota": "", "grpquota": ""}, types.String),
			"mounted": llx.BoolTrue,
		})
		require.NoError(t, err)
		return res.(*mqlMountPoint)
	}

	// quotaon exits with the number of types that are on, which is not a failure.
	m := newMount(t, "/quota-ext4", &mock.Command{Stdout: quotaonExt4, ExitStatus: 1})
	user := m.GetUserQuotaEnabled()
	require.NoError(t, user.Error)
	assert.True(t, user.Data)
	group := m.GetGroupQuotaEnabled()
	require.NoError(t, group.Error)
	assert.False(t, group.Data)
	assert.False(t, group.IsNull())

	// No quota support: every type is null, not off.
	m = newMount(t, "/noquota", &mock.Command{Stderr: "quotaon: Mountpoint (or device) /noquota not found or has no quota enabled.\n"})
	user = m.GetUserQuotaEnabled()
	require.NoError(t, user.Error)
	assert.True(t, user.IsNull())

	// Synthetic: quota tools not installed.
	m = newMount(t, "/home", &mock.Command{Stderr: "sh: quotaon: command not found\n", ExitStatus: 127})
	user = m.GetUserQuotaEnabled()
	require.NoError(t, user.Error)
	assert.True(t, user.IsNull())
}
