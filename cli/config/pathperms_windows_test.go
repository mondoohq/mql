// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

// folderIn creates a folder with a file in it, the way an installer does.
func folderIn(t *testing.T, parent string) (string, string) {
	t.Helper()
	dir, err := os.MkdirTemp(parent, "mondoo-test-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	// MkdirTemp sets an access list of its own in recent Go versions.
	sub := filepath.Join(dir, "Mondoo")
	require.NoError(t, exec.Command("icacls", dir, "/reset").Run())
	require.NoError(t, os.Mkdir(sub, 0o755))
	file := filepath.Join(sub, "mondoo.yml")
	require.NoError(t, os.WriteFile(file, []byte("a: b\n"), 0o600))
	return sub, file
}

func setAccess(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	require.NoError(t, err)
	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil))
}

func TestCheckPaths(t *testing.T) {
	t.Run("the default permissions in ProgramData", func(t *testing.T) {
		root, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
		require.NoError(t, err)
		dir, file := folderIn(t, root)
		assert.ErrorContains(t, checkPaths(dir), "can be changed by")

		for _, command := range correctPermissions(dir) {
			out, err := exec.Command("powershell", "-NoProfile", "-Command", command).CombinedOutput()
			require.NoError(t, err, string(out))
		}
		assert.NoError(t, checkPaths(dir, file), "after the commands from the message")
	})

	t.Run("access lists", func(t *testing.T) {
		dir, file := folderIn(t, t.TempDir())
		for name, test := range map[string]struct {
			sddl string
			ok   bool
		}{
			"only administrators":             {"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true},
			"users read":                      {"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)", true},
			"users modify":                    {"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)", false},
			"everyone":                        {"D:P(A;OICI;FA;;;WD)", false},
			"administrators with a condition": {"D:P(A;OICI;FA;;;SY)(XA;OICI;FA;;;BA;(Member_of{SID(BA)}))", true},
			"users with a condition":          {"D:P(A;OICI;FA;;;SY)(XA;OICI;FA;;;BU;(Member_of{SID(BA)}))", false},
			"users in subfolders":             {"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FA;;;BU)", true},
		} {
			t.Run(name, func(t *testing.T) {
				setAccess(t, dir, test.sddl)
				err := checkPaths(dir)
				if test.ok {
					assert.NoError(t, err)
				} else {
					assert.ErrorContains(t, err, "can be changed by")
				}
			})
		}
		setAccess(t, dir, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
		setAccess(t, file, "D:P(A;;FA;;;WD)")
		assert.ErrorContains(t, checkPaths(dir, file), "mondoo.yml can be changed by")
	})

	t.Run("a junction", func(t *testing.T) {
		dir, _ := folderIn(t, t.TempDir())
		link := filepath.Join(filepath.Dir(dir), "link")
		out, err := exec.Command("cmd", "/c", "mklink", "/J", link, dir).CombinedOutput()
		require.NoError(t, err, string(out))
		assert.ErrorContains(t, checkPaths(link), "is a link")
	})

	t.Run("a path that does not exist", func(t *testing.T) {
		assert.NoError(t, checkPaths(filepath.Join(t.TempDir(), "absent")))
	})
}

func TestCheckPathPermissions_OnlyWithTheFeature(t *testing.T) {
	dir, _ := folderIn(t, t.TempDir())
	setAccess(t, dir, "D:P(A;OICI;FA;;;WD)")
	before := viper.Get("features")
	t.Cleanup(func() { viper.Set("features", before) })

	viper.Set("features", []string{})
	assert.NoError(t, CheckPathPermissions(dir))
	viper.Set("features", []string{"WindowsPathPermissions"})
	assert.ErrorContains(t, CheckPathPermissions(dir), "can be changed by")
}
