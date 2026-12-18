// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/powershell"
)

// testUserHive builds a minimal NTUSER.DAT whose
// Software\Microsoft\Windows\CurrentVersion\Uninstall key holds one subkey per
// app, each with the given REG_SZ values.
func testUserHive(t *testing.T, apps map[string]map[string]string) []byte {
	t.Helper()
	le32 := func(b []byte, off int, v uint32) { binary.LittleEndian.PutUint32(b[off:], v) }
	le16 := func(b []byte, off int, v uint16) { binary.LittleEndian.PutUint16(b[off:], v) }

	bin := make([]byte, 32) // hbin header, filled in below
	add := func(data []byte) uint32 {
		off := uint32(len(bin))
		n := max((len(data)+4+7)&^7, 8)
		cell := make([]byte, n)
		le32(cell, 0, uint32(-int32(n)))
		copy(cell[4:], data)
		bin = append(bin, cell...)
		return off
	}
	offsets := func(offs ...uint32) []byte {
		b := make([]byte, 4*len(offs))
		for i, o := range offs {
			le32(b, 4*i, o)
		}
		return b
	}
	nk := func(name string, subkeys []uint32, values []uint32) uint32 {
		c := make([]byte, 76+len(name))
		copy(c, "nk")
		le16(c, 2, 0x20)
		le32(c, 28, 0xFFFFFFFF)
		le32(c, 40, 0xFFFFFFFF)
		if len(subkeys) > 0 {
			lf := make([]byte, 4+8*len(subkeys))
			copy(lf, "lf")
			le16(lf, 2, uint16(len(subkeys)))
			for i, o := range subkeys {
				le32(lf, 4+8*i, o)
			}
			le32(c, 20, uint32(len(subkeys)))
			le32(c, 28, add(lf))
		}
		if len(values) > 0 {
			le32(c, 36, uint32(len(values)))
			le32(c, 40, add(offsets(values...)))
		}
		le16(c, 72, uint16(len(name)))
		copy(c[76:], name)
		return add(c)
	}
	sz := func(name, value string) uint32 {
		u := utf16.Encode([]rune(value + "\x00"))
		data := make([]byte, 2*len(u))
		for i, r := range u {
			le16(data, 2*i, r)
		}
		c := make([]byte, 20+len(name))
		copy(c, "vk")
		le16(c, 2, uint16(len(name)))
		le32(c, 4, uint32(len(data)))
		le32(c, 8, add(data))
		le32(c, 12, 1) // REG_SZ
		le16(c, 16, 1)
		copy(c[20:], name)
		return add(c)
	}

	var appKeys []uint32
	for app, values := range apps {
		var vals []uint32
		for k, v := range values {
			vals = append(vals, sz(k, v))
		}
		appKeys = append(appKeys, nk(app, nil, vals))
	}
	key := nk("Uninstall", appKeys, nil)
	for _, name := range []string{"CurrentVersion", "Windows", "Microsoft", "Software"} {
		key = nk(name, []uint32{key}, nil)
	}
	root := nk("ROOT", []uint32{key}, nil)

	size := (len(bin) + 4095) &^ 4095
	if free := size - len(bin); free > 0 {
		cell := make([]byte, free)
		le32(cell, 0, uint32(free))
		bin = append(bin, cell...)
	}
	copy(bin, "hbin")
	le32(bin, 8, uint32(size))

	base := make([]byte, 4096)
	copy(base, "regf")
	le32(base, 4, 1)
	le32(base, 8, 1)
	le32(base, 20, 1)
	le32(base, 24, 5)
	le32(base, 32, 1)
	le32(base, 36, root)
	le32(base, 40, uint32(size))
	var sum uint32
	for i := 0; i < 508; i += 4 {
		sum ^= binary.LittleEndian.Uint32(base[i:])
	}
	le32(base, 508, sum)
	return append(base, bin...)
}

const (
	aliceSid = "S-1-5-21-1000-1000-1000-1001"
	bobSid   = "S-1-5-21-1000-1000-1000-1002"
	carolSid = "S-1-5-21-1000-1000-1000-1003"
)

// remoteInstalledApps is installedAppsScript's output: one machine-wide entry,
// one from SYSTEM's hive, and one from alice's live hive.
const remoteInstalledApps = `[
  {"DisplayName":"7-Zip 26.03 (x64)","DisplayVersion":"26.03","Publisher":"Igor Pavlov","UninstallString":"C:\\Program Files\\7-Zip\\Uninstall.exe","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\7-Zip","InstallScope":"machine","InstallUser":""},
  {"DisplayName":"jq","DisplayVersion":"1.8.1","Publisher":"jqlang","UninstallString":"winget uninstall --product-code jqlang.jq_Microsoft.Winget.Source_8wekyb3d8bbwe","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_USERS\\S-1-5-18\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\jqlang.jq_Microsoft.Winget.Source_8wekyb3d8bbwe","InstallScope":"machine","InstallUser":""},
  {"DisplayName":"Microsoft OneDrive","DisplayVersion":"25.200.1012.0001","Publisher":"Microsoft Corporation","UninstallString":"C:\\Users\\alice\\AppData\\Local\\Microsoft\\OneDrive\\OneDriveSetup.exe /uninstall","PSPath":"Microsoft.PowerShell.Core\\Registry::HKEY_USERS\\` + aliceSid + `\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\OneDriveSetup.exe","InstallScope":"user","InstallUser":"` + aliceSid + `"}
]`

func remoteWinPkgManager(t *testing.T, profiles string, hives map[string][]byte) *WinPkgManager {
	t.Helper()
	fs := afero.NewMemMapFs()
	for path, data := range hives {
		require.NoError(t, afero.WriteFile(fs, path, data, 0o644))
	}
	return &WinPkgManager{
		conn: &snapTestConnection{
			fs:           fs,
			capabilities: shared.Capability_RunCommand,
			commands: map[string]snapCommandResult{
				powershell.Encode(installedAppsScript):    {stdout: remoteInstalledApps},
				powershell.Encode(unloadedProfilesScript): {stdout: profiles},
			},
		},
		platform: &inventory.Platform{Name: "windows", Version: "10.0.22631", Arch: "x86_64", Family: []string{"windows"}},
	}
}

func TestGetInstalledAppsRemoteReadsUnloadedProfiles(t *testing.T) {
	vscode := map[string]string{
		"DisplayName":     "Microsoft Visual Studio Code (User)",
		"DisplayVersion":  "1.107.0",
		"Publisher":       "Microsoft Corporation",
		"UninstallString": `"C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\unins000.exe"`,
		"InstallLocation": `C:\Users\bob\AppData\Local\Programs\Microsoft VS Code\`,
	}
	// alice is listed as well, as if she logged on after installedAppsScript
	// read her live hive; her NTUSER.DAT must not be read a second time.
	profiles := `[{"Sid":"` + bobSid + `","Path":"C:\\Users\\bob"},{"Sid":"` + aliceSid + `","Path":"C:\\Users\\alice"},` +
		`{"Sid":"` + carolSid + `","Path":"C:\\Users\\carol"}]`
	w := remoteWinPkgManager(t, profiles, map[string][]byte{
		`C:\Users\bob\NTUSER.DAT`: testUserHive(t, map[string]map[string]string{"{771FD6B0-FA20-440A-A002-3B3BAC16DC50}_is1": vscode}),
		`C:\Users\alice\NTUSER.DAT`: testUserHive(t, map[string]map[string]string{"OneDriveSetup.exe": {
			"DisplayName": "Microsoft OneDrive", "DisplayVersion": "25.200.1012.0001",
			"UninstallString": `C:\Users\alice\AppData\Local\Microsoft\OneDrive\OneDriveSetup.exe /uninstall`,
		}}),
		// carol's hive is damaged: she is skipped, the scan goes on
		`C:\Users\carol\NTUSER.DAT`: []byte("not a hive"),
	})

	pkgs, err := w.getInstalledApps()
	require.NoError(t, err)

	code := pkgsNamed(pkgs, "Microsoft Visual Studio Code (User)")
	require.Len(t, code, 1, "a user-scope install of a user who is not logged in must be reported")
	assert.Equal(t, "1.107.0", code[0].Version)
	assert.Equal(t, installScopeUser, code[0].InstallScope)
	assert.Equal(t, bobSid, code[0].InstallUser)

	oneDrive := pkgsNamed(pkgs, "Microsoft OneDrive")
	require.Len(t, oneDrive, 1, "a profile read from its live hive must not be read again from NTUSER.DAT")
	assert.Equal(t, aliceSid, oneDrive[0].InstallUser)

	jq := pkgsNamed(pkgs, "jq")
	require.Len(t, jq, 1)
	assert.Equal(t, installScopeMachine, jq[0].InstallScope)
	assert.Empty(t, jq[0].InstallUser)

	assert.Len(t, pkgsNamed(pkgs, "7-Zip 26.03 (x64)"), 1)
	assert.Len(t, pkgs, 4)
}

func TestGetInstalledAppsRemoteWithoutUnloadedProfiles(t *testing.T) {
	for name, profiles := range map[string]string{
		"no profile listed":   "",
		"profile not on disk": `{"Sid":"` + bobSid + `","Path":"C:\\Users\\bob"}`,
		"not a profile SID":   `[{"Sid":"S-1-5-18","Path":"C:\\Windows\\system32\\config\\systemprofile"},{"Sid":"` + bobSid + `.bak","Path":"C:\\Users\\bob"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			w := remoteWinPkgManager(t, profiles, map[string][]byte{
				`C:\Windows\system32\config\systemprofile\NTUSER.DAT`: testUserHive(t, map[string]map[string]string{"x": {"DisplayName": "x", "UninstallString": "x"}}),
			})
			pkgs, err := w.getInstalledApps()
			require.NoError(t, err)
			assert.Len(t, pkgs, 3)
		})
	}
}

// installedAppsScript has no PowerShell runtime here, so this pins the roots
// that read SYSTEM's hive.
func TestInstalledAppsScriptReadsSystemHive(t *testing.T) {
	assert.Contains(t, installedAppsScript, `"Registry::HKEY_USERS\S-1-5-18\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"; Scope = 'machine'; Sid = ''; Raw = 1`)
	assert.Contains(t, installedAppsScript, `"Registry::HKEY_USERS\S-1-5-18\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"; Scope = 'machine'; Sid = ''; Raw = 1`)
}
