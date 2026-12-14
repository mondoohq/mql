// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package groups

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/powershell"
)

// The shape getLocalGroupsScript prints, with a local member, a domain member,
// a well-known principal and an orphaned SID (a deleted account, whose ADsPath
// is only the SID).
const groupsWithMembersJSON = `[
  {
    "Name": "Administrators",
    "Description": "Administrators have complete and unrestricted access to the computer/domain",
    "PrincipalSource": 1,
    "ObjectClass": "Group",
    "SID": {"BinaryLength": 16, "AccountDomainSid": null, "Value": "S-1-5-32-544"},
    "Members": [
      {"Sid": "S-1-5-21-1111111111-2222222222-3333333333-500", "Name": "HOST\\Administrator"},
      {"Sid": "S-1-5-21-4444444444-5555555555-6666666666-512", "Name": "CORP\\Domain Admins"},
      {"Sid": "S-1-5-21-1111111111-2222222222-3333333333-1005", "Name": "S-1-5-21-1111111111-2222222222-3333333333-1005"}
    ],
    "MembersError": false
  },
  {
    "Name": "Users",
    "Description": "Users are prevented from making accidental or intentional system-wide changes",
    "PrincipalSource": 1,
    "ObjectClass": "Group",
    "SID": {"BinaryLength": 16, "AccountDomainSid": null, "Value": "S-1-5-32-545"},
    "Members": {"Sid": "S-1-5-4", "Name": "NT AUTHORITY\\INTERACTIVE"},
    "MembersError": false
  },
  {
    "Name": "Remote Desktop Users",
    "Description": "",
    "PrincipalSource": 1,
    "ObjectClass": "Group",
    "SID": {"BinaryLength": 16, "AccountDomainSid": null, "Value": "S-1-5-32-555"},
    "Members": [],
    "MembersError": true
  }
]`

func TestParseWindowsLocalGroupsWithMembers(t *testing.T) {
	gs, err := ParseWindowsLocalGroups(strings.NewReader(groupsWithMembersJSON))
	require.NoError(t, err)
	require.Len(t, gs, 3)

	admins := winToGroup(gs[0])
	assert.Equal(t, "S-1-5-32-544", admins.Sid)
	assert.Equal(t, []string{
		`HOST\Administrator`,
		`CORP\Domain Admins`,
		"S-1-5-21-1111111111-2222222222-3333333333-1005",
	}, admins.Members)
	assert.Equal(t, []string{
		"S-1-5-21-1111111111-2222222222-3333333333-500",
		"S-1-5-21-4444444444-5555555555-6666666666-512",
		"S-1-5-21-1111111111-2222222222-3333333333-1005",
	}, admins.MemberSids)
	assert.False(t, admins.MembersUnknown)

	// ConvertTo-Json prints a group with one member as an object, not a list.
	users := winToGroup(gs[1])
	assert.Equal(t, []string{`NT AUTHORITY\INTERACTIVE`}, users.Members)
	assert.Equal(t, []string{"S-1-5-4"}, users.MemberSids)

	// Members that could not be read are unknown, not an empty group.
	rdp := winToGroup(gs[2])
	assert.Empty(t, rdp.Members)
	assert.True(t, rdp.MembersUnknown)
}

// A member without a name (the native path leaves it empty for a deleted
// account) is named by its SID.
func TestWinToGroupNamesMemberBySid(t *testing.T) {
	g := winToGroup(WindowsLocalGroup{
		Name:    "Administrators",
		SID:     WindowsSID{Value: "S-1-5-32-544"},
		Members: []WindowsGroupMember{{Sid: "S-1-5-21-1-2-3-1005"}},
	})
	assert.Equal(t, []string{"S-1-5-21-1-2-3-1005"}, g.Members)
}

// The command has to fit a Windows command line when encoded; groups are one
// PowerShell process, so the script is not staged.
func TestGetLocalGroupsCommandFitsCommandLine(t *testing.T) {
	assert.LessOrEqual(t, len(GetLocalGroupsCommand()), powershell.MaxCommandLength)
}

// On a domain controller Get-LocalGroup lists none of the BUILTIN groups, so
// the script must switch to the WinNT provider's local groups there and read
// their members through ADSI, since Get-LocalGroupMember cannot find them.
func TestGetLocalGroupsScriptListsBuiltinGroupsOnDomainController(t *testing.T) {
	assert.Contains(t, getLocalGroupsScript, `.ProductType -eq 'LanmanNT'`)
	assert.Contains(t, getLocalGroupsScript, `$c = [ADSI]'WinNT://.'`)
	assert.Contains(t, getLocalGroupsScript, `if ($a.groupType.Value -eq 4)`)
	assert.Contains(t, getLocalGroupsScript, `} else { Get-LocalGroup }`)
	assert.Contains(t, getLocalGroupsScript, `if ($dc) { throw }`)
}

// Measured: Windows Server 2022 de-DE domain controller (build 20348.5870),
// 2026-12-05, output of getLocalGroupsScript; the domain SID and NetBIOS
// domain name are replaced. `net localgroup` on the same host lists the same
// 33 groups: 28 BUILTIN and 5 domain-local groups of the domain.
func TestWindowsGroupsOnDomainController(t *testing.T) {
	out, err := os.ReadFile("testdata/windows-dc-groups.json")
	require.NoError(t, err)
	conn, err := mock.New(0, &inventory.Asset{
		Platform: &inventory.Platform{Family: []string{"windows", "os"}},
	}, mock.WithData(&mock.TomlData{Commands: map[string]*mock.Command{
		GetLocalGroupsCommand(): {Stdout: string(out)},
	}}))
	require.NoError(t, err)
	mgr := &WindowsGroupManager{conn: conn}

	list, err := mgr.List()
	require.NoError(t, err)
	assert.Len(t, list, 33)

	admins, err := mgr.Group("S-1-5-32-544")
	require.NoError(t, err)
	assert.Equal(t, "Administratoren", admins.Name)
	assert.Equal(t, []string{
		"S-1-5-21-1111111111-2222222222-3333333333-500",
		"S-1-5-21-1111111111-2222222222-3333333333-519",
		"S-1-5-21-1111111111-2222222222-3333333333-512",
	}, admins.MemberSids)
	assert.Equal(t, []string{`CORP\Administrator`, `CORP\Organisations-Admins`, `CORP\Domänen-Admins`}, admins.Members)
	assert.False(t, admins.MembersUnknown)

	rdp, err := mgr.Group("S-1-5-32-555")
	require.NoError(t, err)
	assert.Equal(t, "Remotedesktopbenutzer", rdp.Name)
	assert.Empty(t, rdp.Members)
	assert.False(t, rdp.MembersUnknown)

	dnsAdmins, err := mgr.Group("S-1-5-21-1111111111-2222222222-3333333333-1102")
	require.NoError(t, err)
	assert.Equal(t, "DnsAdmins", dnsAdmins.Name)
}
