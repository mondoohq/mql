// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"go.mondoo.com/mql/llx"
)

func TestNewMqlDropboxMember(t *testing.T) {
	root := loadedRoot(t, newTestRuntime())
	jane := root.memberList.items[0].(*mqlDropboxMember)
	joe := root.memberList.items[1].(*mqlDropboxMember)

	if jane.ExternalId.Data != "ext-1" || jane.PersistentId.Data != "saml-1" || !jane.DirectoryRestricted.Data {
		t.Errorf("identity = %q %q %v", jane.ExternalId.Data, jane.PersistentId.Data, jane.DirectoryRestricted.Data)
	}
	if jane.SuspendedAt.Data == nil || jane.SuspendedAt.Data.Year() != 2026 || !jane.InvitedAt.IsNull() {
		t.Errorf("suspendedAt = %v, invitedAt = %v", jane.SuspendedAt.Data, jane.InvitedAt.Data)
	}
	if jane.Role.Data != "Team, Support" {
		t.Errorf("role = %q", jane.Role.Data)
	}
	if len(jane.Roles.Data) != 2 {
		t.Fatalf("roles = %v", jane.Roles.Data)
	}
	support := jane.Roles.Data[1].(*mqlDropboxRole)
	if support.Id.Data != "pid_2" || support.Name.Data != "Support" || support.Description.Data != "Helps members" {
		t.Errorf("second role = %q %q %q", support.Id.Data, support.Name.Data, support.Description.Data)
	}

	if !joe.ExternalId.IsNull() || !joe.PersistentId.IsNull() || !joe.SuspendedAt.IsNull() || !joe.JoinedAt.IsNull() {
		t.Error("values the API omits are not null")
	}
	if joe.InvitedAt.Data == nil || joe.InvitedAt.Data.Month() != 2 {
		t.Errorf("invitedAt = %v", joe.InvitedAt.Data)
	}
}

func TestMemberGroups(t *testing.T) {
	root := loadedRoot(t, newTestRuntime())
	jane := root.memberList.items[0].(*mqlDropboxMember)

	groups := jane.GetGroups()
	if groups.Error != nil || len(groups.Data) != 2 {
		t.Fatalf("groups = %v (err=%v), want 2", groups.Data, groups.Error)
	}
	if groups.Data[0] != root.groupList.items[0] {
		t.Error("the first group is not the listed one")
	}
	unlisted := groups.Data[1].(*mqlDropboxGroup)
	if unlisted.GroupId.Data != "g:gone" || !unlisted.Name.IsNull() || !unlisted.MemberCount.IsNull() {
		t.Errorf("unlisted group invents values: %q %v", unlisted.GroupId.Data, unlisted.MemberCount)
	}

	if got := root.memberList.items[1].(*mqlDropboxMember).GetGroups(); got.Error != nil || got.IsNull() || len(got.Data) != 0 {
		t.Errorf("member without groups = %v (err=%v)", got.Data, got.Error)
	}
}

// Synthetic: a token without groups.read. A member in groups must report the
// refusal, not an empty list.
func TestMemberGroupsRefused(t *testing.T) {
	runtime := newTestRuntime()
	root, err := dropboxRoot(runtime)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = root.groupList.get(func() ([]any, error) {
		return nil, classifyDropboxError(parseSDKError(401, `{"error_summary":"missing_scope/..","error":{".tag":"missing_scope","required_scope":"groups.read"}}`), "groups.read")
	})
	m, err := newMqlDropboxMember(runtime, decodeMembers(t, memberListBody).Members[0])
	if err != nil {
		t.Fatal(err)
	}
	if got := m.(*mqlDropboxMember).GetGroups(); !errors.Is(got.Error, llx.ErrForbidden) {
		t.Errorf("groups error = %v, want forbidden", got.Error)
	}
}
