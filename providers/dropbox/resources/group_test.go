// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox/team"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func newTestRuntime() *plugin.Runtime {
	return plugin.NewRuntime(nil, nil, false, CreateResource, NewResource, GetData, SetData, nil)
}

func decodeMembers(t *testing.T, body string) *team.MembersListV2Result {
	t.Helper()
	var res team.MembersListV2Result
	if err := json.Unmarshal([]byte(body), &res); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return &res
}

// Synthetic: a member list in the API's JSON shape; no live team was read.
const memberListBody = `{"members":[
	{"profile":{"team_member_id":"dbmid:1","email":"jane@example.com","email_verified":true,
		"status":{".tag":"suspended"},"name":{"display_name":"Jane"},"membership_type":{".tag":"full"},
		"external_id":"ext-1","persistent_id":"saml-1","is_directory_restricted":true,
		"joined_on":"2025-01-02T03:04:05Z","suspended_on":"2026-01-02T03:04:05Z",
		"groups":["g:1","g:gone"],"member_folder_id":"1","root_folder_id":"2"},
	 "roles":[{"role_id":"pid_1","name":"Team","description":"Manages everything"},
	          {"role_id":"pid_2","name":"Support","description":"Helps members"}]},
	{"profile":{"team_member_id":"dbmid:2","email":"joe@example.com","email_verified":false,
		"status":{".tag":"invited"},"name":{"display_name":"Joe"},"membership_type":{".tag":"full"},
		"invited_on":"2026-02-03T04:05:06Z","groups":[],"member_folder_id":"1","root_folder_id":"2"}}
],"cursor":"c","has_more":false}`

// loadedRoot fills the runtime's member list from memberListBody and its group
// list with the single group g:1.
func loadedRoot(t *testing.T, runtime *plugin.Runtime) *mqlDropbox {
	t.Helper()
	root, err := dropboxRoot(runtime)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := resolveGroups(runtime, nil, []string{"g:1"})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = root.groupList.get(func() ([]any, error) { return groups, nil })
	_, err = root.memberList.get(func() ([]any, error) {
		var out []any
		for _, m := range decodeMembers(t, memberListBody).Members {
			r, err := newMqlDropboxMember(runtime, m)
			if err != nil {
				return nil, err
			}
			out = append(out, r)
		}
		return out, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func TestGroupMembers(t *testing.T) {
	runtime := newTestRuntime()
	root := loadedRoot(t, runtime)

	// Synthetic: an owner, a member the team list does not return, and an entry
	// without a profile.
	var page team.GroupsMembersListResult
	if err := json.Unmarshal([]byte(`{"members":[
		{"profile":{"team_member_id":"dbmid:1","email":"jane@example.com"},"access_type":{".tag":"owner"}},
		{"profile":{"team_member_id":"dbmid:9","email":"gone@example.com"},"access_type":{".tag":"member"}},
		{"access_type":{".tag":"member"}}
	],"cursor":"c","has_more":false}`), &page); err != nil {
		t.Fatal(err)
	}
	inFirst, err := newMqlDropboxGroupMembers(runtime, "g:1", page.Members)
	if err != nil {
		t.Fatal(err)
	}
	if len(inFirst) != 2 {
		t.Fatalf("got %d members, want 2", len(inFirst))
	}
	owner := inFirst[0].(*mqlDropboxGroupMember)
	if owner.Email.Data != "jane@example.com" || owner.AccessType.Data != "owner" {
		t.Errorf("owner = %q %q", owner.Email.Data, owner.AccessType.Data)
	}
	if got := owner.GetMember(); got.Error != nil || any(got.Data) != root.memberList.items[0] {
		t.Errorf("owner.member = %v (err=%v), want the listed member", got.Data, got.Error)
	}
	if got := inFirst[1].(*mqlDropboxGroupMember).GetMember(); got.Error != nil || !got.IsNull() {
		t.Errorf("unlisted member = %v (err=%v), want null", got.Data, got.Error)
	}

	// The same person holds a different access type in another group.
	page.Members[0].AccessType.Tag = "member"
	inSecond, err := newMqlDropboxGroupMembers(runtime, "g:2", page.Members[:1])
	if err != nil {
		t.Fatal(err)
	}
	if got := inSecond[0].(*mqlDropboxGroupMember).AccessType.Data; got != "member" {
		t.Errorf("access type in the second group = %q, want member", got)
	}
}
