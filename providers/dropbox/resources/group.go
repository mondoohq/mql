// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"

	dropboxsdk "github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox"
	"github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox/team"
	"github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox/team_common"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/dropbox/connection"
)

// id returns the group ID as the resource's cache key. It is unique and
// stable across the team.
func (g *mqlDropboxGroup) id() (string, error) {
	return "dropbox.group/" + g.GroupId.Data, nil
}

// groups lists every team-managed group.
func (d *mqlDropbox) groups() ([]any, error) {
	return d.groupList.get(d.loadGroups)
}

// loadGroups reads the team's groups, fully paginating team/groups/list.
func (d *mqlDropbox) loadGroups() ([]any, error) {
	conn := d.conn()
	client := conn.Client()

	groups, err := pagedFetch(
		func() ([]*team_common.GroupSummary, string, bool, error) {
			resp, err := client.GroupsList(&team.GroupsListArg{Limit: 1000})
			if err != nil {
				return nil, "", false, err
			}
			return resp.Groups, resp.Cursor, resp.HasMore, nil
		},
		func(cursor string) ([]*team_common.GroupSummary, string, bool, error) {
			resp, err := client.GroupsListContinue(&team.GroupsListContinueArg{Cursor: cursor})
			if err != nil {
				return nil, "", false, err
			}
			return resp.Groups, resp.Cursor, resp.HasMore, nil
		},
	)
	if err != nil {
		return nil, classifyDropboxError(err, "groups.read")
	}

	var all []any
	for _, g := range groups {
		var managementType string
		if g.GroupManagementType != nil {
			managementType = g.GroupManagementType.Tag
		}

		r, err := CreateResource(d.MqlRuntime, "dropbox.group", map[string]*llx.RawData{
			"__id":           llx.StringData(g.GroupId),
			"groupId":        llx.StringData(g.GroupId),
			"name":           llx.StringData(g.GroupName),
			"externalId":     llx.StringData(g.GroupExternalId),
			"memberCount":    llx.IntData(int64(g.MemberCount)),
			"managementType": llx.StringData(managementType),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

// resolveGroups returns the known groups with the given IDs. An ID that is not
// among them becomes a group with only its groupId set, so a membership is
// never hidden.
func resolveGroups(runtime *plugin.Runtime, known []any, ids []string) ([]any, error) {
	byID := make(map[string]any, len(known))
	for _, item := range known {
		byID[item.(*mqlDropboxGroup).GroupId.Data] = item
	}
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		if group, ok := byID[id]; ok {
			out = append(out, group)
			continue
		}
		res, err := CreateResource(runtime, "dropbox.group", map[string]*llx.RawData{
			"__id":           llx.StringData(id),
			"groupId":        llx.StringData(id),
			"name":           llx.NilData,
			"externalId":     llx.NilData,
			"memberCount":    llx.NilData,
			"managementType": llx.NilData,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// members lists the group's members, fully paginating
// team/groups/members/list.
func (g *mqlDropboxGroup) members() ([]any, error) {
	client := g.MqlRuntime.Connection.(*connection.DropboxConnection).Client()
	groupID := g.GroupId.Data

	members, err := pagedFetch(
		func() ([]*team.GroupMemberInfo, string, bool, error) {
			arg := team.NewGroupsMembersListArg(&team.GroupSelector{
				Tagged:  dropboxsdk.Tagged{Tag: team.GroupSelectorGroupId},
				GroupId: groupID,
			})
			resp, err := client.GroupsMembersList(arg)
			if err != nil {
				return nil, "", false, err
			}
			return resp.Members, resp.Cursor, resp.HasMore, nil
		},
		func(cursor string) ([]*team.GroupMemberInfo, string, bool, error) {
			resp, err := client.GroupsMembersListContinue(&team.GroupsMembersListContinueArg{Cursor: cursor})
			if err != nil {
				return nil, "", false, err
			}
			return resp.Members, resp.Cursor, resp.HasMore, nil
		},
	)
	if err != nil {
		return nil, classifyDropboxError(err, "groups.read")
	}
	return newMqlDropboxGroupMembers(g.MqlRuntime, groupID, members)
}

// mqlDropboxGroupMemberInternal keeps the ID of the team member the entry is
// about.
type mqlDropboxGroupMemberInternal struct {
	cacheMemberID string
}

// newMqlDropboxGroupMembers maps a group's members to MQL resources.
func newMqlDropboxGroupMembers(runtime *plugin.Runtime, groupID string, members []*team.GroupMemberInfo) ([]any, error) {
	out := make([]any, 0, len(members))
	for _, m := range members {
		if m == nil || m.Profile == nil {
			continue
		}
		accessType := llx.NilData
		if m.AccessType != nil {
			accessType = optionalString(m.AccessType.Tag)
		}
		res, err := CreateResource(runtime, "dropbox.group.member", map[string]*llx.RawData{
			"__id":       llx.StringData("dropbox.group.member/" + groupID + "/" + m.Profile.TeamMemberId),
			"email":      llx.StringData(m.Profile.Email),
			"accessType": accessType,
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlDropboxGroupMember).cacheMemberID = m.Profile.TeamMemberId
		out = append(out, res)
	}
	return out, nil
}

// member resolves the team member from the team's member list.
func (g *mqlDropboxGroupMember) member() (*mqlDropboxMember, error) {
	root, err := dropboxRoot(g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	members, err := root.memberList.get(root.loadMembers)
	if err != nil {
		return nil, err
	}
	for _, item := range members {
		member, ok := item.(*mqlDropboxMember)
		if !ok {
			return nil, errors.New("unexpected team member type")
		}
		if member.TeamMemberId.Data == g.cacheMemberID {
			return member, nil
		}
	}
	g.Member.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
