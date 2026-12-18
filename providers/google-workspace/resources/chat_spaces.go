// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/google-workspace/connection"
	"golang.org/x/oauth2"
	chat "google.golang.org/api/chat/v1"
	"google.golang.org/api/googleapi"
)

// chatSpacesAdminQuery is the only query form the admin space search accepts
// for a full listing: `customer` is required with useAdminAccess and
// `customers/my_customer` is its only supported value, and `space_type` is
// required with `SPACE` as its only valid value.
const chatSpacesAdminQuery = `customer = "customers/my_customer" AND space_type = "SPACE"`

func (g *mqlGoogleworkspace) chatSpaces() ([]any, error) {
	conn := g.MqlRuntime.Connection.(*connection.GoogleWorkspaceConnection)
	service, err := chatService(conn)
	if err != nil {
		return nil, classifyChatError(err)
	}

	spaces, err := searchChatSpaces(service)
	if err != nil {
		return nil, classifyChatError(err)
	}

	res := make([]any, 0, len(spaces))
	for _, s := range spaces {
		r, err := CreateResource(g.MqlRuntime, "googleworkspace.chatSpace", chatSpaceArgs(s))
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// searchChatSpaces walks every page of the admin space search.
func searchChatSpaces(service *chat.Service) ([]*chat.Space, error) {
	res := []*chat.Space{}
	pageToken := ""
	for {
		call := service.Spaces.Search().
			UseAdminAccess(true).
			Query(chatSpacesAdminQuery).
			PageSize(1000)
		if pageToken != "" {
			call = call.PageToken(pageToken)
		}
		resp, err := call.Do()
		if err != nil {
			return nil, err
		}
		res = append(res, spacesFromSearch(resp)...)
		if resp.NextPageToken == "" || resp.NextPageToken == pageToken {
			break
		}
		pageToken = resp.NextPageToken
	}
	return res, nil
}

// spacesFromSearch reads the matched spaces from a search page. The API moved
// them from `spaces` to `results[].space`; a page carrying no `results` is read
// from `spaces` so a backend still answering in the old shape is not reported
// as an organization without spaces.
func spacesFromSearch(resp *chat.SearchSpacesResponse) []*chat.Space {
	if len(resp.Results) == 0 {
		out := make([]*chat.Space, 0, len(resp.Spaces))
		for _, s := range resp.Spaces {
			if s != nil {
				out = append(out, s)
			}
		}
		return out
	}
	out := make([]*chat.Space, 0, len(resp.Results))
	for _, r := range resp.Results {
		if r != nil && r.Space != nil {
			out = append(out, r.Space)
		}
	}
	return out
}

func chatSpaceArgs(s *chat.Space) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":                       llx.StringData("googleworkspace.chatSpace/" + s.Name),
		"name":                       llx.StringData(s.Name),
		"displayName":                llx.StringData(s.DisplayName),
		"spaceType":                  llx.StringData(s.SpaceType),
		"spaceThreadingState":        llx.StringData(s.SpaceThreadingState),
		"spaceHistoryState":          llx.StringData(s.SpaceHistoryState),
		"externalUserAllowed":        llx.BoolData(s.ExternalUserAllowed),
		"adminInstalled":             llx.BoolData(s.AdminInstalled),
		"importMode":                 llx.BoolData(s.ImportMode),
		"spaceUri":                   llx.StringData(s.SpaceUri),
		"sessionState":               llx.StringData(s.SessionState),
		"createTime":                 llx.TimeDataPtr(parseRFC3339(s.CreateTime)),
		"lastActiveTime":             llx.TimeDataPtr(parseRFC3339(s.LastActiveTime)),
		"importModeExpireTime":       llx.TimeDataPtr(parseRFC3339(s.ImportModeExpireTime)),
		"sessionEnableTime":          llx.TimeDataPtr(parseRFC3339(s.SessionEnableTime)),
		"accessState":                llx.NilData,
		"audience":                   llx.NilData,
		"joinedDirectHumanUserCount": llx.NilData,
		"joinedGroupCount":           llx.NilData,
		"permissionSettings":         llx.NilData,
	}
	if s.AccessSettings != nil {
		args["accessState"] = llx.StringData(s.AccessSettings.AccessState)
		args["audience"] = llx.StringData(s.AccessSettings.Audience)
	}
	if s.MembershipCount != nil {
		args["joinedDirectHumanUserCount"] = llx.IntData(s.MembershipCount.JoinedDirectHumanUserCount)
		args["joinedGroupCount"] = llx.IntData(s.MembershipCount.JoinedGroupCount)
	}
	if ps := chatPermissionSettingsToDict(s.PermissionSettings); ps != nil {
		args["permissionSettings"] = llx.DictData(ps)
	}
	return args
}

// chatPermissionSettingsToDict keys each returned permission setting by its
// API name. The SDK structs drop false booleans when marshaled (omitempty), so
// the three role flags are written out explicitly to keep `false` distinct from
// absent.
func chatPermissionSettingsToDict(ps *chat.PermissionSettings) map[string]any {
	if ps == nil {
		return nil
	}
	settings := map[string]*chat.PermissionSetting{
		"manageApps":             ps.ManageApps,
		"manageMembersAndGroups": ps.ManageMembersAndGroups,
		"manageWebhooks":         ps.ManageWebhooks,
		"modifySpaceDetails":     ps.ModifySpaceDetails,
		"postMessages":           ps.PostMessages,
		"replyMessages":          ps.ReplyMessages,
		"toggleHistory":          ps.ToggleHistory,
		"useAtMentionAll":        ps.UseAtMentionAll,
		"viewSpaceMembership":    ps.ViewSpaceMembership,
	}
	out := map[string]any{}
	for k, v := range settings {
		if v == nil {
			continue
		}
		out[k] = map[string]any{
			"managersAllowed":          v.ManagersAllowed,
			"assistantManagersAllowed": v.AssistantManagersAllowed,
			"membersAllowed":           v.MembersAllowed,
		}
	}
	return out
}

// classifyChatError gives a refused space search its error kind. The Chat API
// not being enabled on the service account's project is NotApplicable; a 403
// without that marker (no admin privilege for Chat) and a token request the
// delegation refuses for the Chat scope are Forbidden. Anything else is
// returned as is.
func classifyChatError(err error) error {
	if err == nil {
		return nil
	}
	var gerr *googleapi.Error
	if errors.As(err, &gerr) && gerr.Code == http.StatusForbidden {
		if saysAPIDisabled(gerr) {
			return llx.NotApplicable(err)
		}
		return llx.Forbidden(err, llx.WithPermissions(chat.ChatAdminSpacesReadonlyScope))
	}
	var rerr *oauth2.RetrieveError
	if errors.As(err, &rerr) && rerr.ErrorCode == "unauthorized_client" {
		return llx.Forbidden(err, llx.WithPermissions(chat.ChatAdminSpacesReadonlyScope))
	}
	return err
}

// saysAPIDisabled matches the reasons and the message Google returns when an
// API was never enabled on the calling project, for example
// "Google Chat API has not been used in project 123 before or it is disabled".
func saysAPIDisabled(gerr *googleapi.Error) bool {
	for _, item := range gerr.Errors {
		if item.Reason == "accessNotConfigured" || item.Reason == "SERVICE_DISABLED" {
			return true
		}
	}
	for _, d := range gerr.Details {
		if m, ok := d.(map[string]any); ok && m["reason"] == "SERVICE_DISABLED" {
			return true
		}
	}
	msg := strings.ToLower(gerr.Message)
	return strings.Contains(msg, "has not been used") || strings.Contains(msg, "it is disabled")
}

func (g *mqlGoogleworkspaceChatSpace) id() (string, error) {
	if g.Name.Error != nil {
		return "", g.Name.Error
	}
	return "googleworkspace.chatSpace/" + g.Name.Data, nil
}
