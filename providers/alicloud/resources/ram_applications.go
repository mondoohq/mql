// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	imsclient "github.com/alibabacloud-go/ims-20190815/v4/client"
	tea "github.com/alibabacloud-go/tea/tea"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
	"go.mondoo.com/mql/types"
)

// applications lists the account's OAuth applications. IMS is account-global,
// so one call covers the account. ListApplications takes no paging
// parameters and returns every application at once. Client secrets are not
// part of the response and are never read.
func (r *mqlAlicloudRam) applications() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.ImsClient()
	if err != nil {
		return nil, err
	}
	resp, err := client.ListApplications()
	if err != nil {
		return nil, classifyAlicloudError(err, "ram:ListApplications")
	}
	res := []any{}
	if resp == nil || resp.Body == nil || resp.Body.Applications == nil {
		return res, nil
	}
	for _, app := range resp.Body.Applications.Application {
		if app == nil || tea.StringValue(app.AppId) == "" {
			continue
		}
		mqlApp, err := CreateResource(r.MqlRuntime, "alicloud.ram.application", ramApplicationArgs(app))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlApp)
	}
	return res, nil
}

// ramApplicationArgs maps a ListApplications entry onto the resource fields.
func ramApplicationArgs(app *imsclient.ListApplicationsResponseBodyApplicationsApplication) map[string]*llx.RawData {
	redirectUris := []string{}
	if app.RedirectUris != nil {
		for _, uri := range app.RedirectUris.RedirectUri {
			if v := strings.TrimSpace(tea.StringValue(uri)); v != "" {
				redirectUris = append(redirectUris, v)
			}
		}
	}
	scopes := []string{}
	if app.DelegatedScope != nil && app.DelegatedScope.PredefinedScopes != nil {
		for _, scope := range app.DelegatedScope.PredefinedScopes.PredefinedScope {
			if scope == nil {
				continue
			}
			if v := strings.TrimSpace(tea.StringValue(scope.Name)); v != "" {
				scopes = append(scopes, v)
			}
		}
	}
	return map[string]*llx.RawData{
		"__id":                 llx.StringData("alicloud.ram.application/" + tea.StringValue(app.AppId)),
		"appId":                llx.StringDataPtr(app.AppId),
		"appName":              llx.StringDataPtr(app.AppName),
		"displayName":          llx.StringDataPtr(app.DisplayName),
		"appType":              llx.StringDataPtr(app.AppType),
		"assignmentType":       llx.StringDataPtr(app.AssignmentType),
		"needPrincipalConsent": llx.BoolDataPtr(app.NeedPrincipalConsent),
		"multiTenant":          llx.BoolDataPtr(app.IsMultiTenant),
		"protocolVersion":      llx.StringDataPtr(app.ProtocolVersion),
		"redirectUris":         llx.ArrayData(stringsToAny(redirectUris), types.String),
		"secretRequired":       llx.BoolDataPtr(app.SecretRequired),
		"delegatedScopes":      llx.ArrayData(stringsToAny(scopes), types.String),
		"accessTokenValidity":  llx.IntDataPtr(app.AccessTokenValidity),
		"refreshTokenValidity": llx.IntDataPtr(app.RefreshTokenValidity),
		"createDate":           llx.TimeDataPtr(parseAlicloudTime(app.CreateDate)),
		"updateDate":           llx.TimeDataPtr(parseAlicloudTime(app.UpdateDate)),
	}
}

func (r *mqlAlicloudRamApplication) id() (string, error) {
	return "alicloud.ram.application/" + r.AppId.Data, nil
}

// assignments walks every page of ListApplicationAssignments for the
// application.
func (r *mqlAlicloudRamApplication) assignments() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.AlicloudConnection)
	client, err := conn.ImsClient()
	if err != nil {
		return nil, err
	}

	res := []any{}
	req := &imsclient.ListApplicationAssignmentsRequest{AppId: new(r.AppId.Data)}
	for {
		resp, err := client.ListApplicationAssignments(req)
		if err != nil {
			return nil, classifyAlicloudError(err, "ram:ListApplicationAssignments")
		}
		if resp == nil || resp.Body == nil {
			break
		}
		if resp.Body.ApplicationAssignment != nil {
			for _, a := range resp.Body.ApplicationAssignment.ApplicationAssignmentInfo {
				if a == nil || tea.StringValue(a.PrincipalName) == "" {
					continue
				}
				principalType := tea.StringValue(a.PrincipalType)
				principalName := tea.StringValue(a.PrincipalName)
				assignment, err := CreateResource(r.MqlRuntime, "alicloud.ram.application.assignment", map[string]*llx.RawData{
					"__id":          llx.StringData("alicloud.ram.application/" + r.AppId.Data + "/" + principalType + "/" + principalName),
					"principalType": llx.StringDataPtr(a.PrincipalType),
					"principalName": llx.StringDataPtr(a.PrincipalName),
					"createTime":    llx.TimeDataPtr(parseAlicloudTime(a.CreateTime)),
				})
				if err != nil {
					return nil, err
				}
				res = append(res, assignment)
			}
		}
		next := tea.StringValue(resp.Body.NextToken)
		if ramNextTokenDone(tea.StringValue(req.NextToken), next) {
			break
		}
		req.NextToken = new(next)
	}
	return res, nil
}

// ramNextTokenDone reports whether a token-paged IMS listing is complete. An
// empty next token ends the walk, and so does a token equal to the one just
// sent, which would otherwise repeat the same page forever.
func ramNextTokenDone(sent, next string) bool {
	return next == "" || next == sent
}

// ramUserNameFromPrincipal returns the RAM user name from a user principal
// name of the form <username>@<account-id>.onaliyun.com. RAM user names cannot
// contain "@", so everything before the last one is the name. A value without
// "@" is taken as a bare user name.
func ramUserNameFromPrincipal(principalName string) string {
	principalName = strings.TrimSpace(principalName)
	if i := strings.LastIndex(principalName, "@"); i >= 0 {
		return principalName[:i]
	}
	return principalName
}

// ramResource returns the account's alicloud.ram resource, so the user and role
// listings it caches are reused rather than looked up per assignment.
func ramResource(runtime *plugin.Runtime) (*mqlAlicloudRam, error) {
	ram, err := CreateResource(runtime, "alicloud.ram", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return ram.(*mqlAlicloudRam), nil
}

// user resolves the assigned RAM user from the cached user listing.
func (r *mqlAlicloudRamApplicationAssignment) user() (*mqlAlicloudRamUser, error) {
	if !strings.EqualFold(r.PrincipalType.Data, "user") {
		r.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	ram, err := ramResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	users := ram.GetUsers()
	if users.Error != nil {
		return nil, users.Error
	}
	name := ramUserNameFromPrincipal(r.PrincipalName.Data)
	for _, entry := range users.Data {
		if u, ok := entry.(*mqlAlicloudRamUser); ok && u.UserName.Data == name {
			return u, nil
		}
	}
	r.User.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// role resolves the assigned RAM role from the cached role listing.
func (r *mqlAlicloudRamApplicationAssignment) role() (*mqlAlicloudRamRole, error) {
	if !strings.EqualFold(r.PrincipalType.Data, "role") {
		r.Role.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	ram, err := ramResource(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	roles := ram.GetRoles()
	if roles.Error != nil {
		return nil, roles.Error
	}
	name := strings.TrimSpace(r.PrincipalName.Data)
	for _, entry := range roles.Data {
		if role, ok := entry.(*mqlAlicloudRamRole); ok && role.RoleName.Data == name {
			return role, nil
		}
	}
	r.Role.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
