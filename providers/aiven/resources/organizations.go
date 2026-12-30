// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/aiven/go-client-codegen/handler/accountauthentication"
	"github.com/aiven/go-client-codegen/handler/applicationuser"
	"github.com/aiven/go-client-codegen/handler/domain"
	"github.com/aiven/go-client-codegen/handler/organization"
	"github.com/aiven/go-client-codegen/handler/organizationuser"
	"github.com/aiven/go-client-codegen/handler/usergroup"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aiven/connection"
	"go.mondoo.com/mql/types"
)

// Aiven roles and permissions named on refused reads. Where the API reference
// (the "Required roles or permissions" line of each operation in
// go-client-codegen) names one, it is used as is: listing a user's tokens,
// application users and domains is documented as needing the write
// permission, since Aiven defines no read permission for them. Listing users,
// user groups and group members documents none, so the read permission of the
// same area is named.
const (
	permUsersRead     = "organization:users:read"
	permUsersWrite    = "organization:users:write"
	permGroupsRead    = "organization:groups:read"
	permAppUsersWrite = "organization:app_users:write"
	permDomainsWrite  = "organization:domains:write"
	permPermsRead     = "project:permissions:read"
	permAuditLogsRead = "project:audit_logs:read"
)

// --- cached reads ----------------------------------------------------------

func listOrgUsers(conn *connection.AivenConnection, orgID string) ([]organizationuser.UserOut, error) {
	return connection.Cached(conn, "orgusers/"+orgID, func() ([]organizationuser.UserOut, error) {
		res, err := conn.Client().OrganizationUserList(context.Background(), orgID)
		return res, connection.Classify(err, permUsersRead)
	})
}

func listUserGroups(conn *connection.AivenConnection, orgID string) ([]usergroup.UserGroupOut, error) {
	return connection.Cached(conn, "usergroups/"+orgID, func() ([]usergroup.UserGroupOut, error) {
		res, err := conn.Client().UserGroupsList(context.Background(), orgID)
		return res, connection.Classify(err, permGroupsRead)
	})
}

func listAuthMethods(conn *connection.AivenConnection, accountID string) ([]accountauthentication.AuthenticationMethodOut, error) {
	return connection.Cached(conn, "authmethods/"+accountID, func() ([]accountauthentication.AuthenticationMethodOut, error) {
		res, err := conn.Client().AccountAuthenticationMethodsList(context.Background(), accountID)
		return res, connection.Classify(err)
	})
}

func getAuthConfig(conn *connection.AivenConnection, orgID string) (*organization.OrganizationAuthenticationConfigGetOut, error) {
	return connection.Cached(conn, "authconfig/"+orgID, func() (*organization.OrganizationAuthenticationConfigGetOut, error) {
		res, err := conn.Client().OrganizationAuthenticationConfigGet(context.Background(), orgID)
		return res, connection.Classify(err)
	})
}

// listGroupMembers reads the members of one user group.
func listGroupMembers(conn *connection.AivenConnection, orgID, groupID string) ([]usergroup.MemberOut, error) {
	return connection.Cached(conn, "groupmembers/"+orgID+"/"+groupID, func() ([]usergroup.MemberOut, error) {
		res, err := conn.Client().UserGroupMemberList(context.Background(), orgID, groupID)
		return res, connection.Classify(err, permGroupsRead)
	})
}

// groupIDsByUser maps each user of an organization onto the IDs of the user
// groups they belong to, in group list order. Aiven lists membership only per
// group, so every group's members are read, a few groups at a time, once per
// connection; group.members reads the same cached lists.
func groupIDsByUser(conn *connection.AivenConnection, orgID string) (map[string][]string, error) {
	return connection.Cached(conn, "groupsbyuser/"+orgID, func() (map[string][]string, error) {
		groups, err := listUserGroups(conn, orgID)
		if err != nil {
			return nil, err
		}
		members := make([][]usergroup.MemberOut, len(groups))
		errs := make([]error, len(groups))
		forEachBounded(len(groups), func(i int) {
			members[i], errs[i] = listGroupMembers(conn, orgID, groups[i].UserGroupId)
		})
		for _, err := range errs {
			if err != nil {
				return nil, err
			}
		}
		return indexMembership(groups, members), nil
	})
}

// indexMembership inverts per-group member lists into user ID to group IDs. A
// user listed twice in one group is counted once.
func indexMembership(groups []usergroup.UserGroupOut, members [][]usergroup.MemberOut) map[string][]string {
	byUser := map[string][]string{}
	for i := range groups {
		seen := map[string]struct{}{}
		for _, m := range members[i] {
			if _, dup := seen[m.UserId]; dup {
				continue
			}
			seen[m.UserId] = struct{}{}
			byUser[m.UserId] = append(byUser[m.UserId], groups[i].UserGroupId)
		}
	}
	return byUser
}

// listPermissions reads the roles granted on an organization or a project.
func listPermissions(conn *connection.AivenConnection, orgID string, resourceType organization.ResourceType, resourceID string) ([]organization.PermissionOut, error) {
	return connection.Cached(conn, "permissions/"+orgID+"/"+string(resourceType)+"/"+resourceID, func() ([]organization.PermissionOut, error) {
		res, err := conn.Client().PermissionsGet(context.Background(), orgID, resourceType, resourceID)
		return res, connection.Classify(err, permPermsRead)
	})
}

// --- organization ----------------------------------------------------------

type mqlAivenOrganizationInternal struct {
	accountID string
}

func newOrganization(runtime *plugin.Runtime, o *organization.OrganizationOut) (*mqlAivenOrganization, error) {
	res, err := CreateResource(runtime, "aiven.organization", map[string]*llx.RawData{
		"__id":      llx.StringData(o.OrganizationId),
		"id":        llx.StringData(o.OrganizationId),
		"name":      llx.StringData(o.OrganizationName),
		"tier":      llx.StringData(string(o.Tier)),
		"createdAt": timeData(o.CreateTime),
		"updatedAt": timeData(o.UpdateTime),
	})
	if err != nil {
		return nil, err
	}
	org := res.(*mqlAivenOrganization)
	org.accountID = o.AccountId
	return org, nil
}

// organizationByID resolves an organization from the cached list, or nil when
// the token cannot see it.
func organizationByID(runtime *plugin.Runtime, id string) (*mqlAivenOrganization, error) {
	if id == "" {
		return nil, nil
	}
	conn := aivenConn(runtime)
	byID, err := cachedIndex(conn, "organizations", func() ([]organization.OrganizationOut, error) { return listOrganizations(conn) },
		func(o *organization.OrganizationOut) string { return o.OrganizationId })
	if err != nil {
		return nil, err
	}
	o, ok := byID[id]
	if !ok {
		return nil, nil
	}
	return newOrganization(runtime, o)
}

// initAivenOrganization resolves an organization selected by id or name
// against the organizations the token can read.
func initAivenOrganization(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id, _ := stringArg(args, "id")
	name, _ := stringArg(args, "name")
	if id == "" && name == "" {
		return nil, nil, fmt.Errorf(`aiven.organization needs an id or a name, for example aiven.organization(id: "org1a2b3c4d5e6")`)
	}
	orgs, err := listOrganizations(aivenConn(runtime))
	if err != nil {
		return nil, nil, err
	}
	var match *organization.OrganizationOut
	for i := range orgs {
		if (id != "" && orgs[i].OrganizationId != id) || (name != "" && orgs[i].OrganizationName != name) {
			continue
		}
		if match != nil {
			return nil, nil, fmt.Errorf("aiven.organization with name %q matches more than one organization, select it by id", name)
		}
		match = &orgs[i]
	}
	if match == nil {
		return nil, nil, fmt.Errorf("aiven.organization %s not found", describeLookup(map[string]string{"id": id, "name": name}))
	}
	o, err := newOrganization(runtime, match)
	if err != nil {
		return nil, nil, err
	}
	return args, o, nil
}

// authConfigBool reads one field of the organization's authentication policy.
// The API leaves a field the policy does not set null, and so does this: the
// API reference documents no default for them, so reporting false would claim
// a setting nobody read.
func (o *mqlAivenOrganization) authConfigBool(field *plugin.TValue[bool], pick func(*organization.OrganizationAuthenticationConfigGetOut) *bool) (bool, error) {
	cfg, err := getAuthConfig(aivenConn(o.MqlRuntime), o.Id.Data)
	if err != nil {
		return false, err
	}
	if cfg == nil {
		setNull(field)
		return false, nil
	}
	v := pick(cfg)
	if v == nil {
		setNull(field)
		return false, nil
	}
	return *v, nil
}

func (o *mqlAivenOrganization) passwordAuthEnabled() (bool, error) {
	return o.authConfigBool(&o.PasswordAuthEnabled, func(c *organization.OrganizationAuthenticationConfigGetOut) *bool { return c.PasswordAuthEnabled })
}

func (o *mqlAivenOrganization) samlEnabled() (bool, error) {
	return o.authConfigBool(&o.SamlEnabled, func(c *organization.OrganizationAuthenticationConfigGetOut) *bool { return c.SamlEnabled })
}

func (o *mqlAivenOrganization) samlAllowExternal() (bool, error) {
	return o.authConfigBool(&o.SamlAllowExternal, func(c *organization.OrganizationAuthenticationConfigGetOut) *bool { return c.SamlAllowExternal })
}

func (o *mqlAivenOrganization) oauthEnabled() (bool, error) {
	return o.authConfigBool(&o.OauthEnabled, func(c *organization.OrganizationAuthenticationConfigGetOut) *bool { return c.OauthEnabled })
}

func (o *mqlAivenOrganization) twoFactorRequired() (bool, error) {
	return o.authConfigBool(&o.TwoFactorRequired, func(c *organization.OrganizationAuthenticationConfigGetOut) *bool { return c.TwoFactorRequired })
}

func (o *mqlAivenOrganization) personalTokensEnabled() (bool, error) {
	return o.authConfigBool(&o.PersonalTokensEnabled, func(c *organization.OrganizationAuthenticationConfigGetOut) *bool { return c.PersonalTokensEnabled })
}

func (o *mqlAivenOrganization) personalTokensRequireAllowedAuthMethod() (bool, error) {
	return o.authConfigBool(&o.PersonalTokensRequireAllowedAuthMethod, func(c *organization.OrganizationAuthenticationConfigGetOut) *bool {
		return c.PersonalTokensRequireAllowedAuthMethod
	})
}

func (o *mqlAivenOrganization) mcpEnabled() (bool, error) {
	return o.authConfigBool(&o.McpEnabled, func(c *organization.OrganizationAuthenticationConfigGetOut) *bool { return c.McpEnabled })
}

func (o *mqlAivenOrganization) mcpReadOnly() (bool, error) {
	return o.authConfigBool(&o.McpReadOnly, func(c *organization.OrganizationAuthenticationConfigGetOut) *bool { return c.McpReadOnly })
}

func (o *mqlAivenOrganization) authenticationMethods() ([]any, error) {
	if o.accountID == "" {
		return []any{}, nil
	}
	methods, err := listAuthMethods(aivenConn(o.MqlRuntime), o.accountID)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(methods))
	for i := range methods {
		m, err := newAuthMethod(o.MqlRuntime, o.Id.Data, &methods[i])
		if err != nil {
			return nil, err
		}
		res = append(res, m)
	}
	return res, nil
}

func (o *mqlAivenOrganization) domains() ([]any, error) {
	conn := aivenConn(o.MqlRuntime)
	domains, err := conn.Client().OrganizationDomainsList(context.Background(), o.Id.Data)
	if err != nil {
		return nil, connection.Classify(err, permDomainsWrite)
	}
	res := make([]any, 0, len(domains))
	for i := range domains {
		d, err := newDomain(o.MqlRuntime, o.Id.Data, o.accountID, &domains[i])
		if err != nil {
			return nil, err
		}
		res = append(res, d)
	}
	return res, nil
}

func (o *mqlAivenOrganization) users() ([]any, error) {
	users, err := listOrgUsers(aivenConn(o.MqlRuntime), o.Id.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(users))
	for i := range users {
		u, err := newOrgUser(o.MqlRuntime, o.Id.Data, &users[i])
		if err != nil {
			return nil, err
		}
		res = append(res, u)
	}
	return res, nil
}

func (o *mqlAivenOrganization) userGroups() ([]any, error) {
	groups, err := listUserGroups(aivenConn(o.MqlRuntime), o.Id.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(groups))
	for i := range groups {
		g, err := newUserGroup(o.MqlRuntime, o.Id.Data, &groups[i])
		if err != nil {
			return nil, err
		}
		res = append(res, g)
	}
	return res, nil
}

func (o *mqlAivenOrganization) applicationUsers() ([]any, error) {
	conn := aivenConn(o.MqlRuntime)
	users, err := conn.Client().ApplicationUsersList(context.Background(), o.Id.Data)
	if err != nil {
		return nil, connection.Classify(err, permAppUsersWrite)
	}
	res := make([]any, 0, len(users))
	for i := range users {
		u := users[i]
		r, err := CreateResource(o.MqlRuntime, "aiven.organization.applicationUser", map[string]*llx.RawData{
			"__id":         llx.StringData(o.Id.Data + "/" + u.UserId),
			"id":           llx.StringData(u.UserId),
			"name":         llx.StringData(u.Name),
			"email":        llx.StringData(u.UserEmail),
			"isSuperAdmin": llx.BoolData(u.IsSuperAdmin),
			"createdAt":    timeData(u.CreateTime),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlAivenOrganizationApplicationUser).orgID = o.Id.Data
		res = append(res, r)
	}
	return res, nil
}

func (o *mqlAivenOrganization) permissions() ([]any, error) {
	perms, err := listPermissions(aivenConn(o.MqlRuntime), o.Id.Data, organization.ResourceTypeOrganization, o.Id.Data)
	if err != nil {
		return nil, err
	}
	return newPermissions(o.MqlRuntime, o.Id.Data, string(organization.ResourceTypeOrganization), o.Id.Data, perms)
}

// auditLogPageSize is the number of audit log entries asked for per request.
const auditLogPageSize = 100

// listAuditLog walks the organization's audit log over the API's default
// window, the last 30 days, newest entry first. The first request states the
// order; every later one carries only the cursor, which encodes it.
func listAuditLog(conn *connection.AivenConnection, orgID string) ([]organization.EventOut, error) {
	res := []organization.EventOut{}
	in := &organization.OrganizationEventLogsGetIn{
		Limit:   new(auditLogPageSize),
		OrderBy: organization.OrderByTypeCreateTimeDesc,
	}
	seen := map[string]struct{}{}
	for {
		page, err := conn.Client().OrganizationEventLogsGet(context.Background(), orgID, in)
		if err != nil {
			return nil, connection.Classify(err)
		}
		res = append(res, page.Events...)
		next := strPtr(page.Next)
		if next == "" {
			return res, nil
		}
		if _, dup := seen[next]; dup {
			return nil, fmt.Errorf("aiven: the audit log of organization %s returned the same page cursor twice", orgID)
		}
		seen[next] = struct{}{}
		in = &organization.OrganizationEventLogsGetIn{Limit: new(auditLogPageSize), Cursor: &next}
	}
}

func (o *mqlAivenOrganization) auditLog() ([]any, error) {
	events, err := listAuditLog(aivenConn(o.MqlRuntime), o.Id.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(events))
	for i := range events {
		e := events[i]
		metadata := llx.NilData
		if e.Metadata != nil {
			metadata = llx.DictData(e.Metadata)
		}
		r, err := CreateResource(o.MqlRuntime, "aiven.organization.auditLogEntry", map[string]*llx.RawData{
			"__id":      llx.StringData(o.Id.Data + "/auditLog/" + e.LogEntryId),
			"id":        llx.StringData(e.LogEntryId),
			"eventType": llx.StringData(e.EventType),
			"summary":   llx.StringData(e.Summary),
			"createdAt": timeData(e.CreateTime),
			"actorName": llx.StringDataPtr(e.Actor),
			"projectId": llx.StringDataPtr(e.ProjectId),
			"serviceId": llx.StringDataPtr(e.ServiceId),
			"unitId":    llx.StringDataPtr(e.UnitId),
			"metadata":  metadata,
		})
		if err != nil {
			return nil, err
		}
		entry := r.(*mqlAivenOrganizationAuditLogEntry)
		entry.orgID = o.Id.Data
		entry.actorUserID = strPtr(e.ActorUserId)
		entry.billingGroupID = strPtr(e.BillingGroupId)
		res = append(res, entry)
	}
	return res, nil
}

type mqlAivenOrganizationAuditLogEntryInternal struct {
	orgID          string
	actorUserID    string
	billingGroupID string
}

func (e *mqlAivenOrganizationAuditLogEntry) actor() (*mqlAivenOrganizationUser, error) {
	if e.actorUserID == "" {
		setNull(&e.Actor)
		return nil, nil
	}
	u, err := orgUserByID(e.MqlRuntime, e.orgID, e.actorUserID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		setNull(&e.Actor)
	}
	return u, nil
}

// billingGroup resolves the billing group from the cached project list, which
// is where the provider learns a billing group's name.
func (e *mqlAivenOrganizationAuditLogEntry) billingGroup() (*mqlAivenBillingGroup, error) {
	if e.billingGroupID != "" {
		projects, err := listProjects(aivenConn(e.MqlRuntime))
		if err != nil {
			return nil, err
		}
		for i := range projects {
			if projects[i].BillingGroupId == e.billingGroupID {
				return newBillingGroup(e.MqlRuntime, projects[i].BillingGroupId, projects[i].BillingGroupName)
			}
		}
	}
	setNull(&e.BillingGroup)
	return nil, nil
}

func (o *mqlAivenOrganization) projects() ([]any, error) {
	projects, err := listProjects(aivenConn(o.MqlRuntime))
	if err != nil {
		return nil, err
	}
	res := []any{}
	for i := range projects {
		if projects[i].OrganizationId != o.Id.Data {
			continue
		}
		p, err := newProject(o.MqlRuntime, &projects[i])
		if err != nil {
			return nil, err
		}
		res = append(res, p)
	}
	return res, nil
}

// --- authentication methods -----------------------------------------------

type mqlAivenOrganizationAuthenticationMethodInternal struct {
	orgID           string
	autoJoinGroupID string
}

func newAuthMethod(runtime *plugin.Runtime, orgID string, m *accountauthentication.AuthenticationMethodOut) (*mqlAivenOrganizationAuthenticationMethod, error) {
	certNotAfter := llx.NilData
	if t := parseTime(strPtr(m.SamlCertificateNotValidAfter)); t != nil {
		certNotAfter = llx.TimeData(*t)
	}
	res, err := CreateResource(runtime, "aiven.organization.authenticationMethod", map[string]*llx.RawData{
		"__id":                           llx.StringData(orgID + "/" + m.AuthenticationMethodId),
		"id":                             llx.StringData(m.AuthenticationMethodId),
		"name":                           llx.StringData(strPtr(m.AuthenticationMethodName)),
		"type":                           llx.StringData(string(m.AuthenticationMethodType)),
		"state":                          llx.StringData(string(m.State)),
		"enabled":                        llx.BoolData(m.AuthenticationMethodEnabled),
		"createdAt":                      timeData(m.CreateTime),
		"updatedAt":                      timeData(m.UpdateTime),
		"samlIdpUrl":                     llx.StringData(strPtr(m.SamlIdpUrl)),
		"samlEntityId":                   llx.StringData(strPtr(m.SamlEntityId)),
		"samlVariant":                    llx.StringData(string(m.SamlVariant)),
		"samlDigestAlgorithm":            llx.StringData(string(m.SamlDigestAlgorithm)),
		"samlSignatureAlgorithm":         llx.StringData(string(m.SamlSignatureAlgorithm)),
		"samlAssertionSignedEnabled":     boolPtrData(m.SamlAssertionSignedEnabled),
		"samlAuthnRequestsSignedEnabled": boolPtrData(m.SamlAuthnRequestsSignedEnabled),
		"samlIdpLoginAllowed":            boolPtrData(m.SamlIdpLoginAllowed),
		"samlJoinGroups":                 boolPtrData(m.SamlJoinGroups),
		"samlCertificateNotAfter":        certNotAfter,
		"scimEnabled":                    boolPtrData(m.ScimEnabled),
		"authTokenMaxAgeSeconds":         intPtrData(m.AuthTokenMaxAgeSeconds),
		"authTokenExtendWhenUsed":        boolPtrData(m.AuthTokenExtendWhenUsed),
	})
	if err != nil {
		return nil, err
	}
	am := res.(*mqlAivenOrganizationAuthenticationMethod)
	am.orgID = orgID
	am.autoJoinGroupID = m.AutoJoinUserGroupId
	return am, nil
}

func (m *mqlAivenOrganizationAuthenticationMethod) autoJoinUserGroup() (*mqlAivenOrganizationUserGroup, error) {
	g, err := userGroupByID(m.MqlRuntime, m.orgID, m.autoJoinGroupID)
	if err != nil {
		return nil, err
	}
	if g == nil {
		setNull(&m.AutoJoinUserGroup)
	}
	return g, nil
}

// --- domains --------------------------------------------------------------

type mqlAivenOrganizationDomainInternal struct {
	orgID     string
	accountID string
	methodIDs []string
}

func newDomain(runtime *plugin.Runtime, orgID, accountID string, d *domain.DomainOut) (*mqlAivenOrganizationDomain, error) {
	// The challenge token is a verification secret and is never read.
	res, err := CreateResource(runtime, "aiven.organization.domain", map[string]*llx.RawData{
		"__id":             llx.StringData(orgID + "/" + d.DomainId),
		"id":               llx.StringData(d.DomainId),
		"name":             llx.StringData(d.DomainName),
		"state":            llx.StringData(string(d.State)),
		"verificationType": llx.StringData(string(d.VerificationType)),
		"createdAt":        timeData(d.CreateTime),
	})
	if err != nil {
		return nil, err
	}
	dom := res.(*mqlAivenOrganizationDomain)
	dom.orgID = orgID
	dom.accountID = accountID
	dom.methodIDs = d.LinkedAuthenticationMethodIds
	return dom, nil
}

func (d *mqlAivenOrganizationDomain) authenticationMethods() ([]any, error) {
	if len(d.methodIDs) == 0 || d.accountID == "" {
		return []any{}, nil
	}
	methods, err := listAuthMethods(aivenConn(d.MqlRuntime), d.accountID)
	if err != nil {
		return nil, err
	}
	want := make(map[string]bool, len(d.methodIDs))
	for _, id := range d.methodIDs {
		want[id] = true
	}
	res := []any{}
	for i := range methods {
		if !want[methods[i].AuthenticationMethodId] {
			continue
		}
		m, err := newAuthMethod(d.MqlRuntime, d.orgID, &methods[i])
		if err != nil {
			return nil, err
		}
		res = append(res, m)
	}
	return res, nil
}

// --- users ----------------------------------------------------------------

type mqlAivenOrganizationUserInternal struct {
	orgID string
}

func newOrgUser(runtime *plugin.Runtime, orgID string, u *organizationuser.UserOut) (*mqlAivenOrganizationUser, error) {
	res, err := CreateResource(runtime, "aiven.organization.user", map[string]*llx.RawData{
		"__id":              llx.StringData(orgID + "/" + u.UserId),
		"id":                llx.StringData(u.UserId),
		"email":             llx.StringData(u.UserInfo.UserEmail),
		"realName":          llx.StringData(u.UserInfo.RealName),
		"state":             llx.StringData(string(u.State)),
		"isSuperAdmin":      llx.BoolData(u.IsSuperAdmin),
		"isApplicationUser": llx.BoolData(u.UserInfo.IsApplicationUser),
		"managedByScim":     llx.BoolData(u.UserInfo.ManagedByScim),
		"joinedAt":          timeData(u.JoinTime),
		"lastActivityAt":    timeData(u.LastActivityTime),
		"createdAt":         timeData(u.UserInfo.CreateTime),
	})
	if err != nil {
		return nil, err
	}
	user := res.(*mqlAivenOrganizationUser)
	user.orgID = orgID
	return user, nil
}

// orgUserByID resolves an organization user from the cached user list, or
// nil when the user is not a member.
func orgUserByID(runtime *plugin.Runtime, orgID, userID string) (*mqlAivenOrganizationUser, error) {
	if orgID == "" || userID == "" {
		return nil, nil
	}
	conn := aivenConn(runtime)
	byID, err := cachedIndex(conn, "orgusers/"+orgID, func() ([]organizationuser.UserOut, error) { return listOrgUsers(conn, orgID) },
		func(u *organizationuser.UserOut) string { return u.UserId })
	if err != nil {
		return nil, err
	}
	u, ok := byID[userID]
	if !ok {
		return nil, nil
	}
	return newOrgUser(runtime, orgID, u)
}

// groups lists the user groups the user belongs to.
func (u *mqlAivenOrganizationUser) groups() ([]any, error) {
	byUser, err := groupIDsByUser(aivenConn(u.MqlRuntime), u.orgID)
	if err != nil {
		return nil, err
	}
	ids := byUser[u.Id.Data]
	res := make([]any, 0, len(ids))
	for _, id := range ids {
		g, err := userGroupByID(u.MqlRuntime, u.orgID, id)
		if err != nil {
			return nil, err
		}
		if g != nil {
			res = append(res, g)
		}
	}
	return res, nil
}

// permissions lists the grants naming the user directly, on the organization
// and on each of its projects. The project grant lists are read a few at a
// time. A project whose grants the token may not read is skipped and logged,
// so one restricted project does not hide the grants of the others. When every
// project refuses, the refusal is returned: the organization's grants alone
// would read as the complete list.
func (u *mqlAivenOrganizationUser) permissions() ([]any, error) {
	conn := aivenConn(u.MqlRuntime)
	orgPerms, err := listPermissions(conn, u.orgID, organization.ResourceTypeOrganization, u.orgID)
	if err != nil {
		return nil, err
	}
	res, err := newPermissions(u.MqlRuntime, u.orgID, string(organization.ResourceTypeOrganization), u.orgID, userGrants(orgPerms, u.Id.Data))
	if err != nil {
		return nil, err
	}

	projects, err := listProjects(conn)
	if err != nil {
		return nil, err
	}
	var names []string
	for i := range projects {
		if projects[i].OrganizationId == u.orgID {
			names = append(names, projects[i].ProjectName)
		}
	}
	perms := make([][]organization.PermissionOut, len(names))
	errs := make([]error, len(names))
	forEachBounded(len(names), func(i int) {
		perms[i], errs[i] = listPermissions(conn, u.orgID, organization.ResourceTypeProject, names[i])
	})
	var refusal error
	answered := false
	for i, name := range names {
		if errs[i] != nil {
			if errors.Is(errs[i], llx.ErrForbidden) {
				if refusal == nil {
					refusal = errs[i]
				}
				log.Debug().Err(errs[i]).Str("project", name).Msg("aiven> skipping project whose permissions cannot be read")
				continue
			}
			return nil, errs[i]
		}
		answered = true
		grants, err := newPermissions(u.MqlRuntime, u.orgID, string(organization.ResourceTypeProject), name, userGrants(perms[i], u.Id.Data))
		if err != nil {
			return nil, err
		}
		res = append(res, grants...)
	}
	if refusal != nil && !answered {
		return nil, refusal
	}
	return res, nil
}

// userGrants keeps the grants whose principal is the given user.
func userGrants(perms []organization.PermissionOut, userID string) []organization.PermissionOut {
	var out []organization.PermissionOut
	for _, p := range perms {
		if p.PrincipalType == organization.PrincipalTypeUser && p.PrincipalId == userID {
			out = append(out, p)
		}
	}
	return out
}

func (u *mqlAivenOrganizationUser) tokens() ([]any, error) {
	conn := aivenConn(u.MqlRuntime)
	tokens, err := conn.Client().OrganizationUserTokensList(context.Background(), u.orgID, u.Id.Data)
	if err != nil {
		return nil, connection.Classify(err, permUsersWrite)
	}
	res := make([]any, 0, len(tokens))
	for i := range tokens {
		t := tokens[i]
		// The token prefix identifies the token within the user. It is part of
		// the credential, so it only keys the cache and is not exposed.
		key := t.TokenPrefix
		if key == "" {
			key = "#" + strconv.Itoa(i)
		}
		r, err := CreateResource(u.MqlRuntime, "aiven.organization.user.token", map[string]*llx.RawData{
			"__id":          llx.StringData(u.orgID + "/" + u.Id.Data + "/" + key),
			"description":   llx.StringData(t.Description),
			"ipAllowlist":   llx.ArrayData(strSlice(t.IPAllowlist), types.String),
			"lastIp":        llx.StringData(t.LastIP),
			"lastUsedAt":    timeData(t.LastUsedTime),
			"lastUserAgent": llx.StringData(t.LastUserAgent),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// --- user groups ----------------------------------------------------------

type mqlAivenOrganizationUserGroupInternal struct {
	orgID string
}

func newUserGroup(runtime *plugin.Runtime, orgID string, g *usergroup.UserGroupOut) (*mqlAivenOrganizationUserGroup, error) {
	res, err := CreateResource(runtime, "aiven.organization.userGroup", map[string]*llx.RawData{
		"__id":          llx.StringData(orgID + "/" + g.UserGroupId),
		"id":            llx.StringData(g.UserGroupId),
		"name":          llx.StringData(g.UserGroupName),
		"description":   llx.StringData(g.Description),
		"managedByScim": llx.BoolData(g.ManagedByScim),
		"memberCount":   llx.IntData(int64(g.MemberCount)),
		"createdAt":     timeData(g.CreateTime),
		"updatedAt":     timeData(g.UpdateTime),
	})
	if err != nil {
		return nil, err
	}
	group := res.(*mqlAivenOrganizationUserGroup)
	group.orgID = orgID
	return group, nil
}

// userGroupByID resolves a user group from the cached group list, or nil.
func userGroupByID(runtime *plugin.Runtime, orgID, groupID string) (*mqlAivenOrganizationUserGroup, error) {
	if orgID == "" || groupID == "" {
		return nil, nil
	}
	conn := aivenConn(runtime)
	byID, err := cachedIndex(conn, "usergroups/"+orgID, func() ([]usergroup.UserGroupOut, error) { return listUserGroups(conn, orgID) },
		func(g *usergroup.UserGroupOut) string { return g.UserGroupId })
	if err != nil {
		return nil, err
	}
	g, ok := byID[groupID]
	if !ok {
		return nil, nil
	}
	return newUserGroup(runtime, orgID, g)
}

func (g *mqlAivenOrganizationUserGroup) members() ([]any, error) {
	members, err := listGroupMembers(aivenConn(g.MqlRuntime), g.orgID, g.Id.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(members))
	// A user listed twice in the group is one member, as in indexMembership.
	seen := map[string]struct{}{}
	for i := range members {
		if _, dup := seen[members[i].UserId]; dup {
			continue
		}
		seen[members[i].UserId] = struct{}{}
		u, err := orgUserByID(g.MqlRuntime, g.orgID, members[i].UserId)
		if err != nil {
			return nil, err
		}
		if u != nil {
			res = append(res, u)
		}
	}
	return res, nil
}

// --- application users ----------------------------------------------------

type mqlAivenOrganizationApplicationUserInternal struct {
	orgID string
}

func (u *mqlAivenOrganizationApplicationUser) tokens() ([]any, error) {
	conn := aivenConn(u.MqlRuntime)
	tokens, err := conn.Client().ApplicationUserAccessTokensList(context.Background(), u.orgID, u.Id.Data)
	if err != nil {
		return nil, connection.Classify(err, permAppUsersWrite)
	}
	res := make([]any, 0, len(tokens))
	for i := range tokens {
		r, err := CreateResource(u.MqlRuntime, "aiven.organization.applicationUser.token",
			appTokenArgs(u.orgID+"/"+u.Id.Data, i, &tokens[i]))
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// appTokenArgs maps an application user token to resource arguments. The
// token prefix is part of the credential, so it only keys the cache.
func appTokenArgs(parent string, idx int, t *applicationuser.TokenOut) map[string]*llx.RawData {
	key := t.TokenPrefix
	if key == "" {
		key = "#" + strconv.Itoa(idx)
	}
	return map[string]*llx.RawData{
		"__id":            llx.StringData(parent + "/" + key),
		"description":     llx.StringData(strPtr(t.Description)),
		"createdAt":       timeData(t.CreateTime),
		"createdManually": llx.BoolData(t.CreatedManually),
		"currentlyActive": llx.BoolData(t.CurrentlyActive),
		"expiresAt":       timePtrData(t.ExpiryTime),
		"extendWhenUsed":  boolPtrData(t.ExtendWhenUsed),
		"maxAgeSeconds":   intPtrData(t.MaxAgeSeconds),
		"ipAllowlist":     llx.ArrayData(strSlice(t.IPAllowlist), types.String),
		"scopes":          llx.ArrayData(strSlice(t.Scopes), types.String),
		"lastIp":          llx.StringData(strPtr(t.LastIP)),
		"lastUsedAt":      timePtrData(t.LastUsedTime),
		"lastUserAgent":   llx.StringData(strPtr(t.LastUserAgent)),
	}
}

// --- permissions ----------------------------------------------------------

type mqlAivenOrganizationPermissionInternal struct {
	orgID string
}

func newPermissions(runtime *plugin.Runtime, orgID, resourceType, resourceID string, perms []organization.PermissionOut) ([]any, error) {
	res := make([]any, 0, len(perms))
	for i := range perms {
		p := perms[i]
		r, err := CreateResource(runtime, "aiven.organization.permission", map[string]*llx.RawData{
			"__id":          llx.StringData(orgID + "/" + resourceType + "/" + resourceID + "/" + string(p.PrincipalType) + "/" + p.PrincipalId),
			"resourceType":  llx.StringData(resourceType),
			"resourceId":    llx.StringData(resourceID),
			"principalType": llx.StringData(string(p.PrincipalType)),
			"principalId":   llx.StringData(p.PrincipalId),
			"permissions":   llx.ArrayData(strSlice(p.Permissions), types.String),
			"createdAt":     timeData(p.CreateTime),
			"updatedAt":     timeData(p.UpdateTime),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlAivenOrganizationPermission).orgID = orgID
		res = append(res, r)
	}
	return res, nil
}

func (p *mqlAivenOrganizationPermission) user() (*mqlAivenOrganizationUser, error) {
	if p.PrincipalType.Data != string(organization.PrincipalTypeUser) {
		setNull(&p.User)
		return nil, nil
	}
	u, err := orgUserByID(p.MqlRuntime, p.orgID, p.PrincipalId.Data)
	if err != nil {
		return nil, err
	}
	if u == nil {
		setNull(&p.User)
	}
	return u, nil
}

func (p *mqlAivenOrganizationPermission) project() (*mqlAivenProject, error) {
	if p.ResourceType.Data != string(organization.ResourceTypeProject) {
		setNull(&p.Project)
		return nil, nil
	}
	proj, err := projectByName(p.MqlRuntime, p.ResourceId.Data)
	if err != nil {
		return nil, err
	}
	if proj == nil {
		setNull(&p.Project)
	}
	return proj, nil
}

func (p *mqlAivenOrganizationPermission) organization() (*mqlAivenOrganization, error) {
	switch p.ResourceType.Data {
	case string(organization.ResourceTypeOrganization), string(organization.ResourceTypeOrganizationUnit):
	default:
		setNull(&p.Organization)
		return nil, nil
	}
	o, err := organizationByID(p.MqlRuntime, p.ResourceId.Data)
	if err != nil {
		return nil, err
	}
	if o == nil {
		setNull(&p.Organization)
	}
	return o, nil
}

func (p *mqlAivenOrganizationPermission) userGroup() (*mqlAivenOrganizationUserGroup, error) {
	if p.PrincipalType.Data != string(organization.PrincipalTypeUserGroup) {
		setNull(&p.UserGroup)
		return nil, nil
	}
	g, err := userGroupByID(p.MqlRuntime, p.orgID, p.PrincipalId.Data)
	if err != nil {
		return nil, err
	}
	if g == nil {
		setNull(&p.UserGroup)
	}
	return g, nil
}
