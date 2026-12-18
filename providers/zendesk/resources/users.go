// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/zendesk/connection"
	"go.mondoo.com/mql/types"
)

// --- users ---------------------------------------------------------------

type userRecord struct {
	ID                   int64    `json:"id"`
	Name                 *string  `json:"name"`
	Email                *string  `json:"email"`
	Role                 *string  `json:"role"`
	RoleType             *int64   `json:"role_type"`
	CustomRoleID         *int64   `json:"custom_role_id"`
	Active               zBool    `json:"active"`
	Verified             zBool    `json:"verified"`
	Suspended            zBool    `json:"suspended"`
	TwoFactorAuthEnabled zBool    `json:"two_factor_auth_enabled"`
	RestrictedAgent      zBool    `json:"restricted_agent"`
	Moderator            zBool    `json:"moderator"`
	OnlyPrivateComments  zBool    `json:"only_private_comments"`
	TicketRestriction    *string  `json:"ticket_restriction"`
	Shared               zBool    `json:"shared"`
	SharedAgent          zBool    `json:"shared_agent"`
	ChatOnly             zBool    `json:"chat_only"`
	LastLoginAt          zTime    `json:"last_login_at"`
	CreatedAt            zTime    `json:"created_at"`
	UpdatedAt            zTime    `json:"updated_at"`
	TimeZone             *string  `json:"time_zone"`
	Locale               *string  `json:"locale"`
	ExternalID           *string  `json:"external_id"`
	Tags                 []string `json:"tags"`
	OrganizationID       *int64   `json:"organization_id"`
	DefaultGroupID       *int64   `json:"default_group_id"`
}

// mqlZendeskUserInternal keeps the ids behind the typed references.
type mqlZendeskUserInternal struct {
	cacheCustomRoleID   *int64
	cacheOrganizationID *int64
	cacheDefaultGroupID *int64
}

// roleTypeName names a Zendesk role type: 0 custom_agent, 1 light_agent,
// 2 chat_agent, 3 contributor, 4 admin, 5 billing_admin. An unknown type is
// kept as its number so a new type still shows.
func roleTypeName(t *int64) *string {
	if t == nil {
		return nil
	}
	var s string
	switch *t {
	case 0:
		s = "custom_agent"
	case 1:
		s = "light_agent"
	case 2:
		s = "chat_agent"
	case 3:
		s = "contributor"
	case 4:
		s = "admin"
	case 5:
		s = "billing_admin"
	default:
		s = strconv.FormatInt(*t, 10)
	}
	return &s
}

func newUser(runtime *plugin.Runtime, u userRecord) (*mqlZendeskUser, error) {
	res, err := CreateResource(runtime, "zendesk.user", map[string]*llx.RawData{
		"__id":                llx.StringData(idString(u.ID)),
		"id":                  llx.IntData(u.ID),
		"name":                llx.StringDataPtr(u.Name),
		"email":               llx.StringDataPtr(u.Email),
		"role":                llx.StringDataPtr(u.Role),
		"roleType":            llx.StringDataPtr(roleTypeName(u.RoleType)),
		"active":              llx.BoolDataPtr(u.Active.Ptr()),
		"verified":            llx.BoolDataPtr(u.Verified.Ptr()),
		"suspended":           llx.BoolDataPtr(u.Suspended.Ptr()),
		"twoFactorEnabled":    llx.BoolDataPtr(u.TwoFactorAuthEnabled.Ptr()),
		"restrictedAgent":     llx.BoolDataPtr(u.RestrictedAgent.Ptr()),
		"moderator":           llx.BoolDataPtr(u.Moderator.Ptr()),
		"onlyPrivateComments": llx.BoolDataPtr(u.OnlyPrivateComments.Ptr()),
		"ticketRestriction":   llx.StringDataPtr(u.TicketRestriction),
		"shared":              llx.BoolDataPtr(u.Shared.Ptr()),
		"sharedAgent":         llx.BoolDataPtr(u.SharedAgent.Ptr()),
		"chatOnly":            llx.BoolDataPtr(u.ChatOnly.Ptr()),
		"lastLoginAt":         llx.TimeDataPtr(u.LastLoginAt.Time()),
		"createdAt":           llx.TimeDataPtr(u.CreatedAt.Time()),
		"updatedAt":           llx.TimeDataPtr(u.UpdatedAt.Time()),
		"timeZone":            llx.StringDataPtr(u.TimeZone),
		"locale":              llx.StringDataPtr(u.Locale),
		"externalId":          llx.StringDataPtr(u.ExternalID),
		"tags":                llx.ArrayData(strSliceToAny(u.Tags), types.String),
	})
	if err != nil {
		return nil, err
	}
	user := res.(*mqlZendeskUser)
	user.cacheCustomRoleID = u.CustomRoleID
	user.cacheOrganizationID = u.OrganizationID
	user.cacheDefaultGroupID = u.DefaultGroupID
	return user, nil
}

func (r *mqlZendesk) teamMembers() ([]any, error) {
	q := url.Values{}
	q.Add("role[]", "agent")
	q.Add("role[]", "admin")
	users, err := connection.GetList[userRecord](context.Background(), zendeskConn(r.MqlRuntime),
		"/api/v2/users", q, "users", connection.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(users))
	for _, u := range users {
		user, err := newUser(r.MqlRuntime, u)
		if err != nil {
			return nil, err
		}
		out = append(out, user)
	}
	return out, nil
}

func (r *mqlZendeskUser) id() (string, error) {
	return idString(r.Id.Data), nil
}

func (r *mqlZendeskUser) customRole() (*mqlZendeskCustomRole, error) {
	if r.cacheCustomRoleID == nil {
		r.CustomRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	role, err := customRoleByID(r.MqlRuntime, *r.cacheCustomRoleID)
	if err != nil {
		return nil, err
	}
	if role == nil {
		r.CustomRole.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return role, nil
}

func (r *mqlZendeskUser) organization() (*mqlZendeskOrganization, error) {
	if r.cacheOrganizationID == nil {
		r.Organization.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	org, err := organizationByID(r.MqlRuntime, *r.cacheOrganizationID)
	if err != nil {
		return nil, err
	}
	if org == nil {
		r.Organization.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return org, nil
}

func (r *mqlZendeskUser) defaultGroup() (*mqlZendeskGroup, error) {
	if r.cacheDefaultGroupID == nil {
		r.DefaultGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	g, err := groupByID(r.MqlRuntime, *r.cacheDefaultGroupID)
	if err != nil {
		return nil, err
	}
	if g == nil {
		r.DefaultGroup.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return g, nil
}

func (r *mqlZendeskUser) groups() ([]any, error) {
	byUser, _, err := membershipIndex(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, m := range byUser[r.Id.Data] {
		g, err := groupByID(r.MqlRuntime, m.cacheGroupID)
		if err != nil {
			return nil, err
		}
		if g != nil {
			out = append(out, g)
		}
	}
	return out, nil
}

// --- groups --------------------------------------------------------------

type groupRecord struct {
	ID          int64   `json:"id"`
	Name        *string `json:"name"`
	Description *string `json:"description"`
	Default     zBool   `json:"default"`
	Deleted     zBool   `json:"deleted"`
	IsPublic    zBool   `json:"is_public"`
	CreatedAt   zTime   `json:"created_at"`
	UpdatedAt   zTime   `json:"updated_at"`
}

func (r *mqlZendesk) groups() ([]any, error) {
	groups, err := connection.GetList[groupRecord](context.Background(), zendeskConn(r.MqlRuntime),
		"/api/v2/groups", nil, "groups", connection.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(groups))
	for _, g := range groups {
		res, err := CreateResource(r.MqlRuntime, "zendesk.group", map[string]*llx.RawData{
			"__id":        llx.StringData(idString(g.ID)),
			"id":          llx.IntData(g.ID),
			"name":        llx.StringDataPtr(g.Name),
			"description": llx.StringDataPtr(g.Description),
			"isDefault":   llx.BoolDataPtr(g.Default.Ptr()),
			"deleted":     llx.BoolDataPtr(g.Deleted.Ptr()),
			"public":      llx.BoolDataPtr(g.IsPublic.Ptr()),
			"createdAt":   llx.TimeDataPtr(g.CreatedAt.Time()),
			"updatedAt":   llx.TimeDataPtr(g.UpdatedAt.Time()),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlZendeskGroup) id() (string, error) {
	return idString(r.Id.Data), nil
}

func (r *mqlZendeskGroup) members() ([]any, error) {
	_, byGroup, err := membershipIndex(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, m := range byGroup[r.Id.Data] {
		u, err := userByID(r.MqlRuntime, m.cacheUserID)
		if err != nil {
			return nil, err
		}
		if u != nil {
			out = append(out, u)
		}
	}
	return out, nil
}

// --- group memberships ---------------------------------------------------

type groupMembershipRecord struct {
	ID        int64 `json:"id"`
	UserID    int64 `json:"user_id"`
	GroupID   int64 `json:"group_id"`
	Default   zBool `json:"default"`
	CreatedAt zTime `json:"created_at"`
	UpdatedAt zTime `json:"updated_at"`
}

type mqlZendeskGroupMembershipInternal struct {
	cacheUserID  int64
	cacheGroupID int64
}

func (r *mqlZendesk) groupMemberships() ([]any, error) {
	list, err := connection.GetList[groupMembershipRecord](context.Background(), zendeskConn(r.MqlRuntime),
		"/api/v2/group_memberships", nil, "group_memberships", connection.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, m := range list {
		res, err := CreateResource(r.MqlRuntime, "zendesk.groupMembership", map[string]*llx.RawData{
			"__id":      llx.StringData(idString(m.ID)),
			"id":        llx.IntData(m.ID),
			"isDefault": llx.BoolDataPtr(m.Default.Ptr()),
			"createdAt": llx.TimeDataPtr(m.CreatedAt.Time()),
			"updatedAt": llx.TimeDataPtr(m.UpdatedAt.Time()),
		})
		if err != nil {
			return nil, err
		}
		gm := res.(*mqlZendeskGroupMembership)
		gm.cacheUserID = m.UserID
		gm.cacheGroupID = m.GroupID
		out = append(out, gm)
	}
	return out, nil
}

func (r *mqlZendeskGroupMembership) id() (string, error) {
	return idString(r.Id.Data), nil
}

func (r *mqlZendeskGroupMembership) user() (*mqlZendeskUser, error) {
	u, err := userByID(r.MqlRuntime, r.cacheUserID)
	if err != nil {
		return nil, err
	}
	if u == nil {
		r.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return u, nil
}

func (r *mqlZendeskGroupMembership) group() (*mqlZendeskGroup, error) {
	g, err := groupByID(r.MqlRuntime, r.cacheGroupID)
	if err != nil {
		return nil, err
	}
	if g == nil {
		r.Group.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return g, nil
}

// --- custom roles --------------------------------------------------------

type customRoleRecord struct {
	ID              int64          `json:"id"`
	Name            *string        `json:"name"`
	Description     *string        `json:"description"`
	RoleType        *int64         `json:"role_type"`
	TeamMemberCount *int64         `json:"team_member_count"`
	CreatedAt       zTime          `json:"created_at"`
	UpdatedAt       zTime          `json:"updated_at"`
	Configuration   map[string]any `json:"configuration"`
}

// configString reads a string permission, or nil when absent.
func configString(cfg map[string]any, key string) *string {
	if s, ok := cfg[key].(string); ok {
		return &s
	}
	return nil
}

// configBool reads a boolean permission, or nil when absent.
func configBool(cfg map[string]any, key string) *bool {
	if b, ok := cfg[key].(bool); ok {
		return &b
	}
	return nil
}

func (r *mqlZendesk) customRoles() ([]any, error) {
	// The endpoint documents no pagination; NoCursor still follows a
	// next_page should one ever appear.
	list, err := connection.GetList[customRoleRecord](context.Background(), zendeskConn(r.MqlRuntime),
		"/api/v2/custom_roles", nil, "custom_roles", connection.ListOptions{NoCursor: true})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, cr := range list {
		cfg := cr.Configuration
		config := llx.NilData
		if cfg != nil {
			config = llx.DictData(cfg)
		}
		res, err := CreateResource(r.MqlRuntime, "zendesk.customRole", map[string]*llx.RawData{
			"__id":                   llx.StringData(idString(cr.ID)),
			"id":                     llx.IntData(cr.ID),
			"name":                   llx.StringDataPtr(cr.Name),
			"description":            llx.StringDataPtr(cr.Description),
			"roleType":               llx.StringDataPtr(roleTypeName(cr.RoleType)),
			"teamMemberCount":        llx.IntDataPtr(cr.TeamMemberCount),
			"createdAt":              llx.TimeDataPtr(cr.CreatedAt.Time()),
			"updatedAt":              llx.TimeDataPtr(cr.UpdatedAt.Time()),
			"ticketAccess":           llx.StringDataPtr(configString(cfg, "ticket_access")),
			"ticketDeletion":         llx.BoolDataPtr(configBool(cfg, "ticket_deletion")),
			"ticketRedaction":        llx.BoolDataPtr(configBool(cfg, "ticket_redaction")),
			"viewDeletedTickets":     llx.BoolDataPtr(configBool(cfg, "view_deleted_tickets")),
			"endUserProfileAccess":   llx.StringDataPtr(configString(cfg, "end_user_profile_access")),
			"manageRoles":            llx.StringDataPtr(configString(cfg, "manage_roles")),
			"manageTeamMembers":      llx.StringDataPtr(configString(cfg, "manage_team_members")),
			"viewAuditLogs":          llx.BoolDataPtr(configBool(cfg, "view_audit_logs")),
			"manageBusinessRules":    llx.BoolDataPtr(configBool(cfg, "manage_business_rules")),
			"manageGroupMemberships": llx.BoolDataPtr(configBool(cfg, "manage_group_memberships")),
			"configuration":          config,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlZendeskCustomRole) id() (string, error) {
	return idString(r.Id.Data), nil
}

func (r *mqlZendeskCustomRole) users() ([]any, error) {
	root, err := zendeskRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	members := root.GetTeamMembers()
	if members.Error != nil {
		return nil, members.Error
	}
	out := []any{}
	for _, m := range members.Data {
		u := m.(*mqlZendeskUser)
		if u.cacheCustomRoleID != nil && *u.cacheCustomRoleID == r.Id.Data {
			out = append(out, u)
		}
	}
	return out, nil
}

// --- organizations -------------------------------------------------------

type organizationRecord struct {
	ID                int64    `json:"id"`
	Name              *string  `json:"name"`
	ExternalID        *string  `json:"external_id"`
	DomainNames       []string `json:"domain_names"`
	SharedTickets     zBool    `json:"shared_tickets"`
	SharedComments    zBool    `json:"shared_comments"`
	TicketRestriction *string  `json:"ticket_restriction"`
	GroupID           *int64   `json:"group_id"`
	Tags              []string `json:"tags"`
	CreatedAt         zTime    `json:"created_at"`
	UpdatedAt         zTime    `json:"updated_at"`
}

type mqlZendeskOrganizationInternal struct {
	cacheGroupID *int64
}

func newOrganization(runtime *plugin.Runtime, o organizationRecord) (*mqlZendeskOrganization, error) {
	res, err := CreateResource(runtime, "zendesk.organization", map[string]*llx.RawData{
		"__id":              llx.StringData(idString(o.ID)),
		"id":                llx.IntData(o.ID),
		"name":              llx.StringDataPtr(o.Name),
		"externalId":        llx.StringDataPtr(o.ExternalID),
		"domainNames":       llx.ArrayData(strSliceToAny(o.DomainNames), types.String),
		"sharedTickets":     llx.BoolDataPtr(o.SharedTickets.Ptr()),
		"sharedComments":    llx.BoolDataPtr(o.SharedComments.Ptr()),
		"ticketRestriction": llx.StringDataPtr(o.TicketRestriction),
		"tags":              llx.ArrayData(strSliceToAny(o.Tags), types.String),
		"createdAt":         llx.TimeDataPtr(o.CreatedAt.Time()),
		"updatedAt":         llx.TimeDataPtr(o.UpdatedAt.Time()),
	})
	if err != nil {
		return nil, err
	}
	org := res.(*mqlZendeskOrganization)
	org.cacheGroupID = o.GroupID
	return org, nil
}

func (r *mqlZendesk) organizations() ([]any, error) {
	orgs, err := connection.GetList[organizationRecord](context.Background(), zendeskConn(r.MqlRuntime),
		"/api/v2/organizations", nil, "organizations", connection.ListOptions{})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(orgs))
	for _, o := range orgs {
		org, err := newOrganization(r.MqlRuntime, o)
		if err != nil {
			return nil, err
		}
		out = append(out, org)
	}
	return out, nil
}

func (r *mqlZendeskOrganization) id() (string, error) {
	return idString(r.Id.Data), nil
}

func (r *mqlZendeskOrganization) group() (*mqlZendeskGroup, error) {
	if r.cacheGroupID == nil {
		r.Group.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	g, err := groupByID(r.MqlRuntime, *r.cacheGroupID)
	if err != nil {
		return nil, err
	}
	if g == nil {
		r.Group.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return g, nil
}
