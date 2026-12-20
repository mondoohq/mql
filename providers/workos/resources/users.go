// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/workos/connection"
	"go.mondoo.com/mql/types"
)

func userArgs(u *connection.User) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":          llx.StringData(u.ID),
		"id":            llx.StringData(u.ID),
		"email":         llx.StringData(u.Email),
		"emailVerified": llx.BoolData(u.EmailVerified),
		"firstName":     llx.StringData(strOrEmpty(u.FirstName)),
		"lastName":      llx.StringData(strOrEmpty(u.LastName)),
		"externalId":    llx.StringData(strOrEmpty(u.ExternalID)),
		"metadata":      llx.MapData(stringMap(u.Metadata), types.String),
		"locale":        llx.StringData(strOrEmpty(u.Locale)),
		"lastSignInAt":  timeData(u.LastSignInAt),
		"createdAt":     timeData(u.CreatedAt),
		"updatedAt":     timeData(u.UpdatedAt),
	}
}

func newUser(runtime *plugin.Runtime, u *connection.User) (*mqlWorkosUser, error) {
	res, err := CreateResource(runtime, "workos.user", userArgs(u))
	if err != nil {
		return nil, err
	}
	return res.(*mqlWorkosUser), nil
}

func initWorkosUser(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	raw, ok := args["id"]
	if !ok || raw == nil {
		return nil, nil, errors.New("workos.user requires an id")
	}
	id, _ := raw.Value.(string)
	if id == "" {
		return nil, nil, errors.New("workos.user requires an id")
	}

	root, err := rootResource(runtime)
	if err != nil {
		return nil, nil, err
	}
	idx, err := root.userIndex()
	if err != nil {
		return nil, nil, err
	}
	if u, ok := idx[id]; ok {
		return nil, u, nil
	}
	return nil, nil, errors.New("workos.user with id " + id + " not found")
}

func authenticationFactorArgs(f *connection.AuthenticationFactor) map[string]*llx.RawData {
	issuer := ""
	if f.TOTP != nil {
		issuer = f.TOTP.Issuer
	}
	return map[string]*llx.RawData{
		"__id":       llx.StringData(f.ID),
		"id":         llx.StringData(f.ID),
		"type":       llx.StringData(f.Type),
		"totpIssuer": llx.StringData(issuer),
		"createdAt":  timeData(f.CreatedAt),
		"updatedAt":  timeData(f.UpdatedAt),
	}
}

func (u *mqlWorkosUser) authenticationFactors() ([]any, error) {
	factors, err := client(u.MqlRuntime).ListAuthenticationFactors(context.Background(), u.Id.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(factors))
	for i := range factors {
		f, err := CreateResource(u.MqlRuntime, "workos.user.authenticationFactor", authenticationFactorArgs(&factors[i]))
		if err != nil {
			return nil, err
		}
		res = append(res, f)
	}
	return res, nil
}

func (u *mqlWorkosUser) memberships() ([]any, error) {
	memberships, err := client(u.MqlRuntime).ListOrganizationMemberships(context.Background(), "", u.Id.Data)
	if err != nil {
		return nil, err
	}
	return newMemberships(u.MqlRuntime, memberships)
}

type mqlWorkosOrganizationMembershipInternal struct {
	cacheUserID         string
	cacheOrganizationID string
	cachePrimaryRole    string
	cacheRoleSlugs      []string
}

func membershipArgs(m *connection.OrganizationMembership) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":             llx.StringData(m.ID),
		"id":               llx.StringData(m.ID),
		"status":           llx.StringData(m.Status),
		"directoryManaged": llx.BoolData(m.DirectoryManaged),
		"createdAt":        timeData(m.CreatedAt),
		"updatedAt":        timeData(m.UpdatedAt),
	}
}

func newMemberships(runtime *plugin.Runtime, memberships []connection.OrganizationMembership) ([]any, error) {
	res := make([]any, 0, len(memberships))
	for i := range memberships {
		m := &memberships[i]
		r, err := CreateResource(runtime, "workos.organization.membership", membershipArgs(m))
		if err != nil {
			return nil, err
		}
		om := r.(*mqlWorkosOrganizationMembership)
		om.cacheUserID = m.UserID
		if om.cacheUserID == "" && m.User != nil {
			om.cacheUserID = m.User.ID
		}
		om.cacheOrganizationID = m.OrganizationID
		if m.Role != nil {
			om.cachePrimaryRole = m.Role.Slug
		}
		om.cacheRoleSlugs = roleSlugs(m.Role, m.Roles)
		res = append(res, om)
	}
	return res, nil
}

// user resolves the member through the environment's cached user list. Only
// the user ID is kept from the membership, not its embedded user.
func (m *mqlWorkosOrganizationMembership) user() (*mqlWorkosUser, error) {
	if m.cacheUserID == "" {
		m.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(m.MqlRuntime, "workos.user", map[string]*llx.RawData{"id": llx.StringData(m.cacheUserID)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlWorkosUser), nil
}

func (m *mqlWorkosOrganizationMembership) organization() (*mqlWorkosOrganization, error) {
	return organizationRef(m.MqlRuntime, m.cacheOrganizationID, &m.Organization)
}

func (m *mqlWorkosOrganizationMembership) role() (*mqlWorkosRole, error) {
	if m.cachePrimaryRole == "" {
		m.Role.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	roles, err := rolesBySlug(m.MqlRuntime, m.cacheOrganizationID, []string{m.cachePrimaryRole})
	if err != nil {
		return nil, err
	}
	return roles[0].(*mqlWorkosRole), nil
}

func (m *mqlWorkosOrganizationMembership) roles() ([]any, error) {
	return rolesBySlug(m.MqlRuntime, m.cacheOrganizationID, m.cacheRoleSlugs)
}
