// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/aiven/go-client-codegen/handler/account"
	"github.com/aiven/go-client-codegen/handler/organization"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aiven/connection"
)

// listUnits reads the organizational units of an organization. The API lists
// them as accounts, together with the root account of every organization.
func listUnits(conn *connection.AivenConnection, orgID string) ([]account.AccountOut, error) {
	return connection.Cached(conn, "units/"+orgID, func() ([]account.AccountOut, error) {
		accounts, err := connection.Cached(conn, "accounts", func() ([]account.AccountOut, error) {
			res, err := conn.Client().AccountList(context.Background())
			warnIfCapped(len(res), "accounts", "")
			return res, connection.Classify(err)
		})
		if err != nil {
			return nil, err
		}
		return unitsOf(accounts, orgID), nil
	})
}

// unitsOf keeps the units of one organization: its accounts that have a
// parent. The account without one is the organization itself.
func unitsOf(accounts []account.AccountOut, orgID string) []account.AccountOut {
	var units []account.AccountOut
	for _, a := range accounts {
		if a.OrganizationId == orgID && strPtr(a.ParentAccountId) != "" {
			units = append(units, a)
		}
	}
	return units
}

type mqlAivenOrganizationUnitInternal struct {
	orgID    string
	parentID string
}

func newUnit(runtime *plugin.Runtime, a *account.AccountOut) (*mqlAivenOrganizationUnit, error) {
	res, err := CreateResource(runtime, "aiven.organization.unit", map[string]*llx.RawData{
		"__id":      llx.StringData(a.OrganizationId + "/" + a.AccountId),
		"id":        llx.StringData(a.AccountId),
		"name":      llx.StringData(a.AccountName),
		"createdAt": timeData(a.CreateTime),
		"updatedAt": timeData(a.UpdateTime),
	})
	if err != nil {
		return nil, err
	}
	u := res.(*mqlAivenOrganizationUnit)
	u.orgID = a.OrganizationId
	u.parentID = strPtr(a.ParentAccountId)
	return u, nil
}

// unitByID resolves a unit from the cached list. It is nil when the ID names
// the organization's root account or a unit the token cannot see.
func unitByID(runtime *plugin.Runtime, orgID, id string) (*mqlAivenOrganizationUnit, error) {
	if orgID == "" || id == "" {
		return nil, nil
	}
	conn := aivenConn(runtime)
	byID, err := cachedIndex(conn, "units/"+orgID, func() ([]account.AccountOut, error) { return listUnits(conn, orgID) },
		func(a *account.AccountOut) string { return a.AccountId })
	if err != nil {
		return nil, err
	}
	a, ok := byID[id]
	if !ok {
		return nil, nil
	}
	return newUnit(runtime, a)
}

func (o *mqlAivenOrganization) units() ([]any, error) {
	units, err := listUnits(aivenConn(o.MqlRuntime), o.Id.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(units))
	for i := range units {
		u, err := newUnit(o.MqlRuntime, &units[i])
		if err != nil {
			return nil, err
		}
		res = append(res, u)
	}
	return res, nil
}

func (u *mqlAivenOrganizationUnit) organization() (*mqlAivenOrganization, error) {
	o, err := organizationByID(u.MqlRuntime, u.orgID)
	if err != nil {
		return nil, err
	}
	if o == nil {
		setNull(&u.Organization)
	}
	return o, nil
}

func (u *mqlAivenOrganizationUnit) parent() (*mqlAivenOrganizationUnit, error) {
	p, err := unitByID(u.MqlRuntime, u.orgID, u.parentID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		setNull(&u.Parent)
	}
	return p, nil
}

func (u *mqlAivenOrganizationUnit) permissions() ([]any, error) {
	perms, err := listPermissions(aivenConn(u.MqlRuntime), u.orgID, organization.ResourceTypeOrganizationUnit, u.Id.Data)
	if err != nil {
		return nil, err
	}
	return newPermissions(u.MqlRuntime, u.orgID, string(organization.ResourceTypeOrganizationUnit), u.Id.Data, perms)
}

func (u *mqlAivenOrganizationUnit) projects() ([]any, error) {
	projects, err := listProjects(aivenConn(u.MqlRuntime))
	if err != nil {
		return nil, err
	}
	res := []any{}
	for i := range projects {
		if projects[i].OrganizationId != u.orgID || projects[i].AccountId != u.Id.Data {
			continue
		}
		p, err := newProject(u.MqlRuntime, &projects[i])
		if err != nil {
			return nil, err
		}
		res = append(res, p)
	}
	return res, nil
}

func (p *mqlAivenOrganizationPermission) unit() (*mqlAivenOrganizationUnit, error) {
	if p.ResourceType.Data != string(organization.ResourceTypeOrganizationUnit) {
		setNull(&p.Unit)
		return nil, nil
	}
	u, err := unitByID(p.MqlRuntime, p.orgID, p.ResourceId.Data)
	if err != nil {
		return nil, err
	}
	if u == nil {
		setNull(&p.Unit)
	}
	return u, nil
}
