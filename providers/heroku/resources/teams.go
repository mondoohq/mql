// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"

	heroku "github.com/heroku/heroku-go/v6"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/heroku/connection"
	"go.mondoo.com/mql/types"
)

type mqlHerokuTeamInternal struct {
	enterpriseAccountID string
}

func newHerokuTeam(runtime *plugin.Runtime, t *heroku.Team) (*mqlHerokuTeam, error) {
	var idp map[string]any
	if p := t.IdentityProvider; p != nil {
		idp = identityProviderDict(p.ID, p.Name, p.Owner.ID, p.Owner.Name, p.Owner.Type)
	}
	obj, err := CreateResource(runtime, "heroku.team", map[string]*llx.RawData{
		"__id":                  llx.StringData(t.ID),
		"id":                    llx.StringData(t.ID),
		"name":                  llx.StringData(t.Name),
		"type":                  llx.StringData(t.Type),
		"role":                  llx.StringDataPtr(t.Role),
		"isDefault":             llx.BoolData(t.Default),
		"ssoEnabled":            llx.BoolData(idp != nil),
		"membershipLimit":       llx.FloatDataPtr(t.MembershipLimit),
		"provisionedLicenses":   llx.BoolData(t.ProvisionedLicenses),
		"creditCardCollections": llx.BoolData(t.CreditCardCollections),
		"identityProvider":      llx.DictData(idp),
		"createdAt":             timeData(t.CreatedAt),
		"updatedAt":             timeData(t.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	team := obj.(*mqlHerokuTeam)
	if t.EnterpriseAccount != nil {
		team.enterpriseAccountID = t.EnterpriseAccount.ID
	}
	return team, nil
}

func initHerokuTeam(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id, name, identity, err := identityArgs("heroku.team", args)
	if err != nil {
		return nil, nil, err
	}
	team, err := findTeam(runtime, id, name, identity)
	if err != nil {
		return nil, nil, err
	}
	return nil, team, nil
}

// findTeam resolves a team through the cached team list, and asks the API for
// a team the account is not a member of (the team of an app it collaborates
// on).
func findTeam(runtime *plugin.Runtime, id, name, identity string) (*mqlHerokuTeam, error) {
	root, err := herokuRoot(runtime)
	if err != nil {
		return nil, err
	}
	if teams := root.GetTeams(); teams.Error == nil {
		if found := root.findInList("heroku.team", teams.Data, id, name, teamIDName); found != nil {
			return found.(*mqlHerokuTeam), nil
		}
	}
	if x, ok := cachedResource(runtime, "heroku.team", id); ok {
		return x.(*mqlHerokuTeam), nil
	}
	t, err := fetchMissing(runtime, "heroku.team", identity, func() (*heroku.Team, error) {
		return herokuConn(runtime).Client().TeamInfo(context.Background(), identity)
	})
	if err != nil {
		return nil, err
	}
	if t == nil {
		return nil, errors.New("heroku.team " + identity + " not found")
	}
	return newHerokuTeam(runtime, t)
}

func teamIDName(x any) (string, string) {
	t := x.(*mqlHerokuTeam)
	return t.Id.Data, t.Name.Data
}

// teamRef resolves the team with the given id.
func teamRef(runtime *plugin.Runtime, id string) (*mqlHerokuTeam, error) {
	return findTeam(runtime, id, "", id)
}

func (r *mqlHerokuTeam) enterpriseAccount() (*mqlHerokuEnterpriseAccount, error) {
	if r.enterpriseAccountID == "" {
		r.EnterpriseAccount.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return findEnterpriseAccount(r.MqlRuntime, r.enterpriseAccountID, "", r.enterpriseAccountID)
}

func (r *mqlHerokuTeam) members() ([]any, error) {
	members, err := herokuConn(r.MqlRuntime).Client().TeamMemberList(context.Background(), r.Id.Data, connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(members))
	for i := range members {
		m := &members[i]
		email := m.Email
		if email == "" {
			email = m.User.Email
		}
		obj, err := CreateResource(r.MqlRuntime, "heroku.team.member", map[string]*llx.RawData{
			// A member's identifier is the user's, so the same person in two
			// teams needs the team in the cache key.
			"__id":             llx.StringData(r.Id.Data + "/member/" + m.ID),
			"id":               llx.StringData(m.ID),
			"email":            llx.StringData(email),
			"name":             llx.StringDataPtr(m.User.Name),
			"role":             llx.StringDataPtr(m.Role),
			"twoFactorEnabled": llx.BoolData(m.TwoFactorAuthentication),
			"federated":        llx.BoolData(m.Federated),
			"createdAt":        timeData(m.CreatedAt),
			"updatedAt":        timeData(m.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// apps lists the team's apps, including those the account has not joined.
// An app the account already sees keeps the instance from the app list; the
// rest are built from the team app records, with no per-app request.
func (r *mqlHerokuTeam) apps() ([]any, error) {
	teamApps, err := herokuConn(r.MqlRuntime).Client().TeamAppListByTeam(context.Background(), r.Id.Data, connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	known := map[string]any{}
	root, err := herokuRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	if apps := root.GetApps(); apps.Error == nil {
		for _, x := range apps.Data {
			known[x.(*mqlHerokuApp).Id.Data] = x
		}
	}
	res := make([]any, 0, len(teamApps))
	for i := range teamApps {
		if app, ok := known[teamApps[i].ID]; ok {
			res = append(res, app)
			continue
		}
		app, err := newHerokuTeamApp(r.MqlRuntime, r.Id.Data, &teamApps[i])
		if err != nil {
			return nil, err
		}
		res = append(res, app)
	}
	return res, nil
}

func (r *mqlHerokuTeam) spaces() ([]any, error) {
	root, err := herokuRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	spaces := root.GetSpaces()
	if spaces.Error != nil {
		return nil, spaces.Error
	}
	res := []any{}
	for _, x := range spaces.Data {
		if x.(*mqlHerokuSpace).teamID == r.Id.Data {
			res = append(res, x)
		}
	}
	return res, nil
}

func newHerokuEnterpriseAccount(runtime *plugin.Runtime, ea *heroku.EnterpriseAccount) (*mqlHerokuEnterpriseAccount, error) {
	var idp map[string]any
	if p := ea.IdentityProvider; p != nil {
		idp = identityProviderDict(p.ID, p.Name, p.Owner.ID, p.Owner.Name, p.Owner.Type)
	}
	obj, err := CreateResource(runtime, "heroku.enterpriseAccount", map[string]*llx.RawData{
		"__id":             llx.StringData(ea.ID),
		"id":               llx.StringData(ea.ID),
		"name":             llx.StringData(ea.Name),
		"trial":            llx.BoolData(ea.Trial),
		"partnerBenefits":  llx.BoolData(ea.PartnerBenefits),
		"permissions":      llx.ArrayData(strSliceToAny(ea.Permissions), types.String),
		"identityProvider": llx.DictData(idp),
		"ssoEnabled":       llx.BoolData(idp != nil),
		"createdAt":        timeData(ea.CreatedAt),
		"updatedAt":        timeData(ea.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	return obj.(*mqlHerokuEnterpriseAccount), nil
}

func initHerokuEnterpriseAccount(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id, name, identity, err := identityArgs("heroku.enterpriseAccount", args)
	if err != nil {
		return nil, nil, err
	}
	ea, err := findEnterpriseAccount(runtime, id, name, identity)
	if err != nil {
		return nil, nil, err
	}
	return nil, ea, nil
}

func findEnterpriseAccount(runtime *plugin.Runtime, id, name, identity string) (*mqlHerokuEnterpriseAccount, error) {
	root, err := herokuRoot(runtime)
	if err != nil {
		return nil, err
	}
	if list := root.GetEnterpriseAccounts(); list.Error == nil {
		if found := root.findInList("heroku.enterpriseAccount", list.Data, id, name, func(x any) (string, string) {
			e := x.(*mqlHerokuEnterpriseAccount)
			return e.Id.Data, e.Name.Data
		}); found != nil {
			return found.(*mqlHerokuEnterpriseAccount), nil
		}
	}
	if x, ok := cachedResource(runtime, "heroku.enterpriseAccount", id); ok {
		return x.(*mqlHerokuEnterpriseAccount), nil
	}
	ea, err := fetchMissing(runtime, "heroku.enterpriseAccount", identity, func() (*heroku.EnterpriseAccount, error) {
		return herokuConn(runtime).Client().EnterpriseAccountInfo(context.Background(), identity)
	})
	if err != nil {
		return nil, err
	}
	if ea == nil {
		return nil, errors.New("heroku.enterpriseAccount " + identity + " not found")
	}
	return newHerokuEnterpriseAccount(runtime, ea)
}

func (r *mqlHerokuEnterpriseAccount) members() ([]any, error) {
	members, err := herokuConn(r.MqlRuntime).Client().EnterpriseAccountMemberList(context.Background(), r.Id.Data, connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(members))
	for i := range members {
		m := &members[i]
		perms := make([]any, 0, len(m.Permissions))
		for _, p := range m.Permissions {
			perms = append(perms, p.Name)
		}
		obj, err := CreateResource(r.MqlRuntime, "heroku.enterpriseAccount.member", map[string]*llx.RawData{
			"__id":             llx.StringData(r.Id.Data + "/member/" + m.ID),
			"id":               llx.StringData(m.ID),
			"email":            llx.StringData(m.User.Email),
			"permissions":      llx.ArrayData(perms, types.String),
			"twoFactorEnabled": llx.BoolData(m.TwoFactorAuthentication),
			"federated":        llx.BoolData(m.IdentityProvider != nil),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func (r *mqlHerokuEnterpriseAccount) teams() ([]any, error) {
	teams, err := herokuConn(r.MqlRuntime).Client().TeamListByEnterpriseAccount(context.Background(), r.Id.Data, connection.ListRange())
	if err != nil {
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(teams))
	root, err := herokuRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	known := root.GetTeams()
	for i := range teams {
		// A team the account is a member of keeps the instance from the team
		// list, which carries the account's role in it.
		if known.Error == nil {
			if found := root.findInList("heroku.team", known.Data, teams[i].ID, "", teamIDName); found != nil {
				res = append(res, found)
				continue
			}
		}
		team, err := newHerokuTeam(r.MqlRuntime, &teams[i])
		if err != nil {
			return nil, err
		}
		res = append(res, team)
	}
	return res, nil
}
