// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"

	"github.com/hashicorp/go-tfe"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func readOrganization(runtime *plugin.Runtime, name string) (*tfe.Organization, error) {
	client := tfeConn(runtime).Client()
	v, err := tfeConn(runtime).Memo("organization/"+name, func() (any, error) {
		org, err := client.Organizations.Read(context.Background(), name)
		return org, classify(err)
	})
	if err != nil {
		return nil, err
	}
	return v.(*tfe.Organization), nil
}

// initTfeOrganization resolves an organization by name. Without a name it
// resolves the organization the connection is scoped to, which is how an
// organization asset reaches its root.
func initTfeOrganization(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	name := ""
	if raw, ok := args["name"]; ok && raw != nil {
		name, _ = raw.Value.(string)
	}
	if name == "" {
		name = tfeConn(runtime).Organization()
	}
	if name == "" {
		return nil, nil, errors.New("tfe.organization needs a name, for example tfe.organization(name: \"acme\"), when the connection is not scoped to an organization")
	}

	org, err := readOrganization(runtime, name)
	if err != nil {
		return nil, nil, err
	}
	res, err := newMqlTfeOrganization(runtime, org)
	if err != nil {
		return nil, nil, err
	}
	return nil, res, nil
}

// twoFactorRequired reports whether an organization's authentication policy
// makes two-factor authentication mandatory. It returns nil for a policy the
// instance did not report or that this provider does not know, so an unread
// policy never reads as "not required".
func twoFactorRequired(policy tfe.AuthPolicyType) *bool {
	var required bool
	switch policy {
	case tfe.AuthPolicyTwoFactor:
		required = true
	case tfe.AuthPolicyPassword:
		required = false
	default:
		return nil
	}
	return &required
}

func newMqlTfeOrganization(runtime *plugin.Runtime, org *tfe.Organization) (*mqlTfeOrganization, error) {
	if cached, ok := cachedResource[*mqlTfeOrganization](runtime, "tfe.organization", "tfe.organization/"+org.Name); ok {
		return cached, nil
	}
	res, err := CreateResource(runtime, "tfe.organization", map[string]*llx.RawData{
		"__id":                   llx.StringData("tfe.organization/" + org.Name),
		"name":                   llx.StringData(org.Name),
		"externalId":             llx.StringData(org.ExternalID),
		"email":                  llx.StringData(org.Email),
		"createdAt":              llx.TimeDataPtr(timePtr(org.CreatedAt)),
		"collaboratorAuthPolicy": llx.StringData(string(org.CollaboratorAuthPolicy)),
		"twoFactorConformant":    llx.BoolData(org.TwoFactorConformant),
		"twoFactorRequired":      llx.BoolDataPtr(twoFactorRequired(org.CollaboratorAuthPolicy)),
		"sessionTimeoutMinutes":  llx.IntData(org.SessionTimeout),
		"sessionRememberMinutes": llx.IntData(org.SessionRemember),
		"costEstimationEnabled":  llx.BoolData(org.CostEstimationEnabled),
		"assessmentsEnforced":    llx.BoolData(org.AssessmentsEnforced),
		"defaultExecutionMode":   llx.StringData(org.DefaultExecutionMode),
		"sendPassingStatusesForUntriggeredSpeculativePlans": llx.BoolData(org.SendPassingStatusesForUntriggeredSpeculativePlans),
		"aggregatedCommitStatusEnabled":                     llx.BoolData(org.AggregatedCommitStatusEnabled),
		"speculativePlanManagementEnabled":                  llx.BoolData(org.SpeculativePlanManagementEnabled),
		"allowForceDeleteWorkspaces":                        llx.BoolData(org.AllowForceDeleteWorkspaces),
		"samlEnabled":                                       llx.BoolData(org.SAMLEnabled),
		"ownersTeamSamlRoleId":                              llx.StringData(org.OwnersTeamSAMLRoleID),
		"userTokensEnabled":                                 llx.BoolDataPtr(org.UserTokensEnabled),
	})
	if err != nil {
		return nil, err
	}
	mqlOrg := res.(*mqlTfeOrganization)
	if org.DefaultProject != nil {
		mqlOrg.cacheDefaultProjectID = org.DefaultProject.ID
	}
	if org.DefaultAgentPool != nil {
		mqlOrg.cacheDefaultAgentPoolID = org.DefaultAgentPool.ID
	}
	if org.Permissions != nil {
		mqlOrg.canManageAPIToken = org.Permissions.CanUpdateAPIToken
	}
	return mqlOrg, nil
}

type mqlTfeOrganizationInternal struct {
	cacheDefaultProjectID   string
	cacheDefaultAgentPoolID string
	// canManageAPIToken is the caller's can-update-api-token permission on the
	// organization.
	canManageAPIToken bool
}

func (r *mqlTfeOrganization) defaultProject() (*mqlTfeProject, error) {
	if r.cacheDefaultProjectID == "" {
		setNull(&r.DefaultProject)
		return nil, nil
	}
	p, err := projectByID(r.MqlRuntime, r.Name.Data, r.cacheDefaultProjectID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		setNull(&r.DefaultProject)
	}
	return p, nil
}

func listMemberships(runtime *plugin.Runtime, org string) ([]*tfe.OrganizationMembership, error) {
	client := tfeConn(runtime).Client()
	return memoList(runtime, "memberships/"+org, func() ([]*tfe.OrganizationMembership, error) {
		return paginate(func(opts tfe.ListOptions) ([]*tfe.OrganizationMembership, *tfe.Pagination, error) {
			res, err := client.OrganizationMemberships.List(context.Background(), org, &tfe.OrganizationMembershipListOptions{
				ListOptions: opts,
				Include:     []tfe.OrgMembershipIncludeOpt{tfe.OrgMembershipUser},
			})
			if err != nil {
				return nil, nil, err
			}
			return res.Items, res.Pagination, nil
		})
	})
}

func (r *mqlTfeOrganization) memberships() ([]any, error) {
	org := r.Name.Data
	memberships, err := listMemberships(r.MqlRuntime, org)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(memberships))
	for _, m := range memberships {
		res, err := CreateResource(r.MqlRuntime, "tfe.organizationMembership", map[string]*llx.RawData{
			"__id":   llx.StringData(m.ID),
			"id":     llx.StringData(m.ID),
			"email":  llx.StringData(m.Email),
			"status": llx.StringData(string(m.Status)),
		})
		if err != nil {
			return nil, err
		}
		mqlM := res.(*mqlTfeOrganizationMembership)
		mqlM.orgName = org
		mqlM.cacheUser = m.User
		mqlM.cacheTeamIDs = relationIDs(m.Teams, func(t *tfe.Team) string { return t.ID })
		out = append(out, mqlM)
	}
	return out, nil
}

type mqlTfeOrganizationMembershipInternal struct {
	orgName      string
	cacheUser    *tfe.User
	cacheTeamIDs []string
}

func (r *mqlTfeOrganizationMembership) user() (*mqlTfeUser, error) {
	if r.cacheUser == nil || r.cacheUser.ID == "" {
		setNull(&r.User)
		return nil, nil
	}
	return newMqlTfeUser(r.MqlRuntime, r.cacheUser)
}

func (r *mqlTfeOrganizationMembership) teams() ([]any, error) {
	return teamsByIDs(r.MqlRuntime, r.orgName, r.cacheTeamIDs)
}

func (r *mqlTfeOrganization) teams() ([]any, error) {
	teams, err := listTeams(r.MqlRuntime, r.Name.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(teams))
	for _, t := range teams {
		res, err := newMqlTfeTeam(r.MqlRuntime, r.Name.Data, t)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlTfeOrganization) projects() ([]any, error) {
	projects, err := listProjects(r.MqlRuntime, r.Name.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(projects))
	for _, p := range projects {
		res, err := newMqlTfeProject(r.MqlRuntime, r.Name.Data, p)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlTfeOrganization) workspaces() ([]any, error) {
	workspaces, err := listWorkspaces(r.MqlRuntime, r.Name.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(workspaces))
	for _, w := range workspaces {
		res, err := newMqlTfeWorkspace(r.MqlRuntime, r.Name.Data, w)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlTfeOrganization) variableSets() ([]any, error) {
	sets, err := listVariableSets(r.MqlRuntime, r.Name.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(sets))
	for _, s := range sets {
		res, err := newMqlTfeVariableSet(r.MqlRuntime, r.Name.Data, s)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlTfeOrganization) policySets() ([]any, error) {
	sets, err := listPolicySets(r.MqlRuntime, r.Name.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(sets))
	for _, s := range sets {
		res, err := newMqlTfePolicySet(r.MqlRuntime, r.Name.Data, s)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlTfeOrganization) oauthClients() ([]any, error) {
	clients, err := listOAuthClients(r.MqlRuntime, r.Name.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(clients))
	for _, c := range clients {
		res, err := newMqlTfeOauthClient(r.MqlRuntime, c)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlTfeOrganization) sshKeys() ([]any, error) {
	keys, err := listSSHKeys(r.MqlRuntime, r.Name.Data)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(keys))
	for _, k := range keys {
		res, err := newMqlTfeSshKey(r.MqlRuntime, k)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// relationIDs collects the IDs of a to-many relationship. go-tfe decodes a
// relationship that the response did not include as objects that carry only
// their ID.
func relationIDs[T any](items []*T, id func(*T) string) []string {
	out := make([]string, 0, len(items))
	for _, item := range items {
		if item == nil {
			continue
		}
		if v := id(item); v != "" {
			out = append(out, v)
		}
	}
	return out
}
