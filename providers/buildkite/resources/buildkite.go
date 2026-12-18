// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/buildkite/connection"
)

func (r *mqlBuildkite) id() (string, error) {
	return "buildkite", nil
}

func (r *mqlBuildkite) organization() (*mqlBuildkiteOrganization, error) {
	return organization(r.MqlRuntime)
}

func (r *mqlBuildkite) currentToken() (*mqlBuildkiteAccessToken, error) {
	res, err := NewResource(r.MqlRuntime, "buildkite.accessToken", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlBuildkiteAccessToken), nil
}

// mqlBuildkiteOrganizationInternal caches the GraphQL-only settings, read once
// for all the fields they feed, and the lookup tables that resolve typed
// references from ids.
type mqlBuildkiteOrganizationInternal struct {
	settingsLock    sync.Mutex
	settingsFetched bool
	settings        *orgSettingsRecord
	settingsErr     error

	lookupLock      sync.Mutex
	pipelinesByID   map[string]*mqlBuildkitePipeline
	clustersByID    map[string]*mqlBuildkiteCluster
	teamsByID       map[string]*mqlBuildkiteTeam
	membersByUserID map[string]*mqlBuildkiteOrganizationMember
	membersByEmail  map[string]*mqlBuildkiteOrganizationMember

	// Reverse edges, each built once from the lists it inverts.
	teamsByUserLock     sync.Mutex
	teamsByUserID       map[string][]any
	pipelineTeamsLock   sync.Mutex
	pipelineTeamsByID   map[string][]any
	tokensByOwnerLock   sync.Mutex
	tokensByOwnerUserID map[string][]any

	agentPlacementLock sync.Mutex
	agentPlacement     map[string]agentPlacement
}

func conn(runtime *plugin.Runtime) *connection.BuildkiteConnection {
	return runtime.Connection.(*connection.BuildkiteConnection)
}

// organization returns the scanned organization resource, which every
// reference between resources resolves through.
func organization(runtime *plugin.Runtime) (*mqlBuildkiteOrganization, error) {
	res, err := NewResource(runtime, "buildkite.organization", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlBuildkiteOrganization), nil
}

func initBuildkiteOrganization(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	c := conn(runtime)
	var rec orgRecord
	if err := c.Get(context.Background(), c.OrgPath(), &rec); err != nil {
		return nil, nil, connection.Classify(err, "read_organizations")
	}
	if rec.ID == "" {
		return nil, nil, errors.New("buildkite organization " + c.Organization() + " not found")
	}
	return map[string]*llx.RawData{
		"__id":      llx.StringData("buildkite.organization/" + rec.ID),
		"id":        llx.StringData(rec.ID),
		"graphqlId": llx.StringData(rec.GraphQLID),
		"slug":      llx.StringData(rec.Slug),
		"name":      llx.StringData(rec.Name),
		"url":       llx.StringData(rec.WebURL),
		"createdAt": llx.TimeDataPtr(rec.CreatedAt),
	}, nil, nil
}

// fetchSettings reads the GraphQL-only organization settings once.
func (o *mqlBuildkiteOrganization) fetchSettings() (*orgSettingsRecord, error) {
	o.settingsLock.Lock()
	defer o.settingsLock.Unlock()
	if o.settingsFetched {
		return o.settings, o.settingsErr
	}
	c := conn(o.MqlRuntime)
	var out struct {
		Organization *orgSettingsRecord `json:"organization"`
	}
	err := c.GraphQL(context.Background(), orgSettingsQuery, map[string]any{"slug": c.Organization()}, &out)
	if err == nil && out.Organization == nil {
		err = errors.New("buildkite organization " + c.Organization() + " not found or not accessible over GraphQL")
	}
	o.settingsFetched = true
	o.settings = out.Organization
	o.settingsErr = connection.Classify(err, "graphql")
	return o.settings, o.settingsErr
}

func (o *mqlBuildkiteOrganization) public() (bool, error) {
	s, err := o.fetchSettings()
	if err != nil {
		return false, err
	}
	if s.Public == nil {
		o.Public.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *s.Public, nil
}

func (o *mqlBuildkiteOrganization) twoFactorRequired() (bool, error) {
	s, err := o.fetchSettings()
	if err != nil {
		return false, err
	}
	if s.MembersRequireTwoFactorAuthentication == nil {
		o.TwoFactorRequired.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *s.MembersRequireTwoFactorAuthentication, nil
}

func (o *mqlBuildkiteOrganization) ssoEnabled() (bool, error) {
	s, err := o.fetchSettings()
	if err != nil {
		return false, err
	}
	if s.SSO == nil || s.SSO.IsEnabled == nil {
		o.SsoEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *s.SSO.IsEnabled, nil
}

func (o *mqlBuildkiteOrganization) allowedApiIpAddresses() ([]any, error) {
	s, err := o.fetchSettings()
	if err != nil {
		return nil, err
	}
	if s.AllowedAPIIPAddresses == nil {
		o.AllowedApiIpAddresses.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return splitAddresses(s.AllowedAPIIPAddresses), nil
}

func (o *mqlBuildkiteOrganization) revokeInactiveTokensAfter() (string, error) {
	s, err := o.fetchSettings()
	if err != nil {
		return "", err
	}
	if s.RevokeInactiveTokensAfter == nil {
		o.RevokeInactiveTokensAfter.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *s.RevokeInactiveTokensAfter, nil
}

func (o *mqlBuildkiteOrganization) ssoProviders() ([]any, error) {
	recs, err := graphQLList[ssoProviderRecord](context.Background(), conn(o.MqlRuntime), ssoProvidersQuery)
	if err != nil {
		return nil, connection.Classify(err, "graphql")
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		r, err := CreateResource(o.MqlRuntime, "buildkite.ssoProvider", map[string]*llx.RawData{
			"__id":                  llx.StringData("buildkite.ssoProvider/" + rec.UUID),
			"id":                    llx.StringData(rec.UUID),
			"type":                  llx.StringData(rec.Type),
			"state":                 llx.StringData(rec.State),
			"emailDomain":           llx.StringDataPtr(rec.EmailDomain),
			"emailDomainVerifiedAt": llx.TimeDataPtr(rec.EmailDomainVerifiedAt),
			"sessionDurationHours":  llx.IntDataPtr(rec.SessionDurationInHours),
			"pinSessionToIpAddress": llx.BoolDataPtr(rec.PinSessionToIPAddress),
			"createdAt":             llx.TimeDataPtr(rec.CreatedAt),
			"enabledAt":             llx.TimeDataPtr(rec.EnabledAt),
			"disabledAt":            llx.TimeDataPtr(rec.DisabledAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// resourceList narrows a list field's values to the resource type T.
func resourceList[T any](values []any) []T {
	res := make([]T, 0, len(values))
	for _, v := range values {
		if x, ok := v.(T); ok {
			res = append(res, x)
		}
	}
	return res
}

// pipelineByID resolves a pipeline from the organization's pipeline list.
func (o *mqlBuildkiteOrganization) pipelineByID(id string) (*mqlBuildkitePipeline, error) {
	list := o.GetPipelines()
	if list.Error != nil {
		return nil, list.Error
	}
	o.lookupLock.Lock()
	defer o.lookupLock.Unlock()
	if o.pipelinesByID == nil {
		o.pipelinesByID = map[string]*mqlBuildkitePipeline{}
		for _, p := range resourceList[*mqlBuildkitePipeline](list.Data) {
			o.pipelinesByID[p.Id.Data] = p
		}
	}
	return o.pipelinesByID[id], nil
}

// clusterByID resolves a cluster from the organization's cluster list.
func (o *mqlBuildkiteOrganization) clusterByID(id string) (*mqlBuildkiteCluster, error) {
	list := o.GetClusters()
	if list.Error != nil {
		return nil, list.Error
	}
	o.lookupLock.Lock()
	defer o.lookupLock.Unlock()
	if o.clustersByID == nil {
		o.clustersByID = map[string]*mqlBuildkiteCluster{}
		for _, c := range resourceList[*mqlBuildkiteCluster](list.Data) {
			o.clustersByID[c.Id.Data] = c
		}
	}
	return o.clustersByID[id], nil
}

// teamByID resolves a team from the organization's team list.
func (o *mqlBuildkiteOrganization) teamByID(id string) (*mqlBuildkiteTeam, error) {
	list := o.GetTeams()
	if list.Error != nil {
		return nil, list.Error
	}
	o.lookupLock.Lock()
	defer o.lookupLock.Unlock()
	if o.teamsByID == nil {
		o.teamsByID = map[string]*mqlBuildkiteTeam{}
		for _, t := range resourceList[*mqlBuildkiteTeam](list.Data) {
			o.teamsByID[t.Id.Data] = t
		}
	}
	return o.teamsByID[id], nil
}

// memberByUserID resolves an organization member from the user's UUID.
func (o *mqlBuildkiteOrganization) memberByUserID(userID string) (*mqlBuildkiteOrganizationMember, error) {
	list := o.GetMembers()
	if list.Error != nil {
		return nil, list.Error
	}
	o.lookupLock.Lock()
	defer o.lookupLock.Unlock()
	if o.membersByUserID == nil {
		o.membersByUserID = map[string]*mqlBuildkiteOrganizationMember{}
		for _, m := range resourceList[*mqlBuildkiteOrganizationMember](list.Data) {
			o.membersByUserID[m.UserId.Data] = m
		}
	}
	return o.membersByUserID[userID], nil
}

// memberByEmail resolves an organization member from their email address,
// ignoring case.
func (o *mqlBuildkiteOrganization) memberByEmail(email string) (*mqlBuildkiteOrganizationMember, error) {
	list := o.GetMembers()
	if list.Error != nil {
		return nil, list.Error
	}
	o.lookupLock.Lock()
	defer o.lookupLock.Unlock()
	if o.membersByEmail == nil {
		o.membersByEmail = map[string]*mqlBuildkiteOrganizationMember{}
		for _, m := range resourceList[*mqlBuildkiteOrganizationMember](list.Data) {
			if m.Email.Data != "" {
				o.membersByEmail[strings.ToLower(m.Email.Data)] = m
			}
		}
	}
	return o.membersByEmail[strings.ToLower(email)], nil
}
