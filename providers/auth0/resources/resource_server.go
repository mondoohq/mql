// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/auth0/go-auth0/v3/management"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/auth0/connection"
	"go.mondoo.com/mql/types"
)

// resourceServers lists every API (resource server) registered in the tenant.
func (a *mqlAuth0) resourceServers() ([]any, error) {
	ctx := context.Background()
	page, err := a.conn().Client().ResourceServers.List(ctx, &management.ListResourceServerRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		return nil, classifyAuth0Error(err, "read:resource_servers")
	}

	all := make([]any, 0, len(list))
	for _, rs := range list {
		r, err := newMqlAuth0ResourceServer(a.MqlRuntime, rs)
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

// newMqlAuth0ResourceServer maps a single SDK resource server to its MQL resource.
func newMqlAuth0ResourceServer(runtime *plugin.Runtime, rs *management.ResourceServer) (plugin.Resource, error) {
	scopes := map[string]any{}
	for _, s := range rs.Scopes {
		if s == nil || s.Value == "" {
			continue
		}
		desc := ""
		if s.Description != nil {
			desc = *s.Description
		}
		scopes[s.Value] = desc
	}

	popMechanism, popRequired, popRequiredFor := proofOfPossession(rs.ProofOfPossession)
	userPolicy, clientPolicy, anonymousUserPolicy := subjectTypePolicies(rs.SubjectTypeAuthorization)

	r, err := CreateResource(runtime, "auth0.resourceServer", map[string]*llx.RawData{
		"id":                  llx.StringDataPtr(rs.ID),
		"name":                llx.StringDataPtr(rs.Name),
		"identifier":          llx.StringDataPtr(rs.Identifier),
		"signingAlgorithm":    llx.StringDataPtr(enumPtr(rs.SigningAlg)),
		"tokenLifetime":       llx.IntDataPtr(rs.TokenLifetime),
		"tokenLifetimeForWeb": llx.IntDataPtr(rs.TokenLifetimeForWeb),
		"tokenDialect":        llx.StringDataPtr(enumPtr(rs.TokenDialect)),
		"enforcePolicies":     llx.BoolDataPtr(rs.EnforcePolicies),
		"allowOfflineAccess":  llx.BoolDataPtr(rs.AllowOfflineAccess),
		"skipConsentForVerifiableFirstPartyClients": llx.BoolDataPtr(rs.SkipConsentForVerifiableFirstPartyClients),
		"isSystem":                              llx.BoolDataPtr(rs.IsSystem),
		"scopes":                                llx.MapData(scopes, types.String),
		"proofOfPossessionMechanism":            llx.StringDataPtr(popMechanism),
		"proofOfPossessionRequired":             llx.BoolDataPtr(popRequired),
		"proofOfPossessionRequiredFor":          llx.StringDataPtr(popRequiredFor),
		"tokenLifetimeForAnonymousAccessTokens": llx.IntDataPtr(rs.TokenLifetimeForAnonymousAccessTokens),
		"userPolicy":                            llx.StringDataPtr(userPolicy),
		"clientPolicy":                          llx.StringDataPtr(clientPolicy),
		"anonymousUserPolicy":                   llx.StringDataPtr(anonymousUserPolicy),
		"accessTokenCustomClaims":               accessTokenCustomClaims(rs.AccessToken),
		"type":                                  llx.StringDataPtr(enumPtr(rs.Type)),
		"agentSubjectClaims":                    llx.StringDataPtr(enumPtr(rs.AgentSubjectClaims)),
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

// initAuth0ResourceServer resolves an API by its ID or identifier (audience) on
// demand, for typed references (e.g. auth0.clientGrant.resourceServer) and
// direct lookups. The Auth0 API accepts either value at the same endpoint.
func initAuth0ResourceServer(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	var key string
	if idArg, ok := args["id"]; ok {
		if v, ok := idArg.Value.(string); ok {
			key = v
		}
	}
	if key == "" {
		if idArg, ok := args["identifier"]; ok {
			if v, ok := idArg.Value.(string); ok {
				key = v
			}
		}
	}
	if key == "" {
		return nil, nil, fmt.Errorf("auth0.resourceServer requires an id or identifier argument")
	}

	conn := runtime.Connection.(*connection.Auth0Connection)
	rs, err := conn.Client().ResourceServers.Get(context.Background(), key, &management.GetResourceServerRequestParameters{})
	if err != nil {
		return nil, nil, fmt.Errorf("auth0.resourceServer %q not found: %w", key, classifyAuth0Error(err, "read:resource_servers"))
	}

	server := management.ResourceServer(*rs)
	res, err := newMqlAuth0ResourceServer(runtime, &server)
	if err != nil {
		return nil, nil, err
	}
	return args, res, nil
}

func (r *mqlAuth0ResourceServer) id() (string, error) {
	return "auth0.resourceServer/" + r.Id.Data, nil
}

// proofOfPossession returns the proof-of-possession mechanism, whether it is
// required, and which clients must use it, each nil when the API did not
// report a proof-of-possession configuration.
func proofOfPossession(p *management.ResourceServerProofOfPossession) (mechanism *string, required *bool, requiredFor *string) {
	if p == nil {
		return nil, nil, nil
	}
	req := p.Required
	return enumVal(p.Mechanism), &req, enumPtr(p.RequiredFor)
}

// subjectTypePolicies returns the user, client, and anonymous-user
// authorization policies, each nil when the API did not report it.
func subjectTypePolicies(sta *management.ResourceServerSubjectTypeAuthorization) (user, client, anonymousUser *string) {
	if sta == nil {
		return nil, nil, nil
	}
	if sta.User != nil {
		user = enumPtr(sta.User.Policy)
	}
	if sta.Client != nil {
		client = enumPtr(sta.Client.Policy)
	}
	if sta.AnonymousUser != nil {
		anonymousUser = enumPtr(sta.AnonymousUser.Policy)
	}
	return user, client, anonymousUser
}

// accessTokenCustomClaims maps the access token custom claims to a claim name
// to expression map, or null when no claims mapping is configured.
func accessTokenCustomClaims(at *management.ResourceServerAccessToken) *llx.RawData {
	if at == nil || at.ClaimsMapping == nil || at.ClaimsMapping.CustomClaims == nil {
		return llx.NilData
	}
	claims := map[string]any{}
	for _, c := range *at.ClaimsMapping.CustomClaims {
		if c == nil || c.Name == "" {
			continue
		}
		claims[c.Name] = c.Expression
	}
	return llx.MapData(claims, types.String)
}
