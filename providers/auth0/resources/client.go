// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/auth0/connection"
	"go.mondoo.com/mql/types"
)

// mqlAuth0ClientInternal caches the raw agent ID and workload identity issuer
// ID so their accessors can resolve them into typed references.
type mqlAuth0ClientInternal struct {
	cacheAgentId          *string
	cacheWorkloadIssuerId *string
}

// clients lists every application (OAuth/OIDC client) registered in the tenant.
func (a *mqlAuth0) clients() ([]any, error) {
	ctx := context.Background()
	page, err := a.conn().Client().Clients.List(ctx, &management.ListClientsRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		return nil, classifyAuth0Error(err, "read:clients")
	}

	all := make([]any, 0, len(list))
	for _, c := range list {
		r, err := newMqlAuth0Client(a.MqlRuntime, c)
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

// newMqlAuth0Client maps a single SDK client to its MQL resource.
func newMqlAuth0Client(runtime *plugin.Runtime, c *management.Client) (plugin.Resource, error) {
	meta := map[string]any{}
	if c.ClientMetadata != nil {
		for k, v := range *c.ClientMetadata {
			if v == nil {
				continue
			}
			meta[k] = fmt.Sprintf("%v", v)
		}
	}

	rt := refreshTokenSettings(c.RefreshToken)
	workloadIssuerID, workloadRules := workloadFederation(c.ClientAuthenticationMethods)

	myOrg, err := newMqlAuth0ClientMyOrganization(runtime, c.ClientID, c.MyOrganizationConfiguration)
	if err != nil {
		return nil, err
	}

	r, err := CreateResource(runtime, "auth0.client", map[string]*llx.RawData{
		"id":                         llx.StringDataPtr(c.ClientID),
		"name":                       llx.StringDataPtr(c.Name),
		"description":                llx.StringDataPtr(c.Description),
		"appType":                    llx.StringDataPtr(enumPtr(c.AppType)),
		"isFirstParty":               llx.BoolDataPtr(c.IsFirstParty),
		"oidcConformant":             llx.BoolDataPtr(c.OidcConformant),
		"callbacks":                  llx.ArrayData(strList(c.Callbacks), types.String),
		"allowedLogoutUrls":          llx.ArrayData(strList(c.AllowedLogoutURLs), types.String),
		"allowedOrigins":             llx.ArrayData(strList(c.AllowedOrigins), types.String),
		"webOrigins":                 llx.ArrayData(strList(c.WebOrigins), types.String),
		"grantTypes":                 llx.ArrayData(strList(c.GrantTypes), types.String),
		"tokenEndpointAuthMethod":    llx.StringDataPtr(enumPtr(c.TokenEndpointAuthMethod)),
		"refreshTokenRotationType":   llx.StringDataPtr(rt.rotationType),
		"refreshTokenExpirationType": llx.StringDataPtr(rt.expirationType),
		"refreshTokenLeeway":         llx.IntDataPtr(rt.leeway),
		"refreshTokenLifetime":       llx.IntDataPtr(rt.tokenLifetime),
		"refreshTokenIdleLifetime":   llx.IntDataPtr(rt.idleTokenLifetime),
		"ssoDisabled":                llx.BoolDataPtr(c.SSODisabled),
		"crossOriginAuth":            llx.BoolDataPtr(c.CrossOriginAuthentication),
		"initiateLoginUri":           llx.StringDataPtr(c.InitiateLoginURI),
		"jwtConfiguration":           llx.DictData(jwtConfiguration(c.JwtConfiguration)),
		"clientMetadata":             llx.MapData(meta, types.String),
		"authenticationMethods":      llx.ArrayData(authenticationMethods(c.ClientAuthenticationMethods), types.String),
		"workloadFederationRules":    llx.ArrayData(workloadRules, types.Dict),
		"anonymousSessionsEnabled":   llx.BoolDataPtr(anonymousSessionsActive(c.AnonymousSessions)),
		"myOrganization":             myOrg,
		"agentId":                    llx.StringDataPtr(c.AgentID),
		// In CIMD the external client ID is the URL of the Client ID Metadata Document.
		"metadataDocumentUrl":       llx.StringDataPtr(c.ExternalClientID),
		"externalMetadataType":      llx.StringDataPtr(enumPtr(c.ExternalMetadataType)),
		"externalMetadataCreatedBy": llx.StringDataPtr(enumPtr(c.ExternalMetadataCreatedBy)),
		"externalMetadataStatus":    llx.StringDataPtr(enumPtr(c.ExternalMetadataStatus)),
	})
	if err != nil {
		return nil, err
	}
	r.(*mqlAuth0Client).cacheAgentId = c.AgentID
	r.(*mqlAuth0Client).cacheWorkloadIssuerId = workloadIssuerID
	return r, nil
}

// initAuth0Client resolves an application by its client ID on demand, for typed
// references (e.g. auth0.connection.enabledClients) and direct lookups.
func initAuth0Client(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// fast path: the caller already provided a fully populated resource
	if len(args) > 2 {
		return args, nil, nil
	}

	idArg, ok := args["id"]
	if !ok {
		return nil, nil, fmt.Errorf("auth0.client requires an id argument")
	}
	id, ok := idArg.Value.(string)
	if !ok || id == "" {
		return nil, nil, fmt.Errorf("auth0.client requires a valid id")
	}

	conn := runtime.Connection.(*connection.Auth0Connection)
	c, err := conn.Client().Clients.Get(context.Background(), id, &management.GetClientRequestParameters{})
	if err != nil {
		return nil, nil, fmt.Errorf("auth0.client with id %q not found: %w", id, classifyAuth0Error(err, "read:clients"))
	}

	client := management.Client(*c)
	res, err := newMqlAuth0Client(runtime, &client)
	if err != nil {
		return nil, nil, err
	}
	return args, res, nil
}

// enabledConnections resolves the identity connections this application is
// enabled on, as typed auth0.connection references.
func (c *mqlAuth0Client) enabledConnections() ([]any, error) {
	conn := c.MqlRuntime.Connection.(*connection.Auth0Connection)
	ctx := context.Background()

	page, err := conn.Client().Clients.Connections.Get(ctx, c.Id.Data, &management.ConnectionsGetRequest{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		return nil, classifyAuth0Error(err, "read:connections")
	}

	result := []any{}
	for _, ec := range list {
		if ec == nil || ec.ID == nil {
			continue
		}
		// Resolve by ID so initAuth0Connection fetches the fully-populated
		// connection instead of caching a partial one under the same __id.
		r, err := NewResource(c.MqlRuntime, "auth0.connection",
			map[string]*llx.RawData{"id": llx.StringData(*ec.ID)})
		if err != nil {
			log.Debug().Err(err).Str("connection", *ec.ID).Msg("auth0> unable to resolve enabled connection")
			continue
		}
		result = append(result, r)
	}
	return result, nil
}

// agent resolves the AI agent this application is linked to into a typed
// auth0.agent reference.
func (c *mqlAuth0Client) agent() (*mqlAuth0Agent, error) {
	if c.cacheAgentId == nil || *c.cacheAgentId == "" {
		c.Agent.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(c.MqlRuntime, "auth0.agent",
		map[string]*llx.RawData{"id": llx.StringDataPtr(c.cacheAgentId)})
	if err != nil {
		return nil, err
	}
	return r.(*mqlAuth0Agent), nil
}

func (r *mqlAuth0Client) id() (string, error) {
	return "auth0.client/" + r.Id.Data, nil
}

// anonymousSessionsActive returns whether the client may create anonymous
// sessions, or nil when the API did not report the setting.
func anonymousSessionsActive(a *management.AnonymousSessions) *bool {
	if a == nil {
		return nil
	}
	active := a.Active
	return &active
}

// jwtConfiguration maps the ID token signing settings to the dict shape the
// jwtConfiguration field has always carried: alg and lifetimeInSeconds.
func jwtConfiguration(j *management.ClientJwtConfiguration) map[string]any {
	res := map[string]any{}
	if j == nil {
		return res
	}
	if j.Alg != nil {
		res["alg"] = string(*j.Alg)
	}
	if j.LifetimeInSeconds != nil {
		res["lifetimeInSeconds"] = *j.LifetimeInSeconds
	}
	return res
}

// authenticationMethods lists the advanced client-authentication methods the
// application has configured.
func authenticationMethods(am *management.ClientAuthenticationMethod) []any {
	res := []any{}
	if am == nil {
		return res
	}
	if am.PrivateKeyJwt != nil {
		res = append(res, "private_key_jwt")
	}
	if am.TLSClientAuth != nil {
		res = append(res, "tls_client_auth")
	}
	if am.SelfSignedTLSClientAuth != nil {
		res = append(res, "self_signed_tls_client_auth")
	}
	if am.WorkloadFederation != nil {
		res = append(res, "workload_federation")
	}
	return res
}

// clientRefreshToken holds an application's refresh token settings. A nil
// pointer means the API did not return the value.
type clientRefreshToken struct {
	rotationType, expirationType             *string
	leeway, tokenLifetime, idleTokenLifetime *int
}

func refreshTokenSettings(rt *management.ClientRefreshTokenConfiguration) clientRefreshToken {
	if rt == nil {
		return clientRefreshToken{}
	}
	return clientRefreshToken{
		rotationType:      enumVal(rt.RotationType),
		expirationType:    enumVal(rt.ExpirationType),
		leeway:            rt.Leeway,
		tokenLifetime:     rt.TokenLifetime,
		idleTokenLifetime: rt.IdleTokenLifetime,
	}
}

// mqlAuth0ClientMyOrganizationConfigurationInternal caches the raw invitation
// landing client ID so the accessor can resolve it into an auth0.client.
type mqlAuth0ClientMyOrganizationConfigurationInternal struct {
	cacheInvitationLandingClientId *string
}

// myOrganizationArgs maps the SDK My Organization configuration to the MQL
// field values, preserving absent settings as null.
func myOrganizationArgs(cfg *management.ClientMyOrganizationResponseConfiguration) map[string]*llx.RawData {
	strategies := llx.NilData
	if cfg.AllowedStrategies != nil {
		strategies = llx.ArrayData(strList(cfg.AllowedStrategies), types.String)
	}
	return map[string]*llx.RawData{
		"enforcePermissionCeiling":         llx.BoolDataPtr(cfg.EnforcePermissionCeiling),
		"enforceSelfAssignmentRestriction": llx.BoolDataPtr(cfg.EnforceSelfAssignmentRestriction),
		"allowedStrategies":                strategies,
		"connectionDeletionBehavior":       llx.StringDataPtr(enumVal(cfg.ConnectionDeletionBehavior)),
	}
}

// newMqlAuth0ClientMyOrganization builds the My Organization sub-resource for a
// client, or a null value when the client has no such configuration.
func newMqlAuth0ClientMyOrganization(runtime *plugin.Runtime, clientID *string, cfg *management.ClientMyOrganizationResponseConfiguration) (*llx.RawData, error) {
	if cfg == nil || clientID == nil || *clientID == "" {
		return llx.NilData, nil
	}
	args := myOrganizationArgs(cfg)
	args["__id"] = llx.StringData("auth0.client/" + *clientID + "/myOrganization")
	r, err := CreateResource(runtime, "auth0.client.myOrganizationConfiguration", args)
	if err != nil {
		return nil, err
	}
	r.(*mqlAuth0ClientMyOrganizationConfiguration).cacheInvitationLandingClientId = cfg.InvitationLandingClientID
	return llx.ResourceData(r, "auth0.client.myOrganizationConfiguration"), nil
}

// invitationLandingClient resolves the application used as the invitation
// landing page into an auth0.client.
func (m *mqlAuth0ClientMyOrganizationConfiguration) invitationLandingClient() (*mqlAuth0Client, error) {
	if m.cacheInvitationLandingClientId == nil || *m.cacheInvitationLandingClientId == "" {
		m.InvitationLandingClient.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(m.MqlRuntime, "auth0.client",
		map[string]*llx.RawData{"id": llx.StringDataPtr(m.cacheInvitationLandingClientId)})
	if err != nil {
		return nil, err
	}
	return r.(*mqlAuth0Client), nil
}
