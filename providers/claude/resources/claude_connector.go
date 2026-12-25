// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// permissionReadConnectors is the narrowest scope that reads connectors and
// connector requests.
const permissionReadConnectors = "read:connectors"

// connectorActorID returns the tagged id of a connector actor: the user's, or
// the API key's. An automated Anthropic process has none.
func connectorActorID(userID, apiKeyID string) string {
	if userID != "" {
		return userID
	}
	return apiKeyID
}

// claude.organization.connector

func (r *mqlClaudeOrganization) connectors() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	connectors, err := collectCursorPages(client.Beta.Organization.Connectors.List(context.Background(),
		anthropic.BetaOrganizationConnectorListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing connectors: %w", err), endpointUnavailable, permissionReadConnectors)
	}

	res := make([]any, 0, len(connectors))
	for _, c := range connectors {
		mqlConnector, err := CreateResource(r.MqlRuntime, "claude.organization.connector", connectorArgs(c))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlConnector)
	}
	return res, nil
}

// connectorArgs maps a connector onto resource arguments. The API reports only
// the origin of the server URL; it is split into host and scheme all the same,
// so a path or a credential could never reach a field.
func connectorArgs(c anthropic.BetaConnector) map[string]*llx.RawData {
	policies := make(map[string]any, len(c.ToolPolicies))
	for _, p := range c.ToolPolicies {
		policies[p.ToolName] = string(p.MaxPermission)
	}
	host, scheme, _ := webhookURLParts(c.URL)
	return map[string]*llx.RawData{
		"__id":                 llx.StringData(c.ID),
		"id":                   llx.StringData(c.ID),
		"name":                 llx.StringDataPtr(nullableString(c.Name)),
		"enabled":              llx.BoolData(c.Enabled),
		"installationSource":   llx.StringDataPtr(nullableString(string(c.InstallationSource))),
		"directoryConnectorId": llx.StringDataPtr(nullableString(c.DirectoryConnector.ID)),
		"managedAuthEnabled":   llx.BoolData(c.ManagedAuth),
		"urlHost":              llx.StringDataPtr(nullableString(host)),
		"urlScheme":            llx.StringDataPtr(nullableString(scheme)),
		"toolPolicies":         llx.MapData(policies, types.String),
		"createdAt":            llx.TimeDataPtr(nullableTime(c.CreatedAt)),
		"updatedAt":            llx.TimeDataPtr(nullableTime(c.UpdatedAt)),
		"createdByType":        llx.StringDataPtr(nullableString(c.CreatedBy.Type)),
		"createdByActorId":     llx.StringDataPtr(nullableString(connectorActorID(c.CreatedBy.UserID, c.CreatedBy.APIKeyID))),
		"createdByService":     llx.StringDataPtr(nullableString(c.CreatedBy.Service)),
		"updatedByType":        llx.StringDataPtr(nullableString(c.UpdatedBy.Type)),
		"updatedByActorId":     llx.StringDataPtr(nullableString(connectorActorID(c.UpdatedBy.UserID, c.UpdatedBy.APIKeyID))),
	}
}

func (r *mqlClaudeOrganizationConnector) createdBy() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.CreatedByActorId.Data, &r.CreatedBy)
}

func (r *mqlClaudeOrganizationConnector) createdByApiKey() (*mqlClaudeOrganizationApiKey, error) {
	return actorAPIKey(r.MqlRuntime, r.CreatedByActorId.Data, &r.CreatedByApiKey)
}

func (r *mqlClaudeOrganizationConnector) updatedBy() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.UpdatedByActorId.Data, &r.UpdatedBy)
}

func (r *mqlClaudeOrganizationConnector) updatedByApiKey() (*mqlClaudeOrganizationApiKey, error) {
	return actorAPIKey(r.MqlRuntime, r.UpdatedByActorId.Data, &r.UpdatedByApiKey)
}

// claude.organization.connectorRequest

type mqlClaudeOrganizationConnectorRequestInternal struct {
	cacheConnectorID string
}

func (r *mqlClaudeOrganization) connectorRequests() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	requests, err := collectCursorPages(client.Beta.Organization.ConnectorRequests.List(context.Background(),
		anthropic.BetaOrganizationConnectorRequestListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing connector requests: %w", err), endpointUnavailable, permissionReadConnectors)
	}

	res := make([]any, 0, len(requests))
	seen := map[string]bool{}
	for _, req := range requests {
		// A request made again while the list is being paged can appear twice.
		if seen[req.DirectoryConnector.ID] {
			continue
		}
		seen[req.DirectoryConnector.ID] = true
		mqlRequest, err := CreateResource(r.MqlRuntime, "claude.organization.connectorRequest", connectorRequestArgs(req))
		if err != nil {
			return nil, err
		}
		mqlRequest.(*mqlClaudeOrganizationConnectorRequest).cacheConnectorID = req.ConnectorID
		res = append(res, mqlRequest)
	}
	return res, nil
}

func connectorRequestArgs(req anthropic.BetaConnectorRequest) map[string]*llx.RawData {
	host, scheme, _ := webhookURLParts(req.DirectoryConnector.URL)
	args := map[string]*llx.RawData{
		"__id":                   llx.StringData("connectorRequest/" + req.DirectoryConnector.ID),
		"directoryConnectorId":   llx.StringData(req.DirectoryConnector.ID),
		"directoryConnectorName": llx.StringDataPtr(nullableString(req.DirectoryConnector.Name)),
		"urlHost":                llx.StringDataPtr(nullableString(host)),
		"urlScheme":              llx.StringDataPtr(nullableString(scheme)),
		"blocked":                llx.BoolData(req.Blocked),
		"status":                 llx.StringData(string(req.Status)),
		"createdAt":              llx.TimeDataPtr(nullableTime(req.CreatedAt)),
		"latestRequestedAt":      llx.TimeDataPtr(nullableTime(req.LatestRequestedAt)),
	}
	addResolution(args, req.ResolvedAt, req.ResolvedBy)
	return args
}

// addResolution adds the decision on a connector request to args. All of it
// reads null while the request is pending.
func addResolution(args map[string]*llx.RawData, at time.Time, by anthropic.BetaConnectorRequestResolvedByUnion) {
	args["resolvedAt"] = llx.TimeDataPtr(nullableTime(at))
	args["resolvedByType"] = llx.StringDataPtr(nullableString(by.Type))
	args["resolvedByActorId"] = llx.StringDataPtr(nullableString(connectorActorID(by.UserID, by.APIKeyID)))
}

func (r *mqlClaudeOrganizationConnectorRequest) connector() (*mqlClaudeOrganizationConnector, error) {
	connector, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationConnector](
		r.MqlRuntime, r.cacheConnectorID, (*mqlClaudeOrganization).GetConnectors)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Connector.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return connector, nil
}

func (r *mqlClaudeOrganizationConnectorRequest) resolvedBy() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.ResolvedByActorId.Data, &r.ResolvedBy)
}

func (r *mqlClaudeOrganizationConnectorRequest) resolvedByApiKey() (*mqlClaudeOrganizationApiKey, error) {
	return actorAPIKey(r.MqlRuntime, r.ResolvedByActorId.Data, &r.ResolvedByApiKey)
}

// claude.organization.connectorRequest.requester

type mqlClaudeOrganizationConnectorRequestRequesterInternal struct {
	cacheMemberID string
}

func (r *mqlClaudeOrganizationConnectorRequest) requesters() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	id := r.DirectoryConnectorId.Data
	requesters, err := collectCursorPages(client.Beta.Organization.ConnectorRequests.Requesters.List(context.Background(), id,
		anthropic.BetaOrganizationConnectorRequestRequesterListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing requesters of connector %s: %w", id, err), parentMissing, permissionReadConnectors)
	}

	res := make([]any, 0, len(requesters))
	for _, req := range requesters {
		mqlRequester, err := CreateResource(r.MqlRuntime, "claude.organization.connectorRequest.requester", connectorRequesterArgs(id, req))
		if err != nil {
			return nil, err
		}
		mqlRequester.(*mqlClaudeOrganizationConnectorRequestRequester).cacheMemberID = req.Actor.UserID
		res = append(res, mqlRequester)
	}
	return res, nil
}

// connectorRequesterArgs maps one member's request onto resource arguments. A
// member who asked again after a decision has one entry per request, so the
// time is part of the key.
func connectorRequesterArgs(directoryConnectorID string, req anthropic.BetaConnectorRequestRequester) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id": llx.StringData("connectorRequest/" + directoryConnectorID + "/requester/" + req.Actor.UserID + "/" +
			req.CreatedAt.UTC().Format(time.RFC3339Nano)),
		"createdAt": llx.TimeDataPtr(nullableTime(req.CreatedAt)),
		"status":    llx.StringData(string(req.Status)),
	}
	addResolution(args, req.ResolvedAt, req.ResolvedBy)
	return args
}

func (r *mqlClaudeOrganizationConnectorRequestRequester) member() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.cacheMemberID, &r.Member)
}

func (r *mqlClaudeOrganizationConnectorRequestRequester) resolvedBy() (*mqlClaudeOrganizationMember, error) {
	return actorMember(r.MqlRuntime, r.ResolvedByActorId.Data, &r.ResolvedBy)
}

func (r *mqlClaudeOrganizationConnectorRequestRequester) resolvedByApiKey() (*mqlClaudeOrganizationApiKey, error) {
	return actorAPIKey(r.MqlRuntime, r.ResolvedByActorId.Data, &r.ResolvedByApiKey)
}
