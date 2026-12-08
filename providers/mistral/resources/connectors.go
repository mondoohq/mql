// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/mistral/internal/mistralai"
)

// mqlMistralConnectorInternal carries the tool list the connector listing
// reported, so tools() needs no second call when the listing carried it.
type mqlMistralConnectorInternal struct {
	listedTools *[]mistralai.ConnectorTool
}

func (r *mqlMistralConnector) tools() ([]any, error) {
	tools := r.listedTools
	if tools == nil {
		connector, err := mistralConn(r.MqlRuntime).Client().GetConnector(context.Background(), r.Id.Data)
		if err != nil {
			return refusedList(err)
		}
		tools = connector.Tools
	}
	if tools == nil {
		return []any{}, nil
	}

	res := make([]any, 0, len(*tools))
	for _, t := range *tools {
		mqlTool, err := CreateResource(r.MqlRuntime, "mistral.connector.tool", map[string]*llx.RawData{
			"__id":          llx.StringData(connectorToolID(r.Id.Data, t)),
			"id":            llx.StringData(t.ID),
			"name":          llx.StringData(t.Name),
			"description":   llx.StringData(t.Description),
			"active":        llx.BoolDataPtr(t.Active),
			"visibility":    llx.StringData(t.Visibility),
			"systemPrompt":  llx.StringDataPtr(t.SystemPrompt),
			"executionType": llx.StringDataPtr(t.ExecutionType()),
			"createdAt":     llx.TimeDataPtr(t.CreatedAt),
			"modifiedAt":    llx.TimeDataPtr(t.ModifiedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlTool)
	}
	return res, nil
}

// connectorToolID keys a tool. Tools carry their own id; a tool without one
// is keyed by name inside its connector.
func connectorToolID(connectorID string, t mistralai.ConnectorTool) string {
	if t.ID != "" {
		return t.ID
	}
	return connectorID + "/tools/" + t.Name
}

// connectorCredentialID keys a credential inside its connector. Credential
// names repeat across scopes and connectors.
func connectorCredentialID(connectorID, scope, name string) string {
	return connectorID + "/" + scope + "/credentials/" + name
}

type scopedCredential struct {
	scope string
	mistralai.ConnectorCredential
}

// gatherCredentials reads a connector's credentials at every scope. A scope
// the key may not read is a partial result and is skipped; the refusal is
// returned only when no scope could be read. Any other error fails the
// whole read.
func gatherCredentials(scopes []string, fetch func(scope string) ([]mistralai.ConnectorCredential, error)) ([]scopedCredential, error) {
	var all []scopedCredential
	var refused error
	read := 0
	for _, scope := range scopes {
		creds, err := fetch(scope)
		if mistralai.IsAccessDenied(err) {
			log.Debug().Err(err).Str("scope", scope).Msg("mistral> skipping connector credentials the key may not read")
			refused = err
			continue
		}
		if err != nil {
			return nil, err
		}
		read++
		for _, c := range creds {
			all = append(all, scopedCredential{scope: scope, ConnectorCredential: c})
		}
	}
	if read == 0 && refused != nil {
		return nil, refused
	}
	return all, nil
}

func (r *mqlMistralConnector) credentials() ([]any, error) {
	client := mistralConn(r.MqlRuntime).Client()
	connectorID := r.Id.Data
	creds, err := gatherCredentials(
		[]string{mistralai.CredentialScopeOrganization, mistralai.CredentialScopeWorkspace},
		func(scope string) ([]mistralai.ConnectorCredential, error) {
			return client.ListConnectorCredentials(context.Background(), connectorID, scope)
		})
	if err != nil {
		return refusedList(err)
	}

	res := make([]any, 0, len(creds))
	for _, c := range creds {
		mqlCred, err := CreateResource(r.MqlRuntime, "mistral.connector.credential", credentialArgs(connectorID, c))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlCred)
	}
	return res, nil
}

// credentialArgs maps a credential's metadata onto resource fields. The check
// result fields are null for a credential that was never checked.
func credentialArgs(connectorID string, c scopedCredential) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":               llx.StringData(connectorCredentialID(connectorID, c.scope, c.Name)),
		"name":               llx.StringData(c.Name),
		"title":              llx.StringDataPtr(c.Title),
		"authenticationType": llx.StringData(c.AuthenticationType),
		"scope":              llx.StringData(c.Scope),
		"isDefault":          llx.BoolData(c.IsDefault),
		"creatorId":          llx.StringDataPtr(c.CreatorID),
		"status":             llx.NilData,
		"statusCheckedAt":    llx.NilData,
		"statusError":        llx.NilData,
	}
	if st := c.Status; st != nil {
		if st.StatusType != "" {
			args["status"] = llx.StringData(st.StatusType)
		}
		args["statusCheckedAt"] = llx.TimeDataPtr(st.LastCheckedAt)
		args["statusError"] = llx.StringDataPtr(st.ErrorMessage)
	}
	return args
}
