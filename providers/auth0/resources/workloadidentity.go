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

// workloadIdentityIssuers lists the external token issuers the tenant trusts
// for workload identity federation.
func (a *mqlAuth0) workloadIdentityIssuers() ([]any, error) {
	ctx := context.Background()
	page, err := a.conn().Client().WorkloadIdentityIssuers.List(ctx, &management.ListWorkloadIdentityIssuersRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		cerr := classifyAuth0Error(err, "read:workload_identity_issuers")
		if !plugin.StructuredErrors() && isRefusal(cerr) {
			log.Debug().Err(err).Msg("auth0> workload identity issuers are not readable; reporting null")
			return nil, nil
		}
		return nil, cerr
	}

	all := make([]any, 0, len(list))
	for _, iss := range list {
		if iss == nil || iss.ID == nil || *iss.ID == "" {
			continue
		}
		r, err := CreateResource(a.MqlRuntime, "auth0.workloadIdentityIssuer", workloadIdentityIssuerArgs(iss))
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

// workloadIdentityIssuerArgs maps an SDK workload identity issuer to the MQL
// field values.
func workloadIdentityIssuerArgs(iss *management.WorkloadIdentityIssuer) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"id":            llx.StringDataPtr(iss.ID),
		"displayName":   llx.StringDataPtr(iss.DisplayName),
		"issuer":        llx.StringData(iss.Issuer),
		"jwksUri":       llx.StringData(iss.JwksURI),
		"claimMappings": llx.MapData(claimMappings(iss.Mappings), types.String),
		"createdAt":     llx.TimeDataPtr(iss.CreatedAt),
		"updatedAt":     llx.TimeDataPtr(iss.UpdatedAt),
	}
}

// claimMappings keys the issuer's claim mappings by the claim name in Auth0,
// with the name of the claim in the workload token as the value.
func claimMappings(mappings []*management.WorkloadIdentityIssuerMapping) map[string]any {
	res := map[string]any{}
	for _, m := range mappings {
		if m == nil || m.TargetClaim == "" {
			continue
		}
		res[m.TargetClaim] = m.SourceClaim
	}
	return res
}

// initAuth0WorkloadIdentityIssuer resolves an issuer by its ID, for the
// auth0.client.workloadFederationIssuer reference and direct lookups. It scans
// the tenant's issuer list first, so resolving the issuer of every application
// costs one listing instead of one call per application.
func initAuth0WorkloadIdentityIssuer(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}

	idArg, ok := args["id"]
	if !ok {
		return nil, nil, fmt.Errorf("auth0.workloadIdentityIssuer requires an id argument")
	}
	id, ok := idArg.Value.(string)
	if !ok || id == "" {
		return nil, nil, fmt.Errorf("auth0.workloadIdentityIssuer requires a valid id")
	}

	obj, err := CreateResource(runtime, "auth0", nil)
	if err != nil {
		return nil, nil, err
	}
	if all := obj.(*mqlAuth0).GetWorkloadIdentityIssuers(); all.Error == nil {
		for _, x := range all.Data {
			if iss, ok := x.(*mqlAuth0WorkloadIdentityIssuer); ok && iss.Id.Data == id {
				return args, iss, nil
			}
		}
	}

	conn := runtime.Connection.(*connection.Auth0Connection)
	iss, err := conn.Client().WorkloadIdentityIssuers.Get(context.Background(), id)
	if err != nil {
		return nil, nil, fmt.Errorf("auth0.workloadIdentityIssuer with id %q not found: %w", id, classifyAuth0Error(err, "read:workload_identity_issuers"))
	}
	res, err := CreateResource(runtime, "auth0.workloadIdentityIssuer", workloadIdentityIssuerArgs(iss))
	if err != nil {
		return nil, nil, err
	}
	return args, res, nil
}

// clients resolves the applications that trust this issuer from the tenant's
// application list.
func (w *mqlAuth0WorkloadIdentityIssuer) clients() ([]any, error) {
	obj, err := CreateResource(w.MqlRuntime, "auth0", nil)
	if err != nil {
		return nil, err
	}
	all := obj.(*mqlAuth0).GetClients()
	if all.Error != nil {
		return nil, all.Error
	}

	res := []any{}
	for _, c := range all.Data {
		client, ok := c.(*mqlAuth0Client)
		if !ok || client.cacheWorkloadIssuerId == nil || *client.cacheWorkloadIssuerId != w.Id.Data {
			continue
		}
		res = append(res, client)
	}
	return res, nil
}

func (w *mqlAuth0WorkloadIdentityIssuer) id() (string, error) {
	return "auth0.workloadIdentityIssuer/" + w.Id.Data, nil
}

// workloadFederation returns the issuer ID an application trusts for workload
// identity federation and its claim rules. The ID is nil and the rules empty
// when the application does not use workload identity federation.
func workloadFederation(am *management.ClientAuthenticationMethod) (*string, []any) {
	rules := []any{}
	if am == nil || am.WorkloadFederation == nil {
		return nil, rules
	}
	wf := am.WorkloadFederation
	if wf.Rules != nil {
		for _, r := range *wf.Rules {
			if r == nil {
				continue
			}
			rules = append(rules, map[string]any{"claim": r.Claim, "pattern": r.Pattern})
		}
	}
	issuerID := wf.IssuerID
	if issuerID != nil && *issuerID == "" {
		issuerID = nil
	}
	return issuerID, rules
}

// workloadFederationIssuer resolves the workload identity issuer this
// application trusts into a typed auth0.workloadIdentityIssuer reference.
func (c *mqlAuth0Client) workloadFederationIssuer() (*mqlAuth0WorkloadIdentityIssuer, error) {
	if c.cacheWorkloadIssuerId == nil {
		c.WorkloadFederationIssuer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(c.MqlRuntime, "auth0.workloadIdentityIssuer",
		map[string]*llx.RawData{"id": llx.StringDataPtr(c.cacheWorkloadIssuerId)})
	if err != nil {
		return nil, err
	}
	return r.(*mqlAuth0WorkloadIdentityIssuer), nil
}
