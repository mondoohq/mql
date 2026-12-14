// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"

	"github.com/auth0/go-auth0/v3/management"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// actions lists the custom Node.js actions bound to the tenant's flows.
func (a *mqlAuth0) actions() ([]any, error) {
	ctx := context.Background()
	page, err := a.conn().Client().Actions.List(ctx, &management.ListActionsRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		return nil, classifyAuth0Error(err, "read:actions")
	}

	all := make([]any, 0, len(list))
	for _, act := range list {
		r, err := newMqlAuth0Action(a.MqlRuntime, act)
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

// newMqlAuth0Action maps a single SDK action to its MQL resource.
func newMqlAuth0Action(runtime *plugin.Runtime, act *management.Action) (plugin.Resource, error) {
	triggers, err := jsonDictSlice(act.SupportedTriggers)
	if err != nil {
		return nil, err
	}
	dependencies, err := jsonDictSlice(act.Dependencies)
	if err != nil {
		return nil, err
	}
	secrets, err := jsonDictSlice(act.Secrets)
	if err != nil {
		return nil, err
	}

	integration, err := newMqlAuth0ActionIntegration(runtime, act.Integration)
	if err != nil {
		return nil, err
	}

	r, err := CreateResource(runtime, "auth0.action", map[string]*llx.RawData{
		"id":                     llx.StringDataPtr(act.ID),
		"name":                   llx.StringDataPtr(act.Name),
		"runtime":                llx.StringDataPtr(act.Runtime),
		"supportedTriggers":      llx.ArrayData(triggers, types.Dict),
		"status":                 llx.StringDataPtr(enumPtr(act.Status)),
		"deployed":               llx.BoolDataPtr(act.AllChangesDeployed),
		"code":                   llx.StringDataPtr(act.Code),
		"dependencies":           llx.ArrayData(dependencies, types.Dict),
		"secrets":                llx.ArrayData(secrets, types.Dict),
		"createdAt":              llx.TimeDataPtr(act.CreatedAt),
		"updatedAt":              llx.TimeDataPtr(act.UpdatedAt),
		"installedIntegrationId": llx.StringDataPtr(act.InstalledIntegrationID),
		"integration":            integration,
	})
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (r *mqlAuth0Action) id() (string, error) {
	return "auth0.action/" + r.Id.Data, nil
}

// newMqlAuth0ActionIntegration builds the marketplace integration an action was
// installed from, or a null value for an action written in the tenant.
func newMqlAuth0ActionIntegration(runtime *plugin.Runtime, in *management.Integration) (*llx.RawData, error) {
	if in == nil || in.ID == nil || *in.ID == "" {
		return llx.NilData, nil
	}
	r, err := CreateResource(runtime, "auth0.marketplaceIntegration", map[string]*llx.RawData{
		"__id":        llx.StringData("auth0.marketplaceIntegration/" + *in.ID),
		"id":          llx.StringDataPtr(in.ID),
		"name":        llx.StringDataPtr(in.Name),
		"catalogId":   llx.StringDataPtr(in.CatalogID),
		"partnerId":   llx.StringDataPtr(in.PartnerID),
		"description": llx.StringDataPtr(in.Description),
		"featureType": llx.StringDataPtr(enumPtr(in.FeatureType)),
		"createdAt":   llx.TimeDataPtr(in.CreatedAt),
		"updatedAt":   llx.TimeDataPtr(in.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	return llx.ResourceData(r, "auth0.marketplaceIntegration"), nil
}
