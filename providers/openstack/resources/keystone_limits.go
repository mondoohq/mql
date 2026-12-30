// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/limits"
	"github.com/gophercloud/gophercloud/v2/openstack/identity/v3/registeredlimits"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// resolveIdentityService resolves a Keystone service by id through the service
// list the connection holds, marking the field null when the id is empty.
func resolveIdentityService(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlOpenstackIdentityService]) (*mqlOpenstackIdentityService, error) {
	if id == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, "openstack.identity.service", map[string]*llx.RawData{"id": llx.StringData(id)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackIdentityService), nil
}

// resolveIdentityRegion resolves a Keystone region by id through the region
// list the connection holds, marking the field null when the id is empty.
func resolveIdentityRegion(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlOpenstackIdentityRegion]) (*mqlOpenstackIdentityRegion, error) {
	if id == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, "openstack.identity.region", map[string]*llx.RawData{"id": llx.StringData(id)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackIdentityRegion), nil
}

// ---- openstack.identity.registeredLimit ----

type mqlOpenstackIdentityRegisteredLimitInternal struct {
	cacheServiceID string
	cacheRegionID  string
}

func (r *mqlOpenstackIdentityRegisteredLimit) id() (string, error) {
	return "openstack.identity.registeredLimit/" + r.Id.Data, nil
}

// listRegisteredLimits reads the registered limits of Keystone's unified
// limits API. A refusal is an error, so that it does not read as "no
// registered limits".
func listRegisteredLimits(client *gophercloud.ServiceClient) ([]registeredlimits.RegisteredLimit, error) {
	pages, err := registeredlimits.List(client, nil).AllPages(ctx())
	if err != nil {
		return nil, classifyResponseError(err)
	}
	return registeredlimits.ExtractRegisteredLimits(pages)
}

// registeredLimitArgs maps a registered limit onto the fields of
// openstack.identity.registeredLimit.
func registeredLimitArgs(l registeredlimits.RegisteredLimit) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":         llx.StringData("openstack.identity.registeredLimit/" + l.ID),
		"id":           llx.StringData(l.ID),
		"resourceName": llx.StringData(l.ResourceName),
		"defaultLimit": llx.IntData(int64(l.DefaultLimit)),
		"description":  llx.StringData(l.Description),
	}
}

func (o *mqlOpenstack) identityRegisteredLimits() ([]any, error) {
	client, err := conn(o.MqlRuntime).IdentityClient()
	if err != nil {
		return nil, err
	}
	items, err := listRegisteredLimits(client)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(items))
	for _, l := range items {
		res, err := CreateResource(o.MqlRuntime, "openstack.identity.registeredLimit", registeredLimitArgs(l))
		if err != nil {
			return nil, err
		}
		mqlLimit := res.(*mqlOpenstackIdentityRegisteredLimit)
		mqlLimit.cacheServiceID = l.ServiceID
		mqlLimit.cacheRegionID = l.RegionID
		out = append(out, mqlLimit)
	}
	return out, nil
}

func (r *mqlOpenstackIdentityRegisteredLimit) service() (*mqlOpenstackIdentityService, error) {
	return resolveIdentityService(r.MqlRuntime, r.cacheServiceID, &r.Service)
}

func (r *mqlOpenstackIdentityRegisteredLimit) region() (*mqlOpenstackIdentityRegion, error) {
	return resolveIdentityRegion(r.MqlRuntime, r.cacheRegionID, &r.Region)
}

// ---- openstack.identity.limit ----

type mqlOpenstackIdentityLimitInternal struct {
	cacheServiceID string
	cacheRegionID  string
	cacheProjectID string
	cacheDomainID  string
}

func (r *mqlOpenstackIdentityLimit) id() (string, error) {
	return "openstack.identity.limit/" + r.Id.Data, nil
}

// listLimits reads the project and domain limits of Keystone's unified limits
// API. A refusal is an error, so that it does not read as "no limits".
func listLimits(client *gophercloud.ServiceClient) ([]limits.Limit, error) {
	pages, err := limits.List(client, nil).AllPages(ctx())
	if err != nil {
		return nil, classifyResponseError(err)
	}
	return limits.ExtractLimits(pages)
}

// limitArgs maps a limit onto the fields of openstack.identity.limit.
func limitArgs(l limits.Limit) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":          llx.StringData("openstack.identity.limit/" + l.ID),
		"id":            llx.StringData(l.ID),
		"resourceName":  llx.StringData(l.ResourceName),
		"resourceLimit": llx.IntData(int64(l.ResourceLimit)),
		"description":   llx.StringData(l.Description),
	}
}

func (o *mqlOpenstack) identityLimits() ([]any, error) {
	client, err := conn(o.MqlRuntime).IdentityClient()
	if err != nil {
		return nil, err
	}
	items, err := listLimits(client)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(items))
	for _, l := range items {
		res, err := CreateResource(o.MqlRuntime, "openstack.identity.limit", limitArgs(l))
		if err != nil {
			return nil, err
		}
		mqlLimit := res.(*mqlOpenstackIdentityLimit)
		mqlLimit.cacheServiceID = l.ServiceID
		mqlLimit.cacheRegionID = l.RegionID
		mqlLimit.cacheProjectID = l.ProjectID
		mqlLimit.cacheDomainID = l.DomainID
		out = append(out, mqlLimit)
	}
	return out, nil
}

func (r *mqlOpenstackIdentityLimit) service() (*mqlOpenstackIdentityService, error) {
	return resolveIdentityService(r.MqlRuntime, r.cacheServiceID, &r.Service)
}

func (r *mqlOpenstackIdentityLimit) region() (*mqlOpenstackIdentityRegion, error) {
	return resolveIdentityRegion(r.MqlRuntime, r.cacheRegionID, &r.Region)
}

func (r *mqlOpenstackIdentityLimit) project() (*mqlOpenstackProject, error) {
	return resolveProject(r.MqlRuntime, r.cacheProjectID, &r.Project)
}

func (r *mqlOpenstackIdentityLimit) domain() (*mqlOpenstackDomain, error) {
	if r.cacheDomainID == "" {
		r.Domain.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "openstack.domain", map[string]*llx.RawData{
		"id": llx.StringData(r.cacheDomainID),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackDomain), nil
}

// limitOwner names what a limit is set for.
type limitOwner int

const (
	// limitOwnerProject is a limit set for a project.
	limitOwnerProject limitOwner = iota
	// limitOwnerDomain is a limit set for a domain.
	limitOwnerDomain
)

// listedLimits returns the limits of a limit list that are set for the project
// or the domain with the given id, in the order of the list. An empty id
// matches nothing: a limit of a domain has no project id, and would otherwise
// be handed to a project without an id.
func listedLimits(list []any, owner limitOwner, id string) []any {
	out := []any{}
	if id == "" {
		return out
	}
	for _, raw := range list {
		l, ok := raw.(*mqlOpenstackIdentityLimit)
		if !ok {
			continue
		}
		ownerID := l.cacheProjectID
		if owner == limitOwnerDomain {
			ownerID = l.cacheDomainID
		}
		if ownerID == id {
			out = append(out, l)
		}
	}
	return out
}

// ownedLimits resolves the limits of a project or a domain through the limit
// list the connection already holds. A refused limit list is an error, not an
// empty list.
func ownedLimits(runtime *plugin.Runtime, owner limitOwner, id string) ([]any, error) {
	root, err := CreateResource(runtime, "openstack", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := root.(*mqlOpenstack).GetIdentityLimits()
	if list.Error != nil {
		return nil, list.Error
	}
	return listedLimits(list.Data, owner, id), nil
}

func (r *mqlOpenstackProject) identityLimits() ([]any, error) {
	return ownedLimits(r.MqlRuntime, limitOwnerProject, r.Id.Data)
}

func (r *mqlOpenstackDomain) identityLimits() ([]any, error) {
	return ownedLimits(r.MqlRuntime, limitOwnerDomain, r.Id.Data)
}

// ---- enforcement model ----

// mqlOpenstackInternal caches the one enforcement model read that feeds both
// enforcement model fields.
type mqlOpenstackInternal struct {
	limitModelLock    sync.Mutex
	limitModelFetched bool
	limitModel        *limits.EnforcementModel
	limitModelErr     error
}

// getLimitEnforcementModel reads the enforcement model Keystone applies to
// unified limits. The model is nil when the answer carries none. A refusal is
// an error, so that it does not read as "no model".
func getLimitEnforcementModel(client *gophercloud.ServiceClient) (*limits.EnforcementModel, error) {
	model, err := limits.GetEnforcementModel(ctx(), client).Extract()
	if err != nil {
		return nil, classifyResponseError(err)
	}
	return model, nil
}

// modelValue returns a string of the enforcement model and whether Keystone
// reported it. A missing model and an empty string are both unreported.
func modelValue(model *limits.EnforcementModel, pick func(*limits.EnforcementModel) string) (string, bool) {
	if model == nil {
		return "", false
	}
	v := pick(model)
	return v, v != ""
}

func (o *mqlOpenstack) fetchLimitEnforcementModel() (*limits.EnforcementModel, error) {
	o.limitModelLock.Lock()
	defer o.limitModelLock.Unlock()
	if o.limitModelFetched {
		return o.limitModel, o.limitModelErr
	}
	o.limitModelFetched = true
	client, err := conn(o.MqlRuntime).IdentityClient()
	if err != nil {
		o.limitModelErr = err
		return nil, err
	}
	o.limitModel, o.limitModelErr = getLimitEnforcementModel(client)
	return o.limitModel, o.limitModelErr
}

func (o *mqlOpenstack) identityLimitEnforcementModelName() (string, error) {
	model, err := o.fetchLimitEnforcementModel()
	if err != nil {
		return "", err
	}
	v, ok := modelValue(model, func(m *limits.EnforcementModel) string { return m.Name })
	if !ok {
		o.IdentityLimitEnforcementModelName.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (o *mqlOpenstack) identityLimitEnforcementModelDescription() (string, error) {
	model, err := o.fetchLimitEnforcementModel()
	if err != nil {
		return "", err
	}
	v, ok := modelValue(model, func(m *limits.EnforcementModel) string { return m.Description })
	if !ok {
		o.IdentityLimitEnforcementModelDescription.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}
