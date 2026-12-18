// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/workos/connection"
	"go.mondoo.com/mql/types"
)

type mqlWorkosOrganizationInternal struct {
	cacheDomains []connection.OrganizationDomain

	rolesLock   sync.Mutex
	rolesBySlug map[string]*mqlWorkosRole
}

// roleIndex returns the organization's roles keyed by slug, built once from
// the cached role list.
func (o *mqlWorkosOrganization) roleIndex() (map[string]*mqlWorkosRole, error) {
	o.rolesLock.Lock()
	defer o.rolesLock.Unlock()
	if o.rolesBySlug != nil {
		return o.rolesBySlug, nil
	}
	roles := o.GetRoles()
	if roles.Error != nil {
		return nil, roles.Error
	}
	o.rolesBySlug = indexRolesBySlug(roles.Data)
	return o.rolesBySlug, nil
}

func organizationArgs(o *connection.Organization) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id": llx.StringData(o.ID),
		"id":   llx.StringData(o.ID),
		"name": llx.StringData(o.Name),
		// Optional in the API; absent stays null rather than an assumed false.
		"allowProfilesOutsideOrganization": llx.BoolDataPtr(o.AllowProfilesOutsideOrganization),
		"externalId":                       llx.StringData(strOrEmpty(o.ExternalID)),
		"metadata":                         llx.MapData(stringMap(o.Metadata), types.String),
		"createdAt":                        timeData(o.CreatedAt),
		"updatedAt":                        timeData(o.UpdatedAt),
	}
}

func newOrganization(runtime *plugin.Runtime, o *connection.Organization) (*mqlWorkosOrganization, error) {
	res, err := CreateResource(runtime, "workos.organization", organizationArgs(o))
	if err != nil {
		return nil, err
	}
	org := res.(*mqlWorkosOrganization)
	org.cacheDomains = o.Domains
	return org, nil
}

// organizationByID finds an organization in the environment's organization
// list, which is fetched once and shared by every reference to it.
func organizationByID(runtime *plugin.Runtime, id string) (*mqlWorkosOrganization, error) {
	root, err := rootResource(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := root.organizationIndex()
	if err != nil {
		return nil, err
	}
	if org, ok := idx[id]; ok {
		return org, nil
	}
	return nil, errors.New("workos.organization with id " + id + " not found")
}

func initWorkosOrganization(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	raw, ok := args["id"]
	if !ok || raw == nil {
		return nil, nil, errors.New("workos.organization requires an id")
	}
	id, _ := raw.Value.(string)
	if id == "" {
		return nil, nil, errors.New("workos.organization requires an id")
	}
	org, err := organizationByID(runtime, id)
	if err != nil {
		return nil, nil, err
	}
	return nil, org, nil
}

// organizationRef resolves an optional organization reference. An empty id is
// null.
func organizationRef(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlWorkosOrganization]) (*mqlWorkosOrganization, error) {
	if id == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return organizationByID(runtime, id)
}

// domainVerified reports whether a domain state counts as verified.
func domainVerified(state string) bool {
	return state == "verified" || state == "legacy_verified"
}

func domainArgs(d *connection.OrganizationDomain) map[string]*llx.RawData {
	state := strOrEmpty(d.State)
	return map[string]*llx.RawData{
		"__id":                 llx.StringData(d.ID),
		"id":                   llx.StringData(d.ID),
		"domain":               llx.StringData(d.Domain),
		"state":                llx.StringData(state),
		"verified":             llx.BoolData(domainVerified(state)),
		"verificationStrategy": llx.StringData(strOrEmpty(d.VerificationStrategy)),
		"verificationPrefix":   llx.StringData(strOrEmpty(d.VerificationPrefix)),
		"createdAt":            timeData(d.CreatedAt),
		"updatedAt":            timeData(d.UpdatedAt),
	}
}

func (o *mqlWorkosOrganization) domains() ([]any, error) {
	res := make([]any, 0, len(o.cacheDomains))
	for i := range o.cacheDomains {
		d, err := CreateResource(o.MqlRuntime, "workos.organization.domain", domainArgs(&o.cacheDomains[i]))
		if err != nil {
			return nil, err
		}
		res = append(res, d)
	}
	return res, nil
}

// ssoConnections filters the environment's cached connection list, so
// listing the connections of every organization costs one walk, not one per
// organization.
func (o *mqlWorkosOrganization) ssoConnections() ([]any, error) {
	root, err := rootResource(o.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := root.ssoConnectionIndex()
	if err != nil {
		return nil, err
	}
	return idx.ofOrganization(o.Id.Data), nil
}

// directories filters the environment's cached directory list.
func (o *mqlWorkosOrganization) directories() ([]any, error) {
	root, err := rootResource(o.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := root.directoryIndex()
	if err != nil {
		return nil, err
	}
	return idx.ofOrganization(o.Id.Data), nil
}

func (o *mqlWorkosOrganization) memberships() ([]any, error) {
	memberships, err := client(o.MqlRuntime).ListOrganizationMemberships(context.Background(), o.Id.Data, "")
	if err != nil {
		return nil, err
	}
	return newMemberships(o.MqlRuntime, memberships)
}

func (o *mqlWorkosOrganization) roles() ([]any, error) {
	roles, err := client(o.MqlRuntime).ListOrganizationRoles(context.Background(), o.Id.Data)
	if err != nil {
		return nil, err
	}
	return newRoles(o.MqlRuntime, roles)
}

func apiKeyArgs(k *connection.APIKey) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":            llx.StringData(k.ID),
		"id":              llx.StringData(k.ID),
		"name":            llx.StringData(k.Name),
		"obfuscatedValue": llx.StringData(k.ObfuscatedValue),
		"permissions":     stringListData(k.Permissions),
		"lastUsedAt":      timeData(k.LastUsedAt),
		"expiresAt":       timeData(k.ExpiresAt),
		"createdAt":       timeData(k.CreatedAt),
		"updatedAt":       timeData(k.UpdatedAt),
	}
}

func (o *mqlWorkosOrganization) apiKeys() ([]any, error) {
	keys, err := client(o.MqlRuntime).ListOrganizationAPIKeys(context.Background(), o.Id.Data)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(keys))
	for i := range keys {
		k, err := CreateResource(o.MqlRuntime, "workos.organization.apiKey", apiKeyArgs(&keys[i]))
		if err != nil {
			return nil, err
		}
		res = append(res, k)
	}
	return res, nil
}

func auditLogConfigurationArgs(organizationID string, c *connection.AuditLogConfiguration) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":                  llx.StringData(organizationID),
		"retentionPeriodDays":   llx.NilData,
		"state":                 llx.StringData(strOrEmpty(c.State)),
		"logStreamType":         llx.StringData(""),
		"logStreamState":        llx.StringData(""),
		"logStreamLastSyncedAt": llx.NilData,
	}
	if c.RetentionPeriodInDays != nil {
		args["retentionPeriodDays"] = llx.IntData(*c.RetentionPeriodInDays)
	}
	if c.LogStream != nil {
		args["logStreamType"] = llx.StringData(c.LogStream.Type)
		args["logStreamState"] = llx.StringData(c.LogStream.State)
		args["logStreamLastSyncedAt"] = timeData(c.LogStream.LastSyncedAt)
	}
	return args
}

func (o *mqlWorkosOrganization) auditLogConfiguration() (*mqlWorkosAuditLogConfiguration, error) {
	cfg, err := client(o.MqlRuntime).GetAuditLogConfiguration(context.Background(), o.Id.Data)
	if err != nil {
		// The organization exists; a 404 here means it has no audit log
		// configuration, which is an answer, not a failure.
		if connection.IsNotFound(err) {
			o.AuditLogConfiguration.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	res, err := CreateResource(o.MqlRuntime, "workos.auditLogConfiguration", auditLogConfigurationArgs(o.Id.Data, cfg))
	if err != nil {
		return nil, err
	}
	return res.(*mqlWorkosAuditLogConfiguration), nil
}
