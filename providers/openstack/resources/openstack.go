// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func (r *mqlOpenstack) id() (string, error) {
	c := conn(r.MqlRuntime)
	return "openstack/" + c.ProjectID(), nil
}

// initOpenstack populates the top-level resource's scalar fields from the
// connection. Without this, MQL tries to use the explicit "create" path and
// the runtime fails because no field setter is registered for these inputs.
func initOpenstack(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	c := conn(runtime)
	if _, ok := args["authUrl"]; !ok {
		args["authUrl"] = llx.StringData(c.AuthURL())
	}
	if _, ok := args["projectId"]; !ok {
		args["projectId"] = llx.StringData(c.ProjectID())
	}
	if _, ok := args["scope"]; !ok {
		args["scope"] = llx.StringData(connectionScope(c.ProjectID(), c.DomainID()))
	}
	return args, nil, nil
}

// connectionScope names the scope a token is bound to. A project-scoped token
// also carries its project's domain, so the project wins. A token with neither
// is system-scoped (or unscoped), which the connection treats as the whole
// deployment.
func connectionScope(projectID, domainID string) string {
	switch {
	case projectID != "":
		return "project"
	case domainID != "":
		return "domain"
	default:
		return "system"
	}
}

// scopedProject resolves the connection's scoped project. Null for a domain or
// system scope.
func (r *mqlOpenstack) scopedProject() (*mqlOpenstackProject, error) {
	return resolveProject(r.MqlRuntime, conn(r.MqlRuntime).ProjectID(), &r.ScopedProject)
}

// scopedDomain resolves the connection's scoped domain: the domain of a
// domain-scoped token, or the owning domain of a project-scoped one. Null for a
// system scope.
func (r *mqlOpenstack) scopedDomain() (*mqlOpenstackDomain, error) {
	c := conn(r.MqlRuntime)
	id := c.DomainID()
	if id == "" && c.ProjectID() != "" {
		// A token requested by project id does not always name the project's
		// domain, so read it from the project.
		project := r.GetScopedProject()
		if project.Error != nil {
			return nil, project.Error
		}
		if project.Data != nil {
			d := project.Data.GetDomain()
			if d.Error != nil {
				return nil, d.Error
			}
			if d.Data != nil {
				return d.Data, nil
			}
		}
	}
	if id == "" {
		r.ScopedDomain.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "openstack.domain", map[string]*llx.RawData{
		"id": llx.StringData(id),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackDomain), nil
}

// region resolves the connection's target region to a typed Keystone region
// reference. The raw region id remains available via `region.id` even when the
// region list can't be read (e.g. a non-admin token), since it is the cache
// key. Null when the connection is not bound to a region.
func (r *mqlOpenstack) region() (*mqlOpenstackIdentityRegion, error) {
	name := conn(r.MqlRuntime).Region()
	if name == "" {
		r.Region.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(r.MqlRuntime, "openstack.identity.region", map[string]*llx.RawData{
		"id": llx.StringData(name),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenstackIdentityRegion), nil
}
