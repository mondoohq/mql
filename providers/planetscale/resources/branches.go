// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/planetscale/connection"
	"go.mondoo.com/mql/types"
)

type mqlPlanetscaleBranchInternal struct {
	db          *mqlPlanetscaleDatabase
	cacheRegion *connection.Region
	cacheParent string
}

func (b *mqlPlanetscaleBranch) id() (string, error) {
	return "planetscale.branch/" + b.Id.Data, nil
}

func (b *mqlPlanetscaleBranch) path() string {
	return b.db.path() + "/branches/" + url.PathEscape(b.Name.Data)
}

func (b *mqlPlanetscaleBranch) database() (*mqlPlanetscaleDatabase, error) {
	if b.db == nil {
		b.Database.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return b.db, nil
}

func (b *mqlPlanetscaleBranch) region() (*mqlPlanetscaleRegion, error) {
	return regionField(b.MqlRuntime, b.cacheRegion, &b.Region)
}

func (b *mqlPlanetscaleBranch) parentBranch() (*mqlPlanetscaleBranch, error) {
	if b.db == nil || b.cacheParent == "" {
		b.ParentBranch.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := b.db.findBranch(b.cacheParent)
	if err != nil {
		return nil, err
	}
	if parent == nil {
		b.ParentBranch.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return parent, nil
}

type mqlPlanetscaleBranchPasswordInternal struct {
	org         *mqlPlanetscaleOrganization
	cacheRegion *connection.Region
	cacheActor  *connection.Actor
}

// org is the organization the branch's database belongs to, or nil.
func (b *mqlPlanetscaleBranch) org() *mqlPlanetscaleOrganization {
	if b.db == nil {
		return nil
	}
	return b.db.org
}

func (b *mqlPlanetscaleBranch) passwords() ([]any, error) {
	// Passwords exist only on MySQL (Vitess) branches. PostgreSQL branches
	// issue roles instead.
	if b.Kind.Data != kindMySQL || b.db == nil {
		return []any{}, nil
	}
	c := conn(b.MqlRuntime)
	passwords, err := connection.GetPaged[connection.Password](context.Background(), c, b.path()+"/passwords", nil)
	if err != nil {
		return nil, connection.Classify(err, "connect_branch", "connect_production_branch")
	}
	out := make([]any, 0, len(passwords))
	for i := range passwords {
		p := &passwords[i]
		res, err := CreateResource(b.MqlRuntime, "planetscale.branchPassword", map[string]*llx.RawData{
			"id":             llx.StringData(p.ID),
			"name":           llx.StringData(p.Name),
			"role":           llx.StringData(p.Role),
			"cidrs":          llx.ArrayData(stringsToAny(p.CIDRs), types.String),
			"username":       llx.StringData(p.Username),
			"accessHostUrl":  llx.StringData(p.AccessHostURL),
			"createdAt":      llx.TimeDataPtr(p.CreatedAt),
			"expiresAt":      llx.TimeDataPtr(p.ExpiresAt),
			"lastUsedAt":     llx.TimeDataPtr(p.LastUsedAt),
			"expired":        llx.BoolData(p.Expired),
			"ttlSeconds":     llx.IntDataPtr(p.TTLSeconds),
			"replica":        llx.BoolData(p.Replica),
			"readOnlyRegion": llx.BoolData(p.ReadOnlyRegion),
			"renewable":      llx.BoolData(p.Renewable),
			"directVtgate":   llx.BoolData(p.DirectVtgate),
			"createdByName":  llx.StringDataPtr(actorName(p.Actor)),
			"branch":         llx.ResourceData(b, "planetscale.branch"),
		})
		if err != nil {
			return nil, err
		}
		pw := res.(*mqlPlanetscaleBranchPassword)
		pw.org = b.org()
		pw.cacheRegion = p.Region
		pw.cacheActor = p.Actor
		out = append(out, pw)
	}
	return out, nil
}

func (p *mqlPlanetscaleBranchPassword) id() (string, error) {
	return "planetscale.branchPassword/" + p.Id.Data, nil
}

func (p *mqlPlanetscaleBranchPassword) region() (*mqlPlanetscaleRegion, error) {
	return regionField(p.MqlRuntime, p.cacheRegion, &p.Region)
}

func (p *mqlPlanetscaleBranchPassword) createdBy() (*mqlPlanetscaleMember, error) {
	return creatorField(p.org, p.cacheActor, &p.CreatedBy)
}

type mqlPlanetscaleBranchRoleInternal struct {
	org        *mqlPlanetscaleOrganization
	cacheActor *connection.Actor
}

func (b *mqlPlanetscaleBranch) roles() ([]any, error) {
	// Roles exist only on PostgreSQL branches.
	if b.Kind.Data != kindPostgreSQL || b.db == nil {
		return []any{}, nil
	}
	c := conn(b.MqlRuntime)
	roles, err := connection.GetPaged[connection.BranchRole](context.Background(), c, b.path()+"/roles", nil)
	if err != nil {
		return nil, connection.Classify(err, "connect_branch", "connect_production_branch")
	}
	out := make([]any, 0, len(roles))
	for i := range roles {
		r := &roles[i]
		res, err := CreateResource(b.MqlRuntime, "planetscale.branchRole", map[string]*llx.RawData{
			"id":              llx.StringData(r.ID),
			"name":            llx.StringData(r.Name),
			"username":        llx.StringData(r.Username),
			"databaseName":    llx.StringData(r.DatabaseName),
			"accessHostUrl":   llx.StringData(r.AccessHostURL),
			"isDefault":       llx.BoolData(r.Default),
			"ready":           llx.BoolData(r.Ready),
			"expired":         llx.BoolData(r.Expired),
			"ttlSeconds":      llx.IntDataPtr(r.TTL),
			"inheritedRoles":  llx.ArrayData(stringsToAny(r.InheritedRoles), types.String),
			"withReplication": llx.BoolData(r.WithReplication),
			"createdAt":       llx.TimeDataPtr(r.CreatedAt),
			"updatedAt":       llx.TimeDataPtr(r.UpdatedAt),
			"expiresAt":       llx.TimeDataPtr(r.ExpiresAt),
			"disabledAt":      llx.TimeDataPtr(r.DisabledAt),
			"createdByName":   llx.StringDataPtr(actorName(r.Actor)),
			"branch":          llx.ResourceData(b, "planetscale.branch"),
		})
		if err != nil {
			return nil, err
		}
		role := res.(*mqlPlanetscaleBranchRole)
		role.org = b.org()
		role.cacheActor = r.Actor
		out = append(out, role)
	}
	return out, nil
}

func (r *mqlPlanetscaleBranchRole) id() (string, error) {
	return "planetscale.branchRole/" + r.Id.Data, nil
}

func (r *mqlPlanetscaleBranchRole) createdBy() (*mqlPlanetscaleMember, error) {
	return creatorField(r.org, r.cacheActor, &r.CreatedBy)
}
