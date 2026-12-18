// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/planetscale/connection"
)

type mqlPlanetscaleServiceTokenInternal struct {
	org            *mqlPlanetscaleOrganization
	cacheCreator   *connection.Actor
	cacheAccesses  []connection.ServiceTokenAccess
	accessesListed bool
}

func (t *mqlPlanetscaleServiceToken) id() (string, error) {
	return "planetscale.serviceToken/" + t.Id.Data, nil
}

func (t *mqlPlanetscaleServiceToken) createdBy() (*mqlPlanetscaleMember, error) {
	return creatorField(t.org, t.cacheCreator, &t.CreatedBy)
}

func (t *mqlPlanetscaleServiceToken) accesses() ([]any, error) {
	accesses := t.cacheAccesses
	if !t.accessesListed {
		c := conn(t.MqlRuntime)
		var token connection.ServiceToken
		path := orgPath(c) + "/service-tokens/" + url.PathEscape(t.Id.Data)
		if err := c.Get(context.Background(), path, nil, &token); err != nil {
			return nil, connection.Classify(err, "read_service_tokens")
		}
		accesses = token.Accesses
	}

	out := make([]any, 0, len(accesses))
	for i := range accesses {
		a := &accesses[i]
		res, err := CreateResource(t.MqlRuntime, "planetscale.serviceTokenAccess", map[string]*llx.RawData{
			"id":           llx.StringData(a.ID),
			"permission":   llx.StringData(a.Access),
			"description":  llx.StringData(a.Description),
			"resourceType": llx.StringData(a.ResourceType),
			"resourceId":   llx.StringData(a.ResourceID),
			"resourceName": llx.StringData(a.ResourceName),
			"serviceToken": llx.ResourceData(t, "planetscale.serviceToken"),
		})
		if err != nil {
			return nil, err
		}
		access := res.(*mqlPlanetscaleServiceTokenAccess)
		access.org = t.org
		out = append(out, access)
	}
	return out, nil
}

type mqlPlanetscaleServiceTokenAccessInternal struct {
	org *mqlPlanetscaleOrganization
}

func (a *mqlPlanetscaleServiceTokenAccess) database() (*mqlPlanetscaleDatabase, error) {
	if !strings.EqualFold(a.ResourceType.Data, "Database") || a.ResourceId.Data == "" || a.org == nil {
		a.Database.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	db, err := a.org.findDatabaseByID(a.ResourceId.Data)
	if err != nil {
		return nil, err
	}
	if db == nil {
		a.Database.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return db, nil
}

// id combines the token and the access, so an access ID that repeats across
// service tokens cannot make two accesses share a cache entry.
func (a *mqlPlanetscaleServiceTokenAccess) id() (string, error) {
	tokenID := ""
	if a.ServiceToken.Data != nil {
		tokenID = a.ServiceToken.Data.Id.Data
	}
	return "planetscale.serviceTokenAccess/" + tokenID + "/" + a.Id.Data, nil
}
