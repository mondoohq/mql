// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sync"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/circleci/connection"
)

// oidcClaimsCache memoizes one OIDC custom-claims read, so the audience and
// the TTL accessors of a resource share a single request.
type oidcClaimsCache struct {
	lock   sync.Mutex
	done   bool
	claims *connection.OIDCClaims
	err    error
}

func (c *oidcClaimsCache) get(fetch func() (*connection.OIDCClaims, error)) (*connection.OIDCClaims, error) {
	c.lock.Lock()
	defer c.lock.Unlock()
	if !c.done {
		c.claims, c.err = fetch()
		c.done = true
	}
	return c.claims, c.err
}

// oidcAudienceValue returns the configured audience, or nil with the field
// set to null when no custom audience is configured. Tokens then carry the
// default audience (the organization ID), so an empty list would misstate it.
func oidcAudienceValue(claims *connection.OIDCClaims, field *plugin.TValue[[]any]) []any {
	if claims == nil || claims.Audience == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil
	}
	return convert.SliceAnyToInterface(claims.Audience)
}

// oidcTTLValue returns the configured token TTL, or "" with the field set to
// null when no custom TTL is configured.
func oidcTTLValue(claims *connection.OIDCClaims, field *plugin.TValue[string]) string {
	if claims == nil || claims.TTL == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return ""
	}
	return claims.TTL
}

// mqlCircleciOrganizationInternal memoizes the organization's OIDC claims.
type mqlCircleciOrganizationInternal struct {
	oidc oidcClaimsCache
}

func (o *mqlCircleciOrganization) oidcClaims() (*connection.OIDCClaims, error) {
	return o.oidc.get(func() (*connection.OIDCClaims, error) {
		conn := o.MqlRuntime.Connection.(*connection.CircleciConnection)
		return conn.Client().GetOrgOIDCClaims(context.Background(), o.Id.Data)
	})
}

func (o *mqlCircleciOrganization) oidcAudience() ([]any, error) {
	claims, err := o.oidcClaims()
	if err != nil {
		return nil, err
	}
	return oidcAudienceValue(claims, &o.OidcAudience), nil
}

func (o *mqlCircleciOrganization) oidcTtl() (string, error) {
	claims, err := o.oidcClaims()
	if err != nil {
		return "", err
	}
	return oidcTTLValue(claims, &o.OidcTtl), nil
}

func (p *mqlCircleciProject) oidcClaims() (*connection.OIDCClaims, error) {
	return p.oidc.get(func() (*connection.OIDCClaims, error) {
		if p.cacheOrg == nil {
			return nil, nil
		}
		conn := p.MqlRuntime.Connection.(*connection.CircleciConnection)
		return conn.Client().GetProjectOIDCClaims(context.Background(), p.cacheOrg.Id.Data, p.Id.Data)
	})
}

func (p *mqlCircleciProject) oidcAudience() ([]any, error) {
	claims, err := p.oidcClaims()
	if err != nil {
		return nil, err
	}
	return oidcAudienceValue(claims, &p.OidcAudience), nil
}

func (p *mqlCircleciProject) oidcTtl() (string, error) {
	claims, err := p.oidcClaims()
	if err != nil {
		return "", err
	}
	return oidcTTLValue(claims, &p.OidcTtl), nil
}
