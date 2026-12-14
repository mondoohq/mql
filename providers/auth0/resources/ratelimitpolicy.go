// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"

	"github.com/auth0/go-auth0/v3/management"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// rateLimitPolicies lists the rate limit policies configured for the tenant.
func (a *mqlAuth0) rateLimitPolicies() ([]any, error) {
	ctx := context.Background()
	page, err := a.conn().Client().RateLimitPolicies.List(ctx, &management.ListRateLimitPoliciesRequestParameters{})
	list, err := collectPages(ctx, page, err)
	if err != nil {
		cerr := classifyAuth0Error(err, "read:rate_limit_policies")
		if !plugin.StructuredErrors() && isRefusal(cerr) {
			log.Debug().Err(err).Msg("auth0> rate limit policies are not readable; reporting null")
			return nil, nil
		}
		return nil, cerr
	}

	all := make([]any, 0, len(list))
	for _, p := range list {
		if p == nil || p.ID == "" {
			continue
		}
		action, limit, redirectURI := rateLimitConfiguration(p.Configuration)
		r, err := CreateResource(a.MqlRuntime, "auth0.rateLimitPolicy", map[string]*llx.RawData{
			"id":               llx.StringData(p.ID),
			"resource":         llx.StringDataPtr(enumVal(p.Resource)),
			"consumer":         llx.StringDataPtr(enumVal(p.Consumer)),
			"consumerSelector": llx.StringData(p.ConsumerSelector),
			"action":           llx.StringDataPtr(action),
			"limit":            llx.IntDataPtr(limit),
			"redirectUri":      llx.StringDataPtr(redirectURI),
			"createdAt":        llx.TimeDataPtr(p.CreatedAt),
			"updatedAt":        llx.TimeDataPtr(p.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, r)
	}
	return all, nil
}

// rateLimitConfiguration returns what a policy does when the limit is
// exceeded, the limit in requests per second, and the redirect target. The
// limit is nil for allow, and the redirect target is nil for anything but
// redirect.
func rateLimitConfiguration(c *management.RateLimitPolicyConfiguration) (action *string, limit *int, redirectURI *string) {
	if c == nil {
		return nil, nil, nil
	}
	switch {
	case c.RateLimitPolicyConfigurationAction != nil:
		v := c.RateLimitPolicyConfigurationAction
		l, uri := v.Limit, v.RedirectURI
		return enumVal(v.Action), &l, &uri
	case c.RateLimitPolicyConfigurationOne != nil:
		v := c.RateLimitPolicyConfigurationOne
		l := v.Limit
		return enumVal(v.Action), &l, nil
	case c.RateLimitPolicyConfigurationZero != nil:
		return enumVal(c.RateLimitPolicyConfigurationZero.Action), nil, nil
	}
	return nil, nil, nil
}

// rateLimitSelectorClientID returns the client ID a consumer selector of the
// form client_id:<client_id> targets, or "" for a selector naming a category
// (cimd_clients, third_party_clients, default).
func rateLimitSelectorClientID(selector string) string {
	id, ok := strings.CutPrefix(selector, "client_id:")
	if !ok {
		return ""
	}
	return id
}

// client resolves the application a client_id:<client_id> selector targets
// into a typed auth0.client reference.
func (p *mqlAuth0RateLimitPolicy) client() (*mqlAuth0Client, error) {
	id := ""
	if p.Consumer.Data == "client" {
		id = rateLimitSelectorClientID(p.ConsumerSelector.Data)
	}
	if id == "" {
		p.Client.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(p.MqlRuntime, "auth0.client",
		map[string]*llx.RawData{"id": llx.StringData(id)})
	if err != nil {
		return nil, err
	}
	return r.(*mqlAuth0Client), nil
}

func (p *mqlAuth0RateLimitPolicy) id() (string, error) {
	return "auth0.rateLimitPolicy/" + p.Id.Data, nil
}
