// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"

	heroku "github.com/heroku/heroku-go/v6"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/heroku/connection"
)

type mqlHerokuSpaceInternal struct {
	teamID string
}

func newHerokuSpace(runtime *plugin.Runtime, s *heroku.Space) (*mqlHerokuSpace, error) {
	obj, err := CreateResource(runtime, "heroku.space", map[string]*llx.RawData{
		"__id":       llx.StringData(s.ID),
		"id":         llx.StringData(s.ID),
		"name":       llx.StringData(s.Name),
		"region":     llx.StringData(s.Region.Name),
		"shield":     llx.BoolData(s.Shield),
		"state":      llx.StringData(s.State),
		"cidr":       stringData(s.CIDR),
		"dataCidr":   stringData(s.DataCIDR),
		"generation": stringData(s.Generation.Name),
		"createdAt":  timeData(s.CreatedAt),
		"updatedAt":  timeData(s.UpdatedAt),
	})
	if err != nil {
		return nil, err
	}
	space := obj.(*mqlHerokuSpace)
	space.teamID = s.Team.ID
	return space, nil
}

func initHerokuSpace(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	id, name, identity, err := identityArgs("heroku.space", args)
	if err != nil {
		return nil, nil, err
	}
	space, err := findSpace(runtime, id, name, identity)
	if err != nil {
		return nil, nil, err
	}
	return nil, space, nil
}

// findSpace resolves a space through the cached space list, and asks the API
// for a space the list does not carry.
func findSpace(runtime *plugin.Runtime, id, name, identity string) (*mqlHerokuSpace, error) {
	root, err := herokuRoot(runtime)
	if err != nil {
		return nil, err
	}
	if spaces := root.GetSpaces(); spaces.Error == nil {
		if found := root.findInList("heroku.space", spaces.Data, id, name, func(x any) (string, string) {
			s := x.(*mqlHerokuSpace)
			return s.Id.Data, s.Name.Data
		}); found != nil {
			return found.(*mqlHerokuSpace), nil
		}
	}
	if x, ok := cachedResource(runtime, "heroku.space", id); ok {
		return x.(*mqlHerokuSpace), nil
	}
	s, err := fetchMissing(runtime, "heroku.space", identity, func() (*heroku.Space, error) {
		return herokuConn(runtime).Client().SpaceInfo(context.Background(), identity)
	})
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, errors.New("heroku.space " + identity + " not found")
	}
	return newHerokuSpace(runtime, s)
}

func (r *mqlHerokuSpace) team() (*mqlHerokuTeam, error) {
	if r.teamID == "" {
		r.Team.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return teamRef(r.MqlRuntime, r.teamID)
}

func (r *mqlHerokuSpace) inboundRules() ([]any, error) {
	ruleset, err := herokuConn(r.MqlRuntime).Client().InboundRulesetCurrent(context.Background(), r.Id.Data)
	if err != nil {
		if connection.IsNotFound(err) {
			r.InboundRules.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	res := make([]any, 0, len(ruleset.Rules))
	for _, rule := range ruleset.Rules {
		res = append(res, map[string]any{
			"action": rule.Action,
			"source": rule.Source,
		})
	}
	return res, nil
}

func (r *mqlHerokuSpace) trustedIpRanges() ([]any, error) {
	rules := r.GetInboundRules()
	if rules.Error != nil {
		return nil, rules.Error
	}
	if rules.IsNull() {
		r.TrustedIpRanges.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return strSliceToAny(allowedSources(rules.Data)), nil
}

// allowedSources returns the sources of the rules that allow traffic, in rule
// order and without duplicates.
func allowedSources(rules []any) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, x := range rules {
		rule, ok := x.(map[string]any)
		if !ok {
			continue
		}
		action, _ := rule["action"].(string)
		source, _ := rule["source"].(string)
		if action != "allow" || source == "" || seen[source] {
			continue
		}
		seen[source] = true
		out = append(out, source)
	}
	return out
}

func (r *mqlHerokuSpace) outboundIps() ([]any, error) {
	nat, err := herokuConn(r.MqlRuntime).Client().SpaceNATInfo(context.Background(), r.Id.Data)
	if err != nil {
		if connection.IsNotFound(err) {
			r.OutboundIps.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, connection.Classify(err, connection.ScopeRead)
	}
	return strSliceToAny(nat.Sources), nil
}

func (r *mqlHerokuSpace) apps() ([]any, error) {
	root, err := herokuRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	apps := root.GetApps()
	if apps.Error != nil {
		return nil, apps.Error
	}
	res := []any{}
	for _, x := range apps.Data {
		if x.(*mqlHerokuApp).spaceID == r.Id.Data {
			res = append(res, x)
		}
	}
	return res, nil
}
