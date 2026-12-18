// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAllowedSources(t *testing.T) {
	// Synthetic: rules shaped like
	// https://devcenter.heroku.com/articles/platform-api-reference#inbound-ruleset-current
	rules := []any{
		map[string]any{"action": "allow", "source": "1.1.1.1/32"},
		map[string]any{"action": "deny", "source": "2.2.2.2/32"},
		map[string]any{"action": "allow", "source": "0.0.0.0/0"},
		map[string]any{"action": "allow", "source": "1.1.1.1/32"},
		map[string]any{"action": "allow", "source": ""},
		"not a rule",
	}
	assert.Equal(t, []string{"1.1.1.1/32", "0.0.0.0/0"}, allowedSources(rules))
	assert.Equal(t, []string{}, allowedSources(nil))
}

func TestSpaceNetworkPosture(t *testing.T) {
	env := setupTestEnv(t)
	env.serveJSON("GET /spaces", spacesJSON)
	env.serveJSON("GET /teams", teamsJSON)
	env.serveJSON("GET /apps", appsJSON)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#inbound-ruleset-current
	env.serveJSON("GET /spaces/space-1/inbound-ruleset", `{"id":"rs-1","space":{"id":"space-1","name":"prod"},
	  "created_at":"2012-01-01T12:00:00Z","rules":[{"action":"allow","source":"0.0.0.0/0"},{"action":"allow","source":"203.0.113.0/24"}],
	  "created_by":"owner@example.com"}`)
	// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#space-network-address-translation-info
	env.serveJSON("GET /spaces/space-1/nat", `{"created_at":"2012-01-01T12:00:00Z","sources":["198.51.100.1","198.51.100.2"],
	  "state":"enabled","updated_at":"2012-01-01T12:00:00Z"}`)

	root := env.root(t)
	spaces := root.GetSpaces()
	require.NoError(t, spaces.Error)
	space := spaces.Data[0].(*mqlHerokuSpace)
	assert.True(t, space.Shield.Data)
	assert.Equal(t, "10.0.0.0/16", space.Cidr.Data)

	ranges := space.GetTrustedIpRanges()
	require.NoError(t, ranges.Error)
	assert.Equal(t, []any{"0.0.0.0/0", "203.0.113.0/24"}, ranges.Data)

	ips := space.GetOutboundIps()
	require.NoError(t, ips.Error)
	assert.Equal(t, []any{"198.51.100.1", "198.51.100.2"}, ips.Data)

	team := space.GetTeam()
	require.NoError(t, team.Error)
	assert.Equal(t, "acme", team.Data.Name.Data)

	apps := space.GetApps()
	require.NoError(t, apps.Error)
	require.Len(t, apps.Data, 1)
	assert.Equal(t, "web", apps.Data[0].(*mqlHerokuApp).Name.Data)

	appSpace := apps.Data[0].(*mqlHerokuApp).GetSpace()
	require.NoError(t, appSpace.Error)
	assert.Same(t, space, appSpace.Data)
}

func TestSpaceWithoutRulesetOrNat(t *testing.T) {
	env := setupTestEnv(t)
	env.serveJSON("GET /spaces", spacesJSON)
	env.serveError("GET /spaces/space-1/inbound-ruleset", 404, "not_found")
	env.serveError("GET /spaces/space-1/nat", 404, "not_found")

	space := env.root(t).GetSpaces().Data[0].(*mqlHerokuSpace)
	rules := space.GetInboundRules()
	require.NoError(t, rules.Error)
	assert.True(t, rules.IsNull())
	ranges := space.GetTrustedIpRanges()
	require.NoError(t, ranges.Error)
	assert.True(t, ranges.IsNull())
	ips := space.GetOutboundIps()
	require.NoError(t, ips.Error)
	assert.True(t, ips.IsNull())
}
