// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	consulapi "github.com/hashicorp/consul/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultIntentionPolicy(t *testing.T) {
	tests := []struct {
		name  string
		debug string
		want  string
	}{
		// Measured: Consul 2.1.1, 2026-12-21, one agent per case. The
		// settings are copied from DebugConfig in /v1/agent/self, and the
		// expected value is what /v1/connect/intentions/check answered for two
		// services no intention names.
		{
			"intention policy allows although ACLs deny",
			`{"ACLsEnabled":true,"ACLResolverSettings":{"ACLsEnabled":true,"ACLDefaultPolicy":"deny"},"DefaultIntentionPolicy":"allow"}`,
			"allow",
		},
		{
			"intention policy denies although ACLs allow",
			`{"ACLsEnabled":true,"ACLResolverSettings":{"ACLsEnabled":true,"ACLDefaultPolicy":"allow"},"DefaultIntentionPolicy":"deny"}`,
			"deny",
		},
		{
			"intention policy denies with ACLs off",
			`{"ACLsEnabled":false,"ACLResolverSettings":{"ACLsEnabled":false,"ACLDefaultPolicy":"allow"},"DefaultIntentionPolicy":"deny"}`,
			"deny",
		},
		{
			"no intention policy, ACLs deny",
			`{"ACLsEnabled":true,"ACLResolverSettings":{"ACLsEnabled":true,"ACLDefaultPolicy":"deny"},"DefaultIntentionPolicy":""}`,
			"deny",
		},
		// Synthetic: the remaining pairings without an intention policy.
		{
			"no intention policy, ACLs allow",
			`{"ACLsEnabled":true,"ACLResolverSettings":{"ACLsEnabled":true,"ACLDefaultPolicy":"allow"}}`,
			"allow",
		},
		{
			"no intention policy, ACLs off with a configured deny",
			`{"ACLsEnabled":false,"ACLResolverSettings":{"ACLsEnabled":false,"ACLDefaultPolicy":"deny"}}`,
			"allow",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var debug agentDebugConfig
			require.NoError(t, json.Unmarshal([]byte(tc.debug), &debug))
			assert.Equal(t, tc.want, debug.defaultIntentionPolicy())
		})
	}
}

// An intention has no identifier of its own, so its cache key is built from the
// dimensions along which one pair of service names legitimately repeats. A
// missed dimension does not merely mislabel: the second intention would return
// the cached first one's action, and a deny would report as an allow.
func TestIntentionIDCarriesEveryDimension(t *testing.T) {
	// Synthetic: one pair of service names varied along each dimension it repeats in.
	base := &consulapi.Intention{
		SourceName:      "web",
		SourceNS:        "default",
		DestinationName: "db",
		DestinationNS:   "default",
	}

	variants := map[string]func(*consulapi.Intention){
		"source namespace":      func(i *consulapi.Intention) { i.SourceNS = "team-a" },
		"source partition":      func(i *consulapi.Intention) { i.SourcePartition = "alpha" },
		"source peer":           func(i *consulapi.Intention) { i.SourcePeer = "cluster-b" },
		"source sameness group": func(i *consulapi.Intention) { i.SourceSamenessGroup = "group-a" },
		"source name":           func(i *consulapi.Intention) { i.SourceName = "api" },
		"destination namespace": func(i *consulapi.Intention) { i.DestinationNS = "team-b" },
		"destination partition": func(i *consulapi.Intention) { i.DestinationPartition = "beta" },
		"destination name":      func(i *consulapi.Intention) { i.DestinationName = "cache" },
	}

	seen := map[string]string{"base": intentionID(base)}
	for name, mutate := range variants {
		t.Run(name, func(t *testing.T) {
			variant := *base
			mutate(&variant)
			id := intentionID(&variant)
			for other, otherID := range seen {
				assert.NotEqual(t, otherID, id,
					"%s must not collide with %s", name, other)
			}
			seen[name] = id
		})
	}
}

func TestIntentionIDIsStableAndEscaped(t *testing.T) {
	// Synthetic: names carrying the key separator.
	ixn := &consulapi.Intention{
		SourceName: "web", SourceNS: "default",
		DestinationName: "db", DestinationNS: "default",
	}
	assert.Equal(t, intentionID(ixn), intentionID(ixn), "the key must not move between reads")
	assert.Equal(t, "", intentionID(nil))

	// a value carrying the separator must not produce a key that reads as a
	// different pairing
	sneaky := &consulapi.Intention{SourceName: "a/b", DestinationName: "c"}
	plain := &consulapi.Intention{SourceName: "a", SourceNS: "b", DestinationName: "c"}
	assert.NotEqual(t, intentionID(plain), intentionID(sneaky))
}

func TestIntentionHasWildcard(t *testing.T) {
	// Synthetic: wildcard on either side, and a name merely containing a star.
	assert.False(t, intentionHasWildcard(nil))
	assert.False(t, intentionHasWildcard(&consulapi.Intention{SourceName: "web", DestinationName: "db"}))
	assert.True(t, intentionHasWildcard(&consulapi.Intention{SourceName: "*", DestinationName: "db"}))
	assert.True(t, intentionHasWildcard(&consulapi.Intention{SourceName: "web", DestinationName: "*"}))
	// a name merely containing a star is not the wildcard
	assert.False(t, intentionHasWildcard(&consulapi.Intention{SourceName: "web*", DestinationName: "db"}))
}

// An intention carrying L7 permissions has no action of its own, so a check
// reading `action == "deny"` says nothing about it. The fixture lists all three
// shapes.
func TestIntentionFixtureShapes(t *testing.T) {
	// Synthetic: testdata/intentions.json, shaped after the Consul 1.20.1 API documentation; not re-read from a live agent.
	var intentions []*consulapi.Intention
	loadFixture(t, "intentions.json", &intentions)
	require.Len(t, intentions, 3)

	byKey := map[string]*consulapi.Intention{}
	for _, ixn := range intentions {
		byKey[ixn.SourceName+"->"+ixn.DestinationName] = ixn
	}

	t.Run("connection level allow", func(t *testing.T) {
		ixn := byKey["web->db"]
		require.NotNil(t, ixn)
		assert.Equal(t, consulapi.IntentionActionAllow, ixn.Action)
		assert.Empty(t, ixn.Permissions)
		assert.False(t, intentionHasWildcard(ixn))
		assert.Equal(t, "web to db", ixn.Description)
		assert.Equal(t, 9, ixn.Precedence)
	})

	t.Run("wildcard deny", func(t *testing.T) {
		ixn := byKey["*->db"]
		require.NotNil(t, ixn)
		assert.Equal(t, consulapi.IntentionActionDeny, ixn.Action)
		assert.True(t, intentionHasWildcard(ixn))
		// the wildcard is evaluated after the specific pairing
		assert.Equal(t, 8, ixn.Precedence)
	})

	t.Run("request level permissions carry no action", func(t *testing.T) {
		ixn := byKey["web->api"]
		require.NotNil(t, ixn)
		assert.Empty(t, string(ixn.Action),
			"an L7 intention has no connection-level action")
		require.Len(t, ixn.Permissions, 1)
		assert.Equal(t, consulapi.IntentionActionAllow, ixn.Permissions[0].Action)
		require.NotNil(t, ixn.Permissions[0].HTTP)
		assert.Equal(t, "/public", ixn.Permissions[0].HTTP.PathPrefix)
	})

	t.Run("every intention has a distinct key", func(t *testing.T) {
		keys := map[string]bool{}
		for _, ixn := range intentions {
			id := intentionID(ixn)
			assert.False(t, keys[id], "duplicate cache key %q", id)
			keys[id] = true
		}
	})

	// the listing carries no timestamps, so the schema must report them as null
	// rather than as a date in year one
	t.Run("absent timestamps stay null", func(t *testing.T) {
		for _, ixn := range intentions {
			assert.Nil(t, nullableTime(ixn.CreatedAt))
			assert.Nil(t, nullableTime(ixn.UpdatedAt))
		}
	})
}
