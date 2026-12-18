// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
)

// discoverCrossReferences discovers every object of the prod namespace in
// the cross-references fixture, by staged discovery's namespace stage or by
// legacy discovery.
func discoverCrossReferences(t *testing.T, staged bool) *inventory.Inventory {
	t.Helper()
	cfg := &inventory.Config{
		Type:     "k8s",
		Options:  map[string]string{shared.OPTION_NAMESPACE: "prod"},
		Discover: &inventory.Discovery{Targets: []string{DiscoveryAll}},
	}
	if staged {
		cfg.Options[plugin.OptionStagedDiscovery] = ""
		cfg.Options[shared.OPTION_NAMESPACE_STAGE] = ""
	}
	conn, err := manifest.NewConnection(0, &inventory.Asset{Connections: []*inventory.Config{cfg}}, manifest.WithManifestFile(crossRefFixture))
	require.NoError(t, err)
	inv, err := Discover(newDiscoveryTestRuntime(conn), mql.Features{})
	require.NoError(t, err)
	return inv
}

// relationEdges is every relationship the inventory holds, as the platform
// ids of its two ends in sorted order: a relationship has no direction.
func relationEdges(inv *inventory.Inventory) [][2]string {
	var edges [][2]string
	seen := map[*inventory.Asset]bool{}
	var walk func(a *inventory.Asset)
	walk = func(a *inventory.Asset) {
		if seen[a] {
			return
		}
		seen[a] = true
		for _, r := range a.RelatedAssets {
			for _, from := range a.PlatformIds {
				for _, to := range r.PlatformIds {
					e := [2]string{from, to}
					if to < from {
						e = [2]string{to, from}
					}
					if !slices.Contains(edges, e) {
						edges = append(edges, e)
					}
				}
			}
			walk(r)
		}
	}
	for _, a := range inv.Spec.Assets {
		walk(a)
	}
	return edges
}

func TestDiscoverNamespaceStageRelatesAssetsLikeLegacy(t *testing.T) {
	legacy := discoverCrossReferences(t, false)
	staged := discoverCrossReferences(t, true)

	var ns *inventory.Asset
	for _, a := range legacy.Spec.Assets {
		if a.GetPlatform().GetName() == "k8s-namespace" {
			ns = a
		}
	}
	require.NotNil(t, ns, "legacy discovery emits the namespace")
	for _, a := range staged.Spec.Assets {
		require.NotEqual(t, "k8s-namespace", a.GetPlatform().GetName(), "the namespace stage does not emit the namespace")
	}

	want := relationEdges(legacy)
	require.NotEmpty(t, want)
	assert.ElementsMatch(t, want, relationEdges(staged))

	var images int
	for _, a := range staged.Spec.Assets {
		if len(a.Connections) > 0 && a.Connections[0].Type == registryImageConnectionType {
			images++
		}
		var toNs []*inventory.Asset
		for _, r := range a.RelatedAssets {
			if slices.Equal(r.PlatformIds, ns.PlatformIds) {
				toNs = append(toNs, r)
			}
		}
		require.Len(t, toNs, 1, "%s is related to its namespace once", a.Name)
		// The server stores a related asset only with all of these.
		assert.Equal(t, ns.Name, toNs[0].Name)
		assert.Equal(t, ns.Platform.Name, toNs[0].Platform.Name)
		assert.Empty(t, toNs[0].RelatedAssets, "the namespace holds no relationships, so none form a cycle")
	}
	assert.Positive(t, images, "the container images the namespace runs are related to it")
}
