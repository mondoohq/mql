// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/tfe/connection"
)

func discoveryAsset(org string, targets ...string) *inventory.Asset {
	conf := &inventory.Config{Type: "tfe", Options: map[string]string{}}
	if org != "" {
		conf.Options[connection.OptionOrganization] = org
	}
	if targets != nil {
		conf.Discover = &inventory.Discovery{Targets: targets}
	}
	return &inventory.Asset{Connections: []*inventory.Config{conf}}
}

func TestDiscoverOrganizations(t *testing.T) {
	asset := discoveryAsset("", connection.DiscoveryAuto)
	runtime, _ := newFixtureRuntime(t, "", asset, map[string]fixtureRoute{"organizations": routeOrganizations})
	inv, err := Discover(runtime)
	require.NoError(t, err)
	require.Len(t, inv.Spec.Assets, 1)

	a := inv.Spec.Assets[0]
	assert.Equal(t, "hashicorp", a.Name)
	assert.Equal(t, connection.PlatformOrganization, a.Platform.Name)
	assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/tfe/hostname/app.terraform.io/organization/org-Bzyc2JuegvVLAibn"}, a.PlatformIds)
	require.Len(t, a.Connections, 1)
	assert.Equal(t, "hashicorp", a.Connections[0].Options[connection.OptionOrganization])
	assert.Empty(t, a.Connections[0].Discover.GetTargets(), "an organization asset does not discover again")
	assert.Empty(t, asset.Connections[0].Options[connection.OptionOrganization], "the root connection stays unscoped")
}

func TestDiscoverNothing(t *testing.T) {
	// Synthetic: no discovery, an unrelated target, and a scoped connection
	// emit no assets and make no request.
	for name, asset := range map[string]*inventory.Asset{
		"no discovery":  discoveryAsset(""),
		"other target":  discoveryAsset("", "workspaces"),
		"scoped to org": discoveryAsset("hashicorp", connection.DiscoveryAll),
	} {
		org := asset.Connections[0].Options[connection.OptionOrganization]
		runtime, fs := newFixtureRuntime(t, org, asset, map[string]fixtureRoute{})
		inv, err := Discover(runtime)
		require.NoError(t, err, name)
		assert.Empty(t, inv.Spec.Assets, name)
		assert.Equal(t, 0, fs.count("organizations"), name)
	}
}

func TestDetectOrganization(t *testing.T) {
	runtime, _ := newFixtureRuntime(t, "hashicorp", nil, orgRoutes())
	asset := &inventory.Asset{}
	require.NoError(t, DetectOrganization(runtime, asset))
	assert.Equal(t, "hashicorp", asset.Name)
	assert.Equal(t, connection.PlatformOrganization, asset.Platform.Name)
	assert.Equal(t, []string{"saas", "tfe", "hashicorp"}, asset.Platform.TechnologyUrlSegments)
	assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/tfe/hostname/app.terraform.io/organization/org-Bzyc2JuegvVLAibn"}, asset.PlatformIds)
}
