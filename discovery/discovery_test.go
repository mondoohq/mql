// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package discovery

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/cli/execruntime"
	inventory "go.mondoo.com/mql/providers-sdk/v1/inventory"
)

func TestDiscoveredAssetCategory(t *testing.T) {
	const (
		cicd = inventory.AssetCategory_CATEGORY_CICD
		inv  = inventory.AssetCategory_CATEGORY_INVENTORY
	)
	gitlab := &execruntime.RuntimeEnv{Id: execruntime.GITLAB}

	// Synthetic: the GitLab CI variables a branch, merge request and default
	// branch pipeline set, per the GitLab documentation; no pipeline was run.
	tests := []struct {
		name   string
		env    *execruntime.RuntimeEnv
		branch string
		root   inventory.AssetCategory
		want   inventory.AssetCategory
	}{
		{"feature branch of a cicd scan", gitlab, "feature", cicd, cicd},
		{"merge request pipeline of a cicd scan", gitlab, "", cicd, cicd},
		{"default branch of a cicd scan", gitlab, "main", cicd, inv},
		{"feature branch, root not a cicd asset", gitlab, "feature", inv, inv},
		{"kubernetes operator", &execruntime.RuntimeEnv{Id: execruntime.K8S_OPERATOR}, "", cicd, inv},
		{"not an automated environment", &execruntime.RuntimeEnv{Id: execruntime.CLIENT_ENV}, "", cicd, inv},
		{"no environment", nil, "", cicd, inv},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CI_DEFAULT_BRANCH", "main")
			t.Setenv("CI_COMMIT_BRANCH", tc.branch)
			assert.Equal(t, tc.want, discoveredAssetCategory(tc.env, tc.root))
		})
	}
}

func TestDiscoveredRuntimeLabels(t *testing.T) {
	gitlab := &execruntime.RuntimeEnv{Id: execruntime.GITLAB, Namespace: "gitlab.com"}
	marked := map[string]string{execEnvironmentLabel: "gitlab.com"}

	tests := []struct {
		name string
		env  *execruntime.RuntimeEnv
		root *inventory.Asset
		want bool
	}{
		{"cicd root", gitlab, &inventory.Asset{Category: inventory.AssetCategory_CATEGORY_CICD}, true},
		{"inventory root with the runtime labels", gitlab, &inventory.Asset{Labels: marked}, true},
		{"inventory root without the runtime labels", gitlab, &inventory.Asset{}, false},
		{"inventory root labelled by another platform", gitlab, &inventory.Asset{Labels: map[string]string{execEnvironmentLabel: "github.com"}}, false},
		{"not an automated environment", &execruntime.RuntimeEnv{Id: execruntime.CLIENT_ENV}, &inventory.Asset{Category: inventory.AssetCategory_CATEGORY_CICD}, false},
		{"no environment", nil, &inventory.Asset{Labels: marked}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			labels := discoveredRuntimeLabels(tc.env, tc.root)
			if !tc.want {
				assert.Nil(t, labels)
				return
			}
			assert.Equal(t, "gitlab.com", labels[execEnvironmentLabel])
		})
	}
}

func TestPrepareAssetCategory(t *testing.T) {
	root := &inventory.Asset{Category: inventory.AssetCategory_CATEGORY_CICD}

	t.Run("a discovered asset gets the category", func(t *testing.T) {
		child := &inventory.Asset{}
		prepareAsset(child, root, nil, inventory.AssetCategory_CATEGORY_CICD)
		assert.Equal(t, inventory.AssetCategory_CATEGORY_CICD, child.Category)
	})

	t.Run("a discovered asset stays in the inventory on the default branch", func(t *testing.T) {
		child := &inventory.Asset{}
		prepareAsset(child, root, nil, inventory.AssetCategory_CATEGORY_INVENTORY)
		assert.Equal(t, inventory.AssetCategory_CATEGORY_INVENTORY, child.Category)
	})

	t.Run("a category the asset already has is kept", func(t *testing.T) {
		child := &inventory.Asset{Category: inventory.AssetCategory_CATEGORY_CICD}
		prepareAsset(child, root, nil, inventory.AssetCategory_CATEGORY_INVENTORY)
		assert.Equal(t, inventory.AssetCategory_CATEGORY_CICD, child.Category)
	})
}
