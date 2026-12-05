// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/k8s/resources"
)

// TestAssetRootCoversObjectPlatforms pins that every k8s-object platform the
// provider discovers as an asset roots at its own resource. A platform missing
// from assetRoot roots at the whole cluster, so `_` on that asset is the
// cluster and not the object.
func TestAssetRootCoversObjectPlatforms(t *testing.T) {
	for _, pi := range resources.Platforms {
		// An AdmissionReview asset carries the admitted object, not a resource of its own.
		if !slices.Contains(pi.Kind, "k8s-object") || pi.Name == "k8s-admission" {
			continue
		}
		assert.NotEqual(t, "k8s", assetRoot(&inventory.Platform{Name: pi.Name}), pi.Name)
	}
	assert.Equal(t, "k8s.gateway", assetRoot(&inventory.Platform{Name: "k8s-gateway"}))
	assert.Equal(t, "k8s", assetRoot(&inventory.Platform{Name: "k8s-cluster"}))
	assert.Equal(t, "k8s", assetRoot(nil))
}
