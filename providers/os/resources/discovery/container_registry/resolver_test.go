// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package container_registry

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// Synthetic: --platform all on one image; the per-platform connections drop
// the platform options and keep the rest.
func TestResolverPlatformAllOptions(t *testing.T) {
	ref, _, _, digests := multiPlatformRegistry(t)

	conf := &inventory.Config{
		Type: string(shared.Type_DockerRegistry),
		Host: ref.Name(),
		Options: map[string]string{
			shared.ImagePlatformOption: "all",
			shared.ImageTargetOption:   "true",
			"disable-cache":            "true",
		},
	}
	assets, err := (&Resolver{NoStrictValidation: true}).Resolve(context.Background(), &inventory.Asset{}, conf, nil)
	require.NoError(t, err)
	require.Len(t, assets, 2)
	for _, a := range assets {
		opts := a.Connections[0].Options
		// the image is already one platform, and it is not a discovery target
		assert.NotContains(t, opts, shared.ImagePlatformOption)
		assert.NotContains(t, opts, shared.ImageTargetOption)
		assert.Equal(t, "true", opts["disable-cache"])
		assert.Contains(t, []string{digests["linux/amd64"], digests["linux/arm64"]}, a.Labels["docker.io/digest"])
	}
	// the asking connection's options are left as they were
	assert.Equal(t, "all", conf.Options[shared.ImagePlatformOption])
	assert.Equal(t, "true", conf.Options[shared.ImageTargetOption])
}
