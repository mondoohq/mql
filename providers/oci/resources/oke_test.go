// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/oracle/oci-go-sdk/v65/containerengine"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestOkeSupportedKubernetesVersions(t *testing.T) {
	out := okeSupportedKubernetesVersions(&containerengine.ClusterOptions{
		KubernetesVersions: []string{"v1.34.2", "v1.35.0"},
	})

	assert.Equal(t, []any{"v1.34.2", "v1.35.0"}, out)
}

// A missing options document must read as "nothing supported" rather than
// null, so a version check against it fails instead of erroring or passing.
func TestOkeSupportedKubernetesVersionsNil(t *testing.T) {
	assert.Equal(t, []any{}, okeSupportedKubernetesVersions(nil))
	assert.Equal(t, []any{}, okeSupportedKubernetesVersions(&containerengine.ClusterOptions{}))
}

// Clusters in one region share one options fetch; another region or another
// connection gets its own.
func TestOkeSupportedVersionsEntry(t *testing.T) {
	first := okeSupportedVersionsEntry("1/us-ashburn-1")
	assert.Same(t, first, okeSupportedVersionsEntry("1/us-ashburn-1"))
	assert.NotSame(t, first, okeSupportedVersionsEntry("1/us-phoenix-1"))
	assert.NotSame(t, first, okeSupportedVersionsEntry("2/us-ashburn-1"))
}

func TestOciIdentityUserByOCIDNonUser(t *testing.T) {
	// Synthetic: principals OKE records that are not IAM users. Each must leave
	// the field null without resolving anything.
	for _, ocid := range []string{"", "ocid1.instance.oc1.iad.example", "ocid1.dynamicgroup.oc1..example"} {
		var field plugin.TValue[*mqlOciIdentityUser]
		got, err := ociIdentityUserByOCID(nil, ocid, &field)
		assert.NoError(t, err)
		assert.Nil(t, got)
		assert.True(t, field.IsNull(), ocid)
	}
}
