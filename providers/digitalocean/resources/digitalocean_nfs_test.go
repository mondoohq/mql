// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: a share managed by a DOKS cluster resolves the cluster from the cluster listing; a share managed by something else, or by nothing, reads null.
func TestNfsKubernetesCluster(t *testing.T) {
	rt := statusRuntime(t, map[string]route{
		"/v2/kubernetes/clusters": {200, `{"kubernetes_clusters":[{"id":"k1","name":"prod"}],"links":{},"meta":{"total":1}}`},
	})
	share := func(urn string) *mqlDigitaloceanNfs {
		return &mqlDigitaloceanNfs{MqlRuntime: rt, ManagerUrn: plugin.TValue[string]{Data: urn, State: plugin.StateIsSet}}
	}

	managed := share("do:kubernetes:k1")
	c, err := managed.kubernetesCluster()
	require.NoError(t, err)
	require.NotNil(t, c)
	assert.Equal(t, "prod", c.Name.Data)

	for _, urn := range []string{"", "do:droplet:5", "do:kubernetes:gone"} {
		s := share(urn)
		c, err := s.kubernetesCluster()
		require.NoError(t, err, urn)
		assert.Nil(t, c, urn)
		assert.True(t, s.KubernetesCluster.IsNull(), urn)
	}
}
