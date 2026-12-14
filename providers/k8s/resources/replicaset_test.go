// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
)

// Synthetic: a ReplicaSet resolves the Deployment that controls it, by UID
// when the reference carries one, and null when nothing controls it.
func TestReplicaSetDeployment(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/deployment_replicasets.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	cases := []struct {
		namespace, name string
		wantUID         string // empty means null
	}{
		{"team-a", "web-current", "11111111-1111-1111-1111-111111111111"},
		{"team-a", "web-old", "11111111-1111-1111-1111-111111111111"},
		{"team-b", "web-team-b", "22222222-2222-2222-2222-222222222222"},
		{"team-a", "web-orphan-of-earlier-deployment", ""},
		{"team-a", "standalone", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obj, err := NewResource(runtime, "k8s.replicaset", map[string]*llx.RawData{
				"name":      llx.StringData(tc.name),
				"namespace": llx.StringData(tc.namespace),
			})
			require.NoError(t, err)
			d := obj.(*mqlK8sReplicaset).GetDeployment()
			require.NoError(t, d.Error)
			if tc.wantUID == "" {
				assert.Nil(t, d.Data)
				assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, d.State)
				return
			}
			require.NotNil(t, d.Data)
			assert.Equal(t, tc.wantUID, d.Data.Uid.Data)
		})
	}
}
