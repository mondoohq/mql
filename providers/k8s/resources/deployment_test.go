// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
)

// Synthetic: a Deployment lists the ReplicaSets it controls, current and old,
// and none controlled by an earlier Deployment of the same name or by a
// Deployment of the same name in another namespace.
func TestDeploymentReplicaSets(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/deployment_replicasets.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	cases := map[string][]string{
		"team-a": {"web-current", "web-old"},
		"team-b": {"web-team-b"},
	}
	for namespace, want := range cases {
		t.Run(namespace, func(t *testing.T) {
			obj, err := NewResource(runtime, "k8s.deployment", map[string]*llx.RawData{
				"name":      llx.StringData("web"),
				"namespace": llx.StringData(namespace),
			})
			require.NoError(t, err)
			list := obj.(*mqlK8sDeployment).GetReplicaSets()
			require.NoError(t, list.Error)
			got := []string{}
			for _, rs := range list.Data {
				got = append(got, rs.(*mqlK8sReplicaset).Name.Data)
			}
			assert.ElementsMatch(t, want, got)
		})
	}
}
