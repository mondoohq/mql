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
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Synthetic: an invalid podSelector selects nothing; a nil policy too.
func TestNetworkPolicySelects(t *testing.T) {
	bad := &networkingv1.NetworkPolicy{Spec: networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{
		MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "tier", Operator: "Bogus"}},
	}}}
	assert.False(t, networkPolicySelects(bad, map[string]string{"tier": "x"}))
	assert.False(t, networkPolicySelects(nil, map[string]string{}))
	assert.True(t, networkPolicySelects(&networkingv1.NetworkPolicy{}, nil), "empty podSelector selects every pod")
}

// Synthetic: matchLabels, matchExpressions (NotIn matches pods without the
// key, Exists does not), the empty selector, and pods of the same name in
// another namespace.
func TestNetworkPolicyPods(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/networkpolicy_pods.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	cases := map[string][]string{
		"web-only":        {"web"},
		"not-frontend":    {"api", "unlabeled"},
		"has-tier":        {"web", "api"},
		"default-deny":    {"web", "api", "unlabeled"},
		"nothing-matches": {},
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			obj, err := NewResource(runtime, "k8s.networkpolicy", map[string]*llx.RawData{
				"name":      llx.StringData(name),
				"namespace": llx.StringData("team-a"),
			})
			require.NoError(t, err)
			pods := obj.(*mqlK8sNetworkpolicy).GetPods()
			require.NoError(t, pods.Error)
			got := []string{}
			for _, p := range pods.Data {
				pod := p.(*mqlK8sPod)
				assert.Equal(t, "team-a", pod.Namespace.Data)
				got = append(got, pod.Name.Data)
			}
			assert.ElementsMatch(t, want, got)
		})
	}
}
