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
	corev1 "k8s.io/api/core/v1"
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

func podNetworkPoliciesRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()
	return manifestRuntime(t, manifest.WithManifestFile("testdata/pod_networkpolicies.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
}

func podByName(t *testing.T, runtime *plugin.Runtime, namespace, name string) *mqlK8sPod {
	t.Helper()
	obj, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData(name),
		"namespace": llx.StringData(namespace),
	})
	require.NoError(t, err)
	return obj.(*mqlK8sPod)
}

func networkPolicyNames(items []any) []string {
	out := []string{}
	for _, item := range items {
		np := item.(*mqlK8sNetworkpolicy)
		out = append(out, np.Namespace.Data+"/"+np.Name.Data)
	}
	return out
}

// Synthetic: a pod selected by two policies (the empty podSelector and a
// matchLabels one), a pod selected only through the empty podSelector, a pod
// of the same name and labels in another namespace that no policy of its own
// namespace selects, and a pod selected by one policy in that namespace.
func TestPodNetworkPolicies(t *testing.T) {
	runtime := podNetworkPoliciesRuntime(t)
	cases := []struct {
		namespace, name string
		want            []string
	}{
		{"team-a", "api", []string{"team-a/default-deny", "team-a/api-ingress"}},
		{"team-a", "worker", []string{"team-a/default-deny"}},
		{"team-b", "api", []string{}},
		{"team-b", "web", []string{"team-b/web-allow-all"}},
	}
	for _, c := range cases {
		t.Run(c.namespace+"/"+c.name, func(t *testing.T) {
			policies := podByName(t, runtime, c.namespace, c.name).GetNetworkPolicies()
			require.NoError(t, policies.Error)
			assert.ElementsMatch(t, c.want, networkPolicyNames(policies.Data))
		})
	}
}

// Synthetic: items that are not resources of the expected kind, a policy
// without its object, and a policy with an invalid podSelector are skipped
// instead of breaking the index.
func TestNetworkPoliciesByPodSkipsUnusableItems(t *testing.T) {
	pod := &mqlK8sPod{
		Namespace:         plugin.TValue[string]{Data: "team-a", State: plugin.StateIsSet},
		Name:              plugin.TValue[string]{Data: "api", State: plugin.StateIsSet},
		mqlK8sPodInternal: mqlK8sPodInternal{obj: &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "api"}}},
	}
	invalid := &mqlK8sNetworkpolicy{mqlK8sNetworkpolicyInternal: mqlK8sNetworkpolicyInternal{obj: &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "invalid"},
		Spec: networkingv1.NetworkPolicySpec{PodSelector: metav1.LabelSelector{
			MatchExpressions: []metav1.LabelSelectorRequirement{{Key: "tier", Operator: "Bogus"}},
		}},
	}}}
	selectAll := &mqlK8sNetworkpolicy{mqlK8sNetworkpolicyInternal: mqlK8sNetworkpolicyInternal{obj: &networkingv1.NetworkPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "team-a", Name: "all"},
	}}}
	idx := networkPoliciesByPod([]any{"not a policy", &mqlK8sNetworkpolicy{}, invalid, selectAll}, []any{"not a pod", pod})
	assert.Equal(t, map[string][]any{"team-a/api": {selectAll}}, idx)
}
