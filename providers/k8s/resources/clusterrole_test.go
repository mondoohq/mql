// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func clusterRoleAggregationRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/clusterrole-aggregation.yaml"))
	require.NoError(t, err)

	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = conn
	return runtime
}

func clusterRoleNames(t *testing.T, res *plugin.TValue[[]any]) []string {
	t.Helper()
	require.NoError(t, res.Error)
	out := []string{}
	for i := range res.Data {
		out = append(out, res.Data[i].(*mqlK8sRbacClusterrole).GetName().Data)
	}
	return out
}

var (
	ruleAll     = rbacv1.PolicyRule{APIGroups: []string{"*"}, Resources: []string{"*"}, Verbs: []string{"*"}}
	ruleSecrets = rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get"}}
	rulePods    = rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"pods"}, Verbs: []string{"get"}}
)

func aggregator(name string, lbls map[string]string, rules []rbacv1.PolicyRule, selectors ...metav1.LabelSelector) *rbacv1.ClusterRole {
	return &rbacv1.ClusterRole{
		ObjectMeta:      metav1.ObjectMeta{Name: name, Labels: lbls},
		AggregationRule: &rbacv1.AggregationRule{ClusterRoleSelectors: selectors},
		Rules:           rules,
	}
}

func plainRole(name string, lbls map[string]string, rules ...rbacv1.PolicyRule) *rbacv1.ClusterRole {
	return &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: lbls}, Rules: rules}
}

func matchLabels(kv ...string) metav1.LabelSelector {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return metav1.LabelSelector{MatchLabels: m}
}

func TestClusterRoleAggregates(t *testing.T) {
	// Synthetic: selector shapes around the aggregation controller's matching.
	cand := plainRole("cand", map[string]string{"agg": "edit"})
	tests := []struct {
		name string
		agg  *rbacv1.ClusterRole
		want bool
	}{
		{"no aggregationRule", plainRole("x", nil), false},
		{"no selectors", aggregator("x", nil, nil), false},
		{"empty selector matches all", aggregator("x", nil, nil, metav1.LabelSelector{}), true},
		{"matching labels", aggregator("x", nil, nil, matchLabels("agg", "edit")), true},
		{"other value", aggregator("x", nil, nil, matchLabels("agg", "view")), false},
		{"any of several selectors", aggregator("x", nil, nil, matchLabels("agg", "view"), matchLabels("agg", "edit")), true},
		{"matchExpressions", aggregator("x", nil, nil, metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: "agg", Operator: metav1.LabelSelectorOpExists},
		}}), true},
		{"invalid selector matches nothing", aggregator("x", nil, nil, metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: "agg", Operator: "Bogus"},
		}}), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, clusterRoleAggregates(tt.agg, cand))
		})
	}
}

func TestEffectiveClusterRoleRules(t *testing.T) {
	t.Run("non-aggregating role keeps its own rules", func(t *testing.T) {
		// Synthetic: no aggregationRule.
		r := plainRole("r", nil, rulePods)
		other := plainRole("o", nil, ruleAll)
		assert.Equal(t, []rbacv1.PolicyRule{rulePods}, effectiveClusterRoleRules(r, []*rbacv1.ClusterRole{r, other}))
	})

	t.Run("own rules plus aggregated rules", func(t *testing.T) {
		// Synthetic: the manifest shape from the fail-open report.
		ops := aggregator("ops", nil, nil, matchLabels("agg", "ops"))
		all := plainRole("ops-all", map[string]string{"agg": "ops"}, ruleAll)
		unrelated := plainRole("unrelated", nil, ruleSecrets)
		assert.Equal(t, []rbacv1.PolicyRule{ruleAll},
			effectiveClusterRoleRules(ops, []*rbacv1.ClusterRole{ops, all, unrelated}))
	})

	t.Run("nested aggregation", func(t *testing.T) {
		// Synthetic: outer selects middle, middle selects inner; outer
		// matches neither inner's labels directly.
		outer := aggregator("outer", nil, nil, matchLabels("tier", "outer"))
		middle := aggregator("middle", map[string]string{"tier": "outer"}, []rbacv1.PolicyRule{rulePods}, matchLabels("tier", "inner"))
		inner := plainRole("inner", map[string]string{"tier": "inner"}, ruleSecrets)
		assert.ElementsMatch(t, []rbacv1.PolicyRule{rulePods, ruleSecrets},
			effectiveClusterRoleRules(outer, []*rbacv1.ClusterRole{outer, middle, inner}))
	})

	t.Run("cycle terminates", func(t *testing.T) {
		// Synthetic: two roles aggregating each other.
		a := aggregator("a", map[string]string{"c": "a"}, []rbacv1.PolicyRule{rulePods}, matchLabels("c", "b"))
		b := aggregator("b", map[string]string{"c": "b"}, []rbacv1.PolicyRule{ruleSecrets}, matchLabels("c", "a"))
		all := []*rbacv1.ClusterRole{a, b}
		assert.ElementsMatch(t, []rbacv1.PolicyRule{rulePods, ruleSecrets}, effectiveClusterRoleRules(a, all))
		assert.ElementsMatch(t, []rbacv1.PolicyRule{rulePods, ruleSecrets}, effectiveClusterRoleRules(b, all))
	})

	t.Run("empty selector aggregates every other role", func(t *testing.T) {
		// Synthetic: clusterRoleSelectors: [{}].
		catchAll := aggregator("catch-all", nil, nil, metav1.LabelSelector{})
		p := plainRole("p", nil, rulePods)
		s := plainRole("s", map[string]string{"x": "y"}, ruleSecrets)
		assert.ElementsMatch(t, []rbacv1.PolicyRule{rulePods, ruleSecrets},
			effectiveClusterRoleRules(catchAll, []*rbacv1.ClusterRole{catchAll, p, s}))
	})

	t.Run("live cluster: controller already filled the rules", func(t *testing.T) {
		// Synthetic: aggregating role whose rules already hold the
		// aggregated ones, as the controller writes them. The union must not
		// change it.
		agg := aggregator("edit", nil, []rbacv1.PolicyRule{rulePods, ruleSecrets}, matchLabels("agg", "edit"))
		p := plainRole("p", map[string]string{"agg": "edit"}, rulePods)
		s := plainRole("s", map[string]string{"agg": "edit"}, ruleSecrets)
		assert.Equal(t, []rbacv1.PolicyRule{rulePods, ruleSecrets},
			effectiveClusterRoleRules(agg, []*rbacv1.ClusterRole{agg, p, s}))
	})
}

func TestClusterRoleAggregation_Manifest(t *testing.T) {
	runtime := clusterRoleAggregationRuntime(t)
	k8sObj, err := NewResource(runtime, "k8s", nil)
	require.NoError(t, err)
	k8s := k8sObj.(*mqlK8s)

	t.Run("aggregating role predicates", func(t *testing.T) {
		ops := clusterRoleByName(t, k8s, "ops")
		assert.Empty(t, ops.GetRules().Data, "rules stays the role's own")
		assert.True(t, ops.GetGrantsClusterAdmin().Data, "grantsClusterAdmin")
		assert.True(t, ops.GetHasWildcardRule().Data, "hasWildcardRule")
		assert.True(t, ops.GetAllowsPrivilegeEscalation().Data, "allowsPrivilegeEscalation")
		assert.True(t, ops.GetCanReadSecrets().Data, "canReadSecrets")

		outer := clusterRoleByName(t, k8s, "outer")
		assert.True(t, outer.GetCanReadSecrets().Data, "nested canReadSecrets")
		assert.False(t, outer.GetGrantsClusterAdmin().Data, "nested grantsClusterAdmin")

		cycleA := clusterRoleByName(t, k8s, "cycle-a")
		assert.True(t, cycleA.GetAllowsPrivilegeEscalation().Data, "cycle allowsPrivilegeEscalation")
	})

	t.Run("aggregatedFrom and aggregatesInto", func(t *testing.T) {
		assert.ElementsMatch(t, []string{"ops-all"}, clusterRoleNames(t, clusterRoleByName(t, k8s, "ops").GetAggregatedFrom()))
		assert.ElementsMatch(t, []string{"ops"}, clusterRoleNames(t, clusterRoleByName(t, k8s, "ops-all").GetAggregatesInto()))
		assert.Empty(t, clusterRoleNames(t, clusterRoleByName(t, k8s, "ops-all").GetAggregatedFrom()))
		assert.Empty(t, clusterRoleNames(t, clusterRoleByName(t, k8s, "ops").GetAggregatesInto()))

		// direct edges only; inner reaches outer through middle
		assert.ElementsMatch(t, []string{"middle"}, clusterRoleNames(t, clusterRoleByName(t, k8s, "outer").GetAggregatedFrom()))
		assert.ElementsMatch(t, []string{"inner"}, clusterRoleNames(t, clusterRoleByName(t, k8s, "middle").GetAggregatedFrom()))
		assert.ElementsMatch(t, []string{"outer"}, clusterRoleNames(t, clusterRoleByName(t, k8s, "middle").GetAggregatesInto()))
		assert.ElementsMatch(t, []string{"middle"}, clusterRoleNames(t, clusterRoleByName(t, k8s, "inner").GetAggregatesInto()))

		assert.ElementsMatch(t, []string{"cycle-b"}, clusterRoleNames(t, clusterRoleByName(t, k8s, "cycle-a").GetAggregatedFrom()))
		assert.ElementsMatch(t, []string{"cycle-b"}, clusterRoleNames(t, clusterRoleByName(t, k8s, "cycle-a").GetAggregatesInto()))
	})

	t.Run("bindings and subjects see aggregated rules", func(t *testing.T) {
		deployer := serviceAccountByName(t, k8s, "ci", "deployer")
		assert.True(t, deployer.GetIsClusterAdmin().Data, "isClusterAdmin")
		assert.True(t, deployer.GetCanEscalatePrivileges().Data, "canEscalatePrivileges")

		// A RoleBinding to an aggregating ClusterRole grants its aggregated
		// rules in the namespace.
		builder := serviceAccountByName(t, k8s, "ci", "builder")
		assert.True(t, builder.GetCanReadSecrets().Data, "canReadSecrets via RoleBinding")
		assert.False(t, builder.GetIsClusterAdmin().Data, "isClusterAdmin via RoleBinding")

		assert.Contains(t,
			whoCanKeys(t, runtime, map[string]*llx.RawData{
				"verb":     llx.StringData("*"),
				"resource": llx.StringData("*"),
			}),
			"ServiceAccount/ci/deployer")
	})
}
