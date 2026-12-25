// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"reflect"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
)

type mqlK8sRbacClusterroleInternal struct {
	lock sync.Mutex
	obj  *rbacv1.ClusterRole

	effectiveOnce  sync.Once
	effectiveRules []rbacv1.PolicyRule
	effectiveErr   error
}

func (k *mqlK8s) clusterroles() ([]any, error) {
	return k8sResourceToMql(k.MqlRuntime, gvkString(rbacv1.SchemeGroupVersion.WithKind("clusterroles")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		ts := obj.GetCreationTimestamp()
		clusterRole, ok := resource.(*rbacv1.ClusterRole)
		if !ok {
			return nil, errors.New("not a k8s clusterrole")
		}

		rules, err := convert.JsonToDictSlice(clusterRole.Rules)
		if err != nil {
			return nil, err
		}

		// A ClusterRole that does not aggregate has no aggregationRule at all.
		// Report that as null, not as an empty selector set, so "this role must
		// not aggregate" is expressible.
		aggregationRuleData := llx.NilData
		if clusterRole.AggregationRule != nil {
			aggregationRule, err := convert.JsonToDict(clusterRole.AggregationRule)
			if err != nil {
				return nil, err
			}
			aggregationRuleData = llx.DictData(aggregationRule)
		}

		r, err := CreateResource(k.MqlRuntime, "k8s.rbac.clusterrole", map[string]*llx.RawData{
			"id":              llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
			"uid":             llx.StringData(string(obj.GetUID())),
			"resourceVersion": llx.StringData(obj.GetResourceVersion()),
			"name":            llx.StringData(obj.GetName()),
			"kind":            llx.StringData(objT.GetKind()),
			"created":         creationTimestampData(ts),
			"rules":           llx.ArrayData(rules, types.Dict),
			"aggregationRule": aggregationRuleData,
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sRbacClusterrole).obj = clusterRole
		return r, nil
	})
}

func (k *mqlK8sRbacClusterrole) manifest() (map[string]any, error) {
	manifest, err := convert.JsonToDict(k.obj)
	if err != nil {
		return nil, err
	}
	return manifest, nil
}

func (k *mqlK8sRbacClusterrole) id() (string, error) {
	return k.Id.Data, nil
}

func initK8sRbacClusterrole(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initResource[*mqlK8sRbacClusterrole](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetClusterroles() })
}

func (k *mqlK8sRbacClusterrole) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sRbacClusterrole) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sRbacClusterrole) policyRules() ([]any, error) {
	return rbacPolicyRules(k.MqlRuntime, k.Id.Data, k.obj.Rules)
}

func (k *mqlK8sRbacClusterrole) hasWildcardRule() (bool, error) {
	rules, err := k.grantedRules()
	if err != nil {
		return false, err
	}
	return rbacHasWildcardRule(rules), nil
}

func (k *mqlK8sRbacClusterrole) allowsPrivilegeEscalation() (bool, error) {
	rules, err := k.grantedRules()
	if err != nil {
		return false, err
	}
	return rbacAllowsPrivilegeEscalation(rules), nil
}

func (k *mqlK8sRbacClusterrole) canReadSecrets() (bool, error) {
	rules, err := k.grantedRules()
	if err != nil {
		return false, err
	}
	return rbacCanReadSecrets(rules), nil
}

func (k *mqlK8sRbacClusterrole) grantsClusterAdmin() (bool, error) {
	rules, err := k.grantedRules()
	if err != nil {
		return false, err
	}
	return rbacGrantsClusterAdmin(rules), nil
}

// grantedRules returns the rules a subject bound to this ClusterRole holds:
// its own rules plus those of every ClusterRole it aggregates. On a live
// cluster the aggregation controller has already copied the aggregated rules
// into the role, so the union adds nothing new there; in manifest and
// admission scans the aggregating role's rules are usually empty and the
// aggregated ones are the only source of its permissions.
func (k *mqlK8sRbacClusterrole) grantedRules() ([]rbacv1.PolicyRule, error) {
	k.effectiveOnce.Do(func() {
		if k.obj.AggregationRule == nil {
			k.effectiveRules = k.obj.Rules
			return
		}
		all, err := k.allClusterRoles()
		if err != nil {
			k.effectiveErr = err
			return
		}
		objs := make([]*rbacv1.ClusterRole, 0, len(all))
		for _, cr := range all {
			objs = append(objs, cr.obj)
		}
		k.effectiveRules = effectiveClusterRoleRules(k.obj, objs)
	})
	return k.effectiveRules, k.effectiveErr
}

// allClusterRoles returns the already-listed ClusterRoles of the asset.
func (k *mqlK8sRbacClusterrole) allClusterRoles() ([]*mqlK8sRbacClusterrole, error) {
	o, err := CreateResource(k.MqlRuntime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	crs := o.(*mqlK8s).GetClusterroles()
	if crs.Error != nil {
		return nil, crs.Error
	}
	out := make([]*mqlK8sRbacClusterrole, 0, len(crs.Data))
	for i := range crs.Data {
		if cr, ok := crs.Data[i].(*mqlK8sRbacClusterrole); ok && cr.obj != nil {
			out = append(out, cr)
		}
	}
	return out, nil
}

func (k *mqlK8sRbacClusterrole) aggregatedFrom() ([]any, error) {
	if k.obj.AggregationRule == nil {
		return []any{}, nil
	}
	all, err := k.allClusterRoles()
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, cr := range all {
		if cr.obj.Name != k.obj.Name && clusterRoleAggregates(k.obj, cr.obj) {
			out = append(out, cr)
		}
	}
	return out, nil
}

func (k *mqlK8sRbacClusterrole) aggregatesInto() ([]any, error) {
	all, err := k.allClusterRoles()
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, cr := range all {
		if cr.obj.Name != k.obj.Name && clusterRoleAggregates(cr.obj, k.obj) {
			out = append(out, cr)
		}
	}
	return out, nil
}

// clusterRoleAggregates reports whether aggregator's aggregationRule selects
// candidate: any clusterRoleSelectors entry matching candidate's labels. An
// empty selector matches every role; a selector that does not parse matches
// none, as the aggregation controller skips it too.
func clusterRoleAggregates(aggregator, candidate *rbacv1.ClusterRole) bool {
	if aggregator.AggregationRule == nil {
		return false
	}
	set := labels.Set(candidate.GetLabels())
	for i := range aggregator.AggregationRule.ClusterRoleSelectors {
		sel, err := metav1.LabelSelectorAsSelector(&aggregator.AggregationRule.ClusterRoleSelectors[i])
		if err != nil {
			continue
		}
		if sel.Matches(set) {
			return true
		}
	}
	return false
}

// effectiveClusterRoleRules unions role's own rules with the rules of every
// ClusterRole it aggregates, following nested aggregation. Each role
// contributes once (cycles and role itself included), and a rule already in
// the result is not added again, so the result is unchanged on a live cluster
// where the controller already filled role's rules.
func effectiveClusterRoleRules(role *rbacv1.ClusterRole, all []*rbacv1.ClusterRole) []rbacv1.PolicyRule {
	out := []rbacv1.PolicyRule{}
	add := func(rules []rbacv1.PolicyRule) {
		for _, r := range rules {
			dup := false
			for _, have := range out {
				if reflect.DeepEqual(r, have) {
					dup = true
					break
				}
			}
			if !dup {
				out = append(out, r)
			}
		}
	}

	visited := map[string]bool{role.Name: true}
	queue := []*rbacv1.ClusterRole{role}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		add(cur.Rules)
		if cur.AggregationRule == nil {
			continue
		}
		for _, cand := range all {
			if visited[cand.Name] || !clusterRoleAggregates(cur, cand) {
				continue
			}
			visited[cand.Name] = true
			queue = append(queue, cand)
		}
	}
	return out
}

func (k *mqlK8sRbacClusterrole) boundBy() ([]any, error) {
	o, err := CreateResource(k.MqlRuntime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	crbs := o.(*mqlK8s).GetClusterrolebindings()
	if crbs.Error != nil {
		return nil, crbs.Error
	}

	roleName := k.Name.Data
	out := []any{}
	for i := range crbs.Data {
		crb, ok := crbs.Data[i].(*mqlK8sRbacClusterrolebinding)
		if !ok {
			continue
		}
		if crb.obj.RoleRef.Name == roleName {
			out = append(out, crb)
		}
	}
	return out, nil
}

func (k *mqlK8sRbacClusterrole) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sRbacClusterrole) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}
