// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
	policyv1 "k8s.io/api/policy/v1"
	policyv1beta1 "k8s.io/api/policy/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// intOrStringToAny returns the IntOrString's underlying scalar so it can be
// stored in a `dict` field (which may legitimately be an int or a string).
func intOrStringToAny(v *intstr.IntOrString) any {
	if v == nil {
		return nil
	}
	if v.Type == intstr.Int {
		return int64(v.IntVal)
	}
	return v.StrVal
}

type mqlK8sPoddisruptionbudgetInternal struct {
	lock sync.Mutex
	obj  *policyv1.PodDisruptionBudget
}

func (k *mqlK8s) podDisruptionBudgets() ([]any, error) {
	return k8sResourceToMql(k.MqlRuntime, gvkString(policyv1.SchemeGroupVersion.WithKind("PodDisruptionBudget")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		ts := obj.GetCreationTimestamp()

		pdb, err := policyV1DisruptionBudget(resource)
		if err != nil {
			return nil, err
		}

		minAvailable := intOrStringToAny(pdb.Spec.MinAvailable)
		maxUnavailable := intOrStringToAny(pdb.Spec.MaxUnavailable)
		selector, err := convert.JsonToDict(pdb.Spec.Selector)
		if err != nil {
			return nil, err
		}
		// The API server does not default this field. nil means "IfHealthyBudget
		// applies by default", which is a different statement from the object
		// setting the empty string, and "" is not one of the enum's values.
		unhealthyPolicy := stringPtrFromTypedPtr(pdb.Spec.UnhealthyPodEvictionPolicy)
		conditions, err := convert.JsonToDictSlice(pdb.Status.Conditions)
		if err != nil {
			return nil, err
		}

		r, err := CreateResource(k.MqlRuntime, "k8s.poddisruptionbudget", map[string]*llx.RawData{
			"id":                         llx.StringData(objIdFromK8sObj(obj, objT)),
			"uid":                        llx.StringData(string(obj.GetUID())),
			"resourceVersion":            llx.StringData(obj.GetResourceVersion()),
			"name":                       llx.StringData(obj.GetName()),
			"namespace":                  llx.StringData(obj.GetNamespace()),
			"kind":                       llx.StringData(objT.GetKind()),
			"created":                    creationTimestampData(ts),
			"minAvailable":               llx.DictData(minAvailable),
			"maxUnavailable":             llx.DictData(maxUnavailable),
			"selector":                   llx.DictData(selector),
			"unhealthyPodEvictionPolicy": llx.StringDataPtr(unhealthyPolicy),
			"currentHealthy":             llx.IntData(int64(pdb.Status.CurrentHealthy)),
			"desiredHealthy":             llx.IntData(int64(pdb.Status.DesiredHealthy)),
			"expectedPods":               llx.IntData(int64(pdb.Status.ExpectedPods)),
			"disruptionsAllowed":         llx.IntData(int64(pdb.Status.DisruptionsAllowed)),
			"observedGeneration":         llx.IntData(pdb.Status.ObservedGeneration),
			"conditions":                 llx.ArrayData(conditions, types.Dict),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sPoddisruptionbudget).obj = pdb
		return r, nil
	})
}

func (k *mqlK8sPoddisruptionbudget) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sPoddisruptionbudget) manifest() (map[string]any, error) {
	return convert.JsonToDict(k.obj)
}

func (k *mqlK8sPoddisruptionbudget) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sPoddisruptionbudget) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func initK8sPoddisruptionbudget(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initNamespacedResource[*mqlK8sPoddisruptionbudget](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetPodDisruptionBudgets() })
}

func (k *mqlK8sPoddisruptionbudget) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sPoddisruptionbudget) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

// disruptionBudgetsSelecting returns the PodDisruptionBudgets in namespace
// whose selector matches podLabels. Budgets are indexed by namespace once per
// scan, so only the namespace's budgets are matched.
func disruptionBudgetsSelecting(runtime *plugin.Runtime, namespace string, podLabels map[string]string) ([]any, error) {
	root, err := k8sRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(root, "poddisruptionbudgets by namespace", func() (map[string][]any, error) {
		pdbs := root.GetPodDisruptionBudgets()
		if pdbs.Error != nil {
			return nil, pdbs.Error
		}
		return groupBy(pdbs.Data, func(p *mqlK8sPoddisruptionbudget) []string {
			if p.obj == nil {
				return nil
			}
			return []string{p.obj.Namespace}
		}), nil
	})
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, item := range idx[namespace] {
		if pdbSelects(item.(*mqlK8sPoddisruptionbudget).obj, podLabels) {
			out = append(out, item)
		}
	}
	return out, nil
}

// pdbSelects reports whether a PodDisruptionBudget's selector matches a pod's
// labels. In policy/v1 a missing selector selects no pods and an empty one
// selects every pod in the namespace.
func pdbSelects(pdb *policyv1.PodDisruptionBudget, podLabels map[string]string) bool {
	if pdb == nil || pdb.Spec.Selector == nil {
		return false
	}
	sel, err := metav1.LabelSelectorAsSelector(pdb.Spec.Selector)
	if err != nil {
		return false
	}
	return sel.Matches(labels.Set(podLabels))
}

// pods returns the pods in the budget's namespace that its selector selects.
// Pods are grouped by namespace once per scan, so only the namespace's pods
// are matched.
func (k *mqlK8sPoddisruptionbudget) pods() ([]any, error) {
	if k.obj == nil || k.obj.Spec.Selector == nil {
		return []any{}, nil
	}
	nsPods, err := podsInNamespace(k.MqlRuntime, k.obj.Namespace)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, item := range nsPods {
		pod, err := item.(*mqlK8sPod).getPod()
		if err != nil {
			continue
		}
		if pdbSelects(k.obj, pod.Labels) {
			out = append(out, item)
		}
	}
	return out, nil
}

func (k *mqlK8sPod) podDisruptionBudgets() ([]any, error) {
	p, err := k.getPod()
	if err != nil {
		return nil, err
	}
	return disruptionBudgetsSelecting(k.MqlRuntime, p.Namespace, p.Labels)
}

func (k *mqlK8sDaemonset) podDisruptionBudgets() ([]any, error) {
	w, err := k.getDaemonSet()
	if err != nil {
		return nil, err
	}
	return disruptionBudgetsSelecting(k.MqlRuntime, w.Namespace, w.Spec.Template.Labels)
}

func (k *mqlK8sJob) podDisruptionBudgets() ([]any, error) {
	w, err := k.getJob()
	if err != nil {
		return nil, err
	}
	return disruptionBudgetsSelecting(k.MqlRuntime, w.Namespace, w.Spec.Template.Labels)
}

func (k *mqlK8sReplicationcontroller) podDisruptionBudgets() ([]any, error) {
	if k.obj == nil || k.obj.Spec.Template == nil {
		return []any{}, nil
	}
	return disruptionBudgetsSelecting(k.MqlRuntime, k.obj.Namespace, k.obj.Spec.Template.Labels)
}

// pdbV1beta1Label is the label key of the marker expression the API server
// uses to keep a budget's meaning when it converts between policy/v1beta1 and
// policy/v1 (Kubernetes PDBV1beta1Label).
const pdbV1beta1Label = "pdb.kubernetes.io/deprecated-v1beta1-empty-selector-match"

// policyV1DisruptionBudget returns a budget as a policy/v1 object, converting
// a policy/v1beta1 budget the way the API server does.
func policyV1DisruptionBudget(resource runtime.Object) (*policyv1.PodDisruptionBudget, error) {
	switch x := resource.(type) {
	case *policyv1.PodDisruptionBudget:
		return x, nil
	case *policyv1beta1.PodDisruptionBudget:
		out := &policyv1.PodDisruptionBudget{
			TypeMeta:   x.TypeMeta,
			ObjectMeta: x.ObjectMeta,
			Spec: policyv1.PodDisruptionBudgetSpec{
				MinAvailable:   x.Spec.MinAvailable,
				MaxUnavailable: x.Spec.MaxUnavailable,
				Selector:       x.Spec.Selector,
			},
			Status: policyv1.PodDisruptionBudgetStatus{
				ObservedGeneration: x.Status.ObservedGeneration,
				DisruptedPods:      x.Status.DisruptedPods,
				DisruptionsAllowed: x.Status.DisruptionsAllowed,
				CurrentHealthy:     x.Status.CurrentHealthy,
				DesiredHealthy:     x.Status.DesiredHealthy,
				ExpectedPods:       x.Status.ExpectedPods,
				Conditions:         x.Status.Conditions,
			},
		}
		if x.Spec.UnhealthyPodEvictionPolicy != nil {
			p := policyv1.UnhealthyPodEvictionPolicyType(*x.Spec.UnhealthyPodEvictionPolicy)
			out.Spec.UnhealthyPodEvictionPolicy = &p
		}
		out.Spec.Selector = v1beta1SelectorToV1(x.Spec.Selector)
		return out, nil
	default:
		return nil, errors.New("not a k8s poddisruptionbudget")
	}
}

// v1beta1SelectorToV1 converts a policy/v1beta1 budget selector to the
// policy/v1 selector the API server serves for it. An empty v1beta1 selector
// selects no pods, where an empty v1 selector selects every pod in the
// namespace, so it becomes an expression no pod satisfies. The v1beta1
// match-all marker becomes an empty selector, and the marker is dropped from
// any other selector.
func v1beta1SelectorToV1(sel *metav1.LabelSelector) *metav1.LabelSelector {
	if sel == nil {
		return nil
	}
	if len(sel.MatchLabels) == 0 && len(sel.MatchExpressions) == 0 {
		return &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
			{Key: pdbV1beta1Label, Operator: metav1.LabelSelectorOpExists},
		}}
	}
	if len(sel.MatchLabels) == 0 && len(sel.MatchExpressions) == 1 &&
		sel.MatchExpressions[0].Key == pdbV1beta1Label &&
		sel.MatchExpressions[0].Operator == metav1.LabelSelectorOpDoesNotExist &&
		len(sel.MatchExpressions[0].Values) == 0 {
		return &metav1.LabelSelector{}
	}
	out := &metav1.LabelSelector{MatchLabels: sel.MatchLabels}
	for _, e := range sel.MatchExpressions {
		if e.Key != pdbV1beta1Label {
			out.MatchExpressions = append(out.MatchExpressions, e)
		}
	}
	return out
}
