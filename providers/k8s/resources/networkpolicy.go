// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
)

type mqlK8sNetworkpolicyInternal struct {
	lock sync.Mutex
	obj  *networkingv1.NetworkPolicy
}

func (k *mqlK8s) networkPolicies() ([]any, error) {
	return k8sResourceToMql(k.MqlRuntime, gvkString(networkingv1.SchemeGroupVersion.WithKind("networkpolicies")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		ts := obj.GetCreationTimestamp()

		networkPolicy, ok := resource.(*networkingv1.NetworkPolicy)
		if !ok {
			return nil, errors.New("not a k8s networkpolicy")
		}

		r, err := CreateResource(k.MqlRuntime, "k8s.networkpolicy", map[string]*llx.RawData{
			"id":              llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
			"uid":             llx.StringData(string(obj.GetUID())),
			"resourceVersion": llx.StringData(obj.GetResourceVersion()),
			"name":            llx.StringData(obj.GetName()),
			"namespace":       llx.StringData(obj.GetNamespace()),
			"kind":            llx.StringData(objT.GetKind()),
			"created":         creationTimestampData(ts),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sNetworkpolicy).obj = networkPolicy
		return r, nil
	})
}

func (k *mqlK8sNetworkpolicy) manifest() (map[string]any, error) {
	manifest, err := convert.JsonToDict(k.obj)
	if err != nil {
		return nil, err
	}
	return manifest, nil
}

func (k *mqlK8sNetworkpolicy) spec() (map[string]any, error) {
	dict, err := convert.JsonToDict(k.obj.Spec)
	if err != nil {
		return nil, err
	}
	return dict, nil
}

func (k *mqlK8sNetworkpolicy) id() (string, error) {
	return k.Id.Data, nil
}

func initK8sNetworkpolicy(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initNamespacedResource[*mqlK8sNetworkpolicy](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetNetworkPolicies() })
}

func (k *mqlK8sNetworkpolicy) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sNetworkpolicy) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sNetworkpolicy) podSelector() (map[string]any, error) {
	return convert.JsonToDict(k.obj.Spec.PodSelector)
}

func (k *mqlK8sNetworkpolicy) policyTypes() ([]any, error) {
	out := make([]any, len(k.obj.Spec.PolicyTypes))
	for i, pt := range k.obj.Spec.PolicyTypes {
		out[i] = string(pt)
	}
	return out, nil
}

func (k *mqlK8sNetworkpolicy) ingress() ([]any, error) {
	return convert.JsonToDictSlice(k.obj.Spec.Ingress)
}

func (k *mqlK8sNetworkpolicy) egress() ([]any, error) {
	return convert.JsonToDictSlice(k.obj.Spec.Egress)
}

func (k *mqlK8sNetworkpolicy) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sNetworkpolicy) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

// pods returns the pods in the policy's namespace that its podSelector
// selects. Pods are grouped by namespace once per scan, so only the
// namespace's pods are matched.
func (k *mqlK8sNetworkpolicy) pods() ([]any, error) {
	if k.obj == nil {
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
		if networkPolicySelects(k.obj, pod.Labels) {
			out = append(out, item)
		}
	}
	return out, nil
}

// podsInNamespace returns the pods in namespace. Pods are grouped by
// namespace once per scan.
func podsInNamespace(runtime *plugin.Runtime, namespace string) ([]any, error) {
	root, err := k8sRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(root, "pods by namespace", func() (map[string][]any, error) {
		pods := root.GetPods()
		if pods.Error != nil {
			return nil, pods.Error
		}
		return groupBy(pods.Data, func(p *mqlK8sPod) []string {
			return []string{p.Namespace.Data}
		}), nil
	})
	if err != nil {
		return nil, err
	}
	return idx[namespace], nil
}

// networkPolicySelects reports whether the policy's podSelector matches a
// pod's labels. An empty podSelector selects every pod in the namespace; an
// invalid one selects none.
func networkPolicySelects(np *networkingv1.NetworkPolicy, podLabels map[string]string) bool {
	if np == nil {
		return false
	}
	sel, err := metav1.LabelSelectorAsSelector(&np.Spec.PodSelector)
	if err != nil {
		return false
	}
	return sel.Matches(labels.Set(podLabels))
}

// networkPolicies returns the NetworkPolicies whose podSelector selects the
// pod. The reverse index is built once per scan from the policy and pod lists.
func (k *mqlK8sPod) networkPolicies() ([]any, error) {
	root, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(root, "network policies by pod", func() (map[string][]any, error) {
		policies := root.GetNetworkPolicies()
		if policies.Error != nil {
			return nil, policies.Error
		}
		pods := root.GetPods()
		if pods.Error != nil {
			return nil, pods.Error
		}
		return networkPoliciesByPod(policies.Data, pods.Data), nil
	})
	if err != nil {
		return nil, err
	}
	return indexLookup(idx, namespacedNameKey(k.Namespace.Data, k.Name.Data)+idSuffix(k.MqlID())), nil
}

// networkPoliciesByPod maps the namespacedNameKey of each pod, with the pod's
// idSuffix, to the policies, in
// list order, whose podSelector selects it. A policy is matched only against
// the pods of its own namespace.
func networkPoliciesByPod(policies, pods []any) map[string][]any {
	podsByNamespace := groupBy(pods, func(p *mqlK8sPod) []string {
		return []string{p.Namespace.Data}
	})
	out := map[string][]any{}
	for _, item := range policies {
		np, ok := item.(*mqlK8sNetworkpolicy)
		if !ok || np.obj == nil {
			continue
		}
		sel, err := metav1.LabelSelectorAsSelector(&np.obj.Spec.PodSelector)
		if err != nil {
			continue
		}
		for _, p := range podsByNamespace[np.obj.Namespace] {
			podResource := p.(*mqlK8sPod)
			pod, err := podResource.getPod()
			if err != nil {
				continue
			}
			if sel.Matches(labels.Set(pod.Labels)) {
				key := namespacedNameKey(podResource.Namespace.Data, podResource.Name.Data) + idSuffix(podResource.MqlID())
				out[key] = append(out[key], item)
			}
		}
	}
	return out
}
