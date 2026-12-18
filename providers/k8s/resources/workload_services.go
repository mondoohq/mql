// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// servicesSelecting returns the Services in namespace whose selector matches
// podLabels, in the cluster's service order. Services are indexed by namespace
// once per scan. Selectorless and ExternalName Services select nothing (see
// serviceSelectsPods), and empty podLabels match no Service.
func servicesSelecting(runtime *plugin.Runtime, namespace string, podLabels map[string]string) ([]any, error) {
	out := []any{}
	if len(podLabels) == 0 {
		return out, nil
	}
	root, err := k8sRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(root, "services by namespace", func() (map[string][]any, error) {
		svcs := root.GetServices()
		if svcs.Error != nil {
			return nil, svcs.Error
		}
		return groupBy(svcs.Data, func(s *mqlK8sService) []string {
			svc, err := s.getService()
			if err != nil {
				return nil
			}
			return []string{svc.Namespace}
		}), nil
	})
	if err != nil {
		return nil, err
	}
	set := labels.Set(podLabels)
	for _, item := range idx[namespace] {
		svc, err := item.(*mqlK8sService).getService()
		if err != nil {
			return nil, err
		}
		if serviceSelectsLabels(svc, set) {
			out = append(out, item)
		}
	}
	return out, nil
}

// serviceSelectsLabels reports whether the Service's selector picks a pod
// carrying podLabels.
func serviceSelectsLabels(svc *corev1.Service, podLabels labels.Set) bool {
	if !serviceSelectsPods(svc) {
		return false
	}
	return labels.SelectorFromSet(svc.Spec.Selector).Matches(podLabels)
}

func (k *mqlK8sDeployment) services() ([]any, error) {
	w, err := k.getDeployment()
	if err != nil {
		return nil, err
	}
	return servicesSelecting(k.MqlRuntime, w.Namespace, w.Spec.Template.Labels)
}

func (k *mqlK8sDaemonset) services() ([]any, error) {
	w, err := k.getDaemonSet()
	if err != nil {
		return nil, err
	}
	return servicesSelecting(k.MqlRuntime, w.Namespace, w.Spec.Template.Labels)
}

func (k *mqlK8sStatefulset) services() ([]any, error) {
	w, err := k.getStatefulSet()
	if err != nil {
		return nil, err
	}
	return servicesSelecting(k.MqlRuntime, w.Namespace, w.Spec.Template.Labels)
}

func (k *mqlK8sReplicaset) services() ([]any, error) {
	w, err := k.getReplicaSet()
	if err != nil {
		return nil, err
	}
	return servicesSelecting(k.MqlRuntime, w.Namespace, w.Spec.Template.Labels)
}

func (k *mqlK8sReplicationcontroller) services() ([]any, error) {
	if k.obj == nil || k.obj.Spec.Template == nil {
		return []any{}, nil
	}
	return servicesSelecting(k.MqlRuntime, k.obj.Namespace, k.obj.Spec.Template.Labels)
}

func (k *mqlK8sJob) services() ([]any, error) {
	w, err := k.getJob()
	if err != nil {
		return nil, err
	}
	return servicesSelecting(k.MqlRuntime, w.Namespace, w.Spec.Template.Labels)
}

func (k *mqlK8sCronjob) services() ([]any, error) {
	w, err := k.getCronJob()
	if err != nil {
		return nil, err
	}
	return servicesSelecting(k.MqlRuntime, w.Namespace, w.Spec.JobTemplate.Spec.Template.Labels)
}

// governingService resolves spec.serviceName to the Service of that name in
// the StatefulSet's namespace. Null when the name is empty or no such Service
// exists.
func (k *mqlK8sStatefulset) governingService() (*mqlK8sService, error) {
	w, err := k.getStatefulSet()
	if err != nil {
		return nil, err
	}
	if w.Spec.ServiceName == "" {
		k.GoverningService.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	found, err := resolveByKeys(k.MqlRuntime, "services by name", func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetServices() }, []string{w.Namespace + "/" + w.Spec.ServiceName})
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		k.GoverningService.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return found[0].(*mqlK8sService), nil
}
