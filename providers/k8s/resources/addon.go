// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sort"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
	corev1 "k8s.io/api/core/v1"
)

// addonGroup collects the workloads of one add-on in one namespace.
type addonGroup struct {
	product      string
	category     string
	namespace    string
	deployments  []any
	daemonsets   []any
	statefulsets []any
	// versionRank is the addonSignatures index that set version; lower wins
	versionRank int
	version     string
}

type addonGroups map[string]*addonGroup

// addWorkload records a workload under every add-on one of its regular
// containers belongs to. A workload is listed once per add-on, however many
// of its containers match.
func (g addonGroups) addWorkload(namespace string, spec *corev1.PodSpec, add func(*addonGroup)) {
	if spec == nil {
		return
	}
	seen := map[string]struct{}{}
	for _, c := range spec.Containers {
		m, ok := matchAddonImage(c.Image)
		if !ok {
			continue
		}
		sig := addonSignatures[m.signature]
		key := namespace + "/" + sig.product
		grp, ok := g[key]
		if !ok {
			grp = &addonGroup{
				product:     sig.product,
				category:    sig.category,
				namespace:   namespace,
				versionRank: len(addonSignatures),
			}
			g[key] = grp
		}
		if sig.primary && m.version != "" && m.signature < grp.versionRank {
			grp.versionRank = m.signature
			grp.version = m.version
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		add(grp)
	}
}

func (k *mqlK8s) addons() ([]any, error) {
	groups := addonGroups{}

	deployments := k.GetDeployments()
	if deployments.Error != nil {
		return nil, deployments.Error
	}
	for _, r := range deployments.Data {
		d := r.(*mqlK8sDeployment)
		obj, err := d.getDeployment()
		if err != nil {
			return nil, err
		}
		groups.addWorkload(d.Namespace.Data, &obj.Spec.Template.Spec, func(g *addonGroup) {
			g.deployments = append(g.deployments, d)
		})
	}

	daemonsets := k.GetDaemonsets()
	if daemonsets.Error != nil {
		return nil, daemonsets.Error
	}
	for _, r := range daemonsets.Data {
		d := r.(*mqlK8sDaemonset)
		obj, err := d.getDaemonSet()
		if err != nil {
			return nil, err
		}
		groups.addWorkload(d.Namespace.Data, &obj.Spec.Template.Spec, func(g *addonGroup) {
			g.daemonsets = append(g.daemonsets, d)
		})
	}

	statefulsets := k.GetStatefulsets()
	if statefulsets.Error != nil {
		return nil, statefulsets.Error
	}
	for _, r := range statefulsets.Data {
		s := r.(*mqlK8sStatefulset)
		obj, err := s.getStatefulSet()
		if err != nil {
			return nil, err
		}
		groups.addWorkload(s.Namespace.Data, &obj.Spec.Template.Spec, func(g *addonGroup) {
			g.statefulsets = append(g.statefulsets, s)
		})
	}

	keys := make([]string, 0, len(groups))
	for key := range groups {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	out := make([]any, 0, len(keys))
	for _, key := range keys {
		g := groups[key]
		version := llx.NilData
		if g.version != "" {
			version = llx.StringData(g.version)
		}
		r, err := CreateResource(k.MqlRuntime, "k8s.addon", map[string]*llx.RawData{
			"__id":         llx.StringData(key),
			"name":         llx.StringData(g.product),
			"category":     llx.StringData(g.category),
			"version":      version,
			"namespace":    llx.StringData(g.namespace),
			"deployments":  llx.ArrayData(nonNilSlice(g.deployments), types.Resource("k8s.deployment")),
			"daemonsets":   llx.ArrayData(nonNilSlice(g.daemonsets), types.Resource("k8s.daemonset")),
			"statefulsets": llx.ArrayData(nonNilSlice(g.statefulsets), types.Resource("k8s.statefulset")),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func nonNilSlice(s []any) []any {
	if s == nil {
		return []any{}
	}
	return s
}
