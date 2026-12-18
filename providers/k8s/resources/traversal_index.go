// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// k8sRoot returns the scan's k8s resource, which holds the cluster-wide lists.
func k8sRoot(runtime *plugin.Runtime) (*mqlK8s, error) {
	o, err := CreateResource(runtime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return o.(*mqlK8s), nil
}

// cachedIndex returns the index stored under key, building it on first use.
// Traversals between kinds read these indexes instead of scanning a list once
// per object, so each costs one pass over the already-fetched list per scan.
// A failed build is not stored; the list it read keeps its own error.
func cachedIndex[T any](k *mqlK8s, key string, build func() (T, error)) (T, error) {
	if v, ok := k.indexes.Load(key); ok {
		return v.(T), nil
	}
	idx, err := build()
	if err != nil {
		var zero T
		return zero, err
	}
	v, _ := k.indexes.LoadOrStore(key, idx)
	return v.(T), nil
}

// groupBy maps every key keysOf returns for an item to the items that carry
// it, in list order. Items that are not a T are skipped, and an item that
// returns the same key twice is listed under it once.
func groupBy[T any](items []any, keysOf func(T) []string) map[string][]any {
	out := map[string][]any{}
	for _, item := range items {
		typed, ok := item.(T)
		if !ok {
			continue
		}
		keys := keysOf(typed)
		for i, key := range keys {
			if slices.Contains(keys[:i], key) {
				continue
			}
			out[key] = append(out[key], item)
		}
	}
	return out
}

// indexLookup returns a copy of the items stored under key, or an empty list.
func indexLookup(idx map[string][]any, key string) []any {
	return append([]any{}, idx[key]...)
}

// podsByNamespacedName indexes the cluster's pods by namespacedNameKey.
func podsByNamespacedName(root *mqlK8s) (map[string][]any, error) {
	return cachedIndex(root, "pods by name", func() (map[string][]any, error) {
		pods := root.GetPods()
		if pods.Error != nil {
			return nil, pods.Error
		}
		return groupBy(pods.Data, func(p *mqlK8sPod) []string {
			return []string{namespacedNameKey(p.Namespace.Data, p.Name.Data)}
		}), nil
	})
}
