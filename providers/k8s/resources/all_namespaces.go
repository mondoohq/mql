// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
)

// allNamespacesRootID is the __id of the k8s root whose lists cross the
// connection's namespace scope. The root every query starts from has an
// empty __id, so the two never share a cache entry.
const allNamespacesRootID = "all-namespaces"

// k8sAllNamespacesRoot returns a k8s root whose lists of Gateways,
// ListenerSets, Gateway API routes, ReferenceGrants, Services and pods cover
// every namespace, for relationships that cross namespaces. A shared Gateway
// takes routes from other namespaces and sends traffic to Services there, so
// on an asset scoped to the Gateway's namespace the scoped lists leave out
// its routes and backends. Lists of other kinds stay in the connection's
// namespace scope. When the connection is not scoped, this is the root every
// query starts from.
func k8sAllNamespacesRoot(runtime *plugin.Runtime) (*mqlK8s, error) {
	root, err := k8sRoot(runtime)
	if err != nil {
		return nil, err
	}
	kt, err := k8sProvider(runtime.Connection)
	if err != nil {
		return nil, err
	}
	if lister, ok := kt.(shared.AllNamespacesLister); !ok || !lister.NamespaceScoped() {
		return root, nil
	}
	o, err := CreateResource(runtime, "k8s", map[string]*llx.RawData{
		"__id": llx.StringData(allNamespacesRootID),
	})
	if err != nil {
		return nil, err
	}
	all := o.(*mqlK8s)
	all.allNamespaces.Store(true)
	return all, nil
}

// listKind lists the objects of a kind for this root: in every namespace for
// the root k8sAllNamespacesRoot returns, otherwise in the connection's
// namespace scope.
func (k *mqlK8s) listKind(kt shared.Connection, kind string) (*shared.ResourceResult, error) {
	if k.allNamespaces.Load() {
		if lister, ok := kt.(shared.AllNamespacesLister); ok {
			return allNamespacesResources(kt, lister, kind)
		}
	}
	return scopedResources(kt, kind)
}

func (k *mqlK8s) resourcesToMql(kind string, fn resourceConvertFn) ([]any, error) {
	return listedResourcesToMql(k.MqlRuntime, kind, k.listKind, fn)
}

func (k *mqlK8s) optionalResourcesToMql(kind string, fn resourceConvertFn) ([]any, error) {
	resources, err := k.resourcesToMql(kind, fn)
	return optionalResources(kind, resources, err)
}

// allNamespacesResources lists a kind in every namespace, keeping the objects
// of the connection's namespace scope when the wider list is refused.
// Namespace-scoped RBAC refuses a list across namespaces: with structured
// errors on that is an error, and the scoped list is used instead; without,
// the connection returns an empty list, so the scoped objects are merged in.
func allNamespacesResources(kt shared.Connection, lister shared.AllNamespacesLister, kind string) (*shared.ResourceResult, error) {
	all, err := lister.AllNamespacesResources(kind)
	if err != nil {
		if isListRefusal(err) {
			log.Debug().Err(err).Str("kind", kind).Msg("no permission to list this kind across namespaces, using the namespace scope")
			return scopedResources(kt, kind)
		}
		return nil, err
	}
	scoped, err := scopedResources(kt, kind)
	if err != nil {
		return nil, err
	}
	merged := *all
	merged.Resources = mergeObjects(all.Resources, scoped.Resources)
	return &merged, nil
}

// mergeObjects returns the objects of a followed by those of b that are not
// in a, by namespace and name. Both lists hold objects of one kind.
func mergeObjects(a, b []runtime.Object) []runtime.Object {
	key := func(o runtime.Object) (string, bool) {
		m, err := meta.Accessor(o)
		if err != nil {
			return "", false
		}
		return m.GetNamespace() + "/" + m.GetName(), true
	}
	seen := make(map[string]struct{}, len(a))
	for _, o := range a {
		if k, ok := key(o); ok {
			seen[k] = struct{}{}
		}
	}
	out := append([]runtime.Object{}, a...)
	for _, o := range b {
		k, ok := key(o)
		if !ok {
			continue
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, o)
	}
	return out
}
