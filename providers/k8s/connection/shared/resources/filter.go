// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"

	"github.com/rs/zerolog/log"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

// typedGroups is the scheme manifests are decoded with: the API groups whose
// objects become typed objects instead of unstructured ones.
var typedGroups = sync.OnceValue(ClientSchema)

func FilterResource(resType *ApiResource, resourceObjects []runtime.Object, name string, namespace string) ([]runtime.Object, error) {
	// A namespace only selects among namespaced kinds. Cluster-scoped objects
	// (Nodes, ClusterRoles, PersistentVolumes, ...) carry an empty
	// metadata.namespace, so matching them against a requested namespace would
	// discard every one of them and report the kind as empty rather than
	// out of scope.
	if !resType.Resource.Namespaced {
		namespace = ""
	}

	// filter root resources
	roots := filterResource(resourceObjects, resType.Resource.Kind, resType.GroupVersion.Group, name, namespace)
	return roots, nil
}

func filterResource(resources []runtime.Object, kind string, group string, name string, namespace string) []runtime.Object {
	filtered := []runtime.Object{}

	for i := range resources {
		res := resources[i]

		// A custom resource of another API group can share the kind's name
		// (Istio's networking.istio.io Gateway beside the Gateway API Gateway).
		// It is not an object of this type, and returning it would make the
		// conversion of the whole list fail. A typed object of another group is
		// skipped too when the requested group is a custom one: the typed
		// Gateway API Gateway is not an Istio Gateway. Between built-in groups a
		// kind keeps its typed objects, since a Deployment of extensions/v1beta1
		// is still a Deployment.
		if objGroup := res.GetObjectKind().GroupVersionKind().Group; objGroup != group {
			if _, ok := res.(*unstructured.Unstructured); ok || !typedGroups().IsGroupRegistered(group) {
				continue
			}
		}

		if res.GetObjectKind().GroupVersionKind().Kind == kind {
			if len(name) > 0 || len(namespace) > 0 {
				o, err := meta.Accessor(res)
				if err != nil {
					log.Error().Err(err).Msgf("could not filter resource")
					continue
				}
				if len(namespace) > 0 && o.GetNamespace() != namespace {
					continue
				}
				if len(name) > 0 && o.GetName() != name {
					continue
				}
				filtered = append(filtered, res)
			} else if len(name) == 0 {
				filtered = append(filtered, res)
			}
		}
	}
	return filtered
}
