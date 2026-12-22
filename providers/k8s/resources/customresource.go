// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

type mqlK8sCustomresourceInternal struct {
	lock sync.Mutex
	obj  metav1.Object
}

func (k *mqlK8s) customresources() ([]any, error) {
	kt, err := k8sProvider(k.MqlRuntime.Connection)
	if err != nil {
		return nil, err
	}

	result, err := kt.Resources("CustomResourceDefinition", "", "")
	if err != nil {
		return nil, err
	}
	// The cluster's base platform id is the same for every asset of one
	// cluster scan and differs between clusters.
	cluster, _ := kt.BasePlatformId()

	resp := []any{}
	for i := range result.Resources {
		resource := result.Resources[i]

		// resource.
		crd, err := meta.Accessor(resource)
		if err != nil {
			log.Error().Err(err).Msg("could not access object attributes")
			return nil, err
		}

		mqlResources, err := k8sResourceToMql(k.MqlRuntime, crd.GetName(), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
			ts := obj.GetCreationTimestamp()

			r, err := CreateResource(k.MqlRuntime, "k8s.customresource", map[string]*llx.RawData{
				"__id":            llx.StringData(customResourceCacheID(obj, objT) + manifestIDSuffix(k.MqlRuntime, obj)),
				"id":              llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
				"uid":             llx.StringData(string(obj.GetUID())),
				"resourceVersion": llx.StringData(obj.GetResourceVersion()),
				"name":            llx.StringData(obj.GetName()),
				"namespace":       llx.StringData(obj.GetNamespace()),
				"kind":            llx.StringData(objT.GetKind()),
				"created":         creationTimestampData(ts),
			})
			if err != nil {
				log.Error().Err(err).Msg("couldn't create resource")
				return nil, err
			}
			r.(*mqlK8sCustomresource).obj = obj
			return r, nil
		})
		if err != nil {
			if err = skipCustomResourceListError(cluster, crd.GetName(), err); err != nil {
				return nil, err
			}
			continue
		}
		resp = append(resp, mqlResources...)
	}
	return resp, nil
}

// refusedCRDsLogged holds the cluster and CRD pairs whose refused list was
// already logged at warn. Every asset of a cluster scan lists the custom
// resources again, so without it one refused CRD logs once per asset. It is
// keyed by cluster so that a process scanning several clusters warns for each.
var refusedCRDsLogged sync.Map

// skipCustomResourceListError decides whether one CRD's failed list may be
// left out of customresources. A refused list is a partial result (ADR 046
// §8): it is logged at warn once per cluster and CRD and the other CRDs' objects are
// kept. A CRD whose kind the API server does not serve (not yet established,
// or deleted since the CRDs were listed) has no objects. Any other error is
// returned, since dropping that CRD's objects would read as the complete list.
func skipCustomResourceListError(cluster, crd string, err error) error {
	if isListRefusal(err) {
		if _, logged := refusedCRDsLogged.LoadOrStore(cluster+"\x00"+crd, struct{}{}); !logged {
			log.Warn().Err(err).Str("crd", crd).Msg("no permission to list this custom resource, continuing without it")
		} else {
			log.Debug().Err(err).Str("crd", crd).Msg("no permission to list this custom resource, continuing without it")
		}
		return nil
	}
	if optionalResourceNotFound(err) {
		log.Debug().Err(err).Str("crd", crd).Msg("custom resource kind is not served, skipping it")
		return nil
	}
	return err
}

// customResourceCacheID keys a custom resource by its API group as well as
// kind, namespace and name. Kinds are only unique within a group: Istio's
// networking.istio.io Gateway and the Gateway API's Gateway share the kind, so
// a key without the group merges two different objects into one.
func customResourceCacheID(obj metav1.Object, objT metav1.Type) string {
	kind := objT.GetKind()
	if gv, err := schema.ParseGroupVersion(objT.GetAPIVersion()); err == nil && gv.Group != "" {
		kind += "." + gv.Group
	}
	return objIdFromFields(kind, obj.GetNamespace(), obj.GetName())
}

func (k *mqlK8sCustomresource) manifest() (map[string]any, error) {
	manifest, err := convert.JsonToDict(k.obj)
	if err != nil {
		return nil, err
	}
	return manifest, nil
}

func (k *mqlK8sCustomresource) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sCustomresource) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sCustomresource) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sCustomresource) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sCustomresource) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}
