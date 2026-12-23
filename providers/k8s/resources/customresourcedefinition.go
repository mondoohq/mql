// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
)

type mqlK8sCustomresourcedefinitionInternal struct {
	obj *apiextensionsv1.CustomResourceDefinition
}

// decodeCRD returns the typed CustomResourceDefinition. The API connection
// and manifest files deliver CRDs unstructured, because apiextensions is not
// in the client scheme; the manifest parser's own placeholders are typed.
func decodeCRD(resource runtime.Object) (*apiextensionsv1.CustomResourceDefinition, error) {
	switch x := resource.(type) {
	case *apiextensionsv1.CustomResourceDefinition:
		return x, nil
	case *unstructured.Unstructured:
		crd := &apiextensionsv1.CustomResourceDefinition{}
		if err := runtime.DefaultUnstructuredConverter.FromUnstructured(x.Object, crd); err != nil {
			return nil, err
		}
		return crd, nil
	default:
		return nil, errors.New("not a k8s customresourcedefinition")
	}
}

func (k *mqlK8s) customResourceDefinitions() ([]any, error) {
	list, err := k8sResourceToMql(k.MqlRuntime, gvkString(apiextensionsv1.SchemeGroupVersion.WithKind("CustomResourceDefinition")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		crd, err := decodeCRD(resource)
		if err != nil {
			return nil, err
		}
		// A manifest scan adds a placeholder definition, carrying only a name,
		// for every custom kind the manifest uses without defining it, so the
		// custom objects can be listed. The API server requires names.kind, so
		// a definition without it is such a placeholder, not one that exists.
		if crd.Spec.Names.Kind == "" {
			return nil, nil
		}

		names, err := convert.JsonToDict(crd.Spec.Names)
		if err != nil {
			return nil, err
		}
		conditions, err := convert.JsonToDictSlice(crd.Status.Conditions)
		if err != nil {
			return nil, err
		}

		strategy := ""
		url := ""
		servicePath := ""
		var servicePort int64
		reviewVersions := []any{}
		if conv := crd.Spec.Conversion; conv != nil {
			strategy = string(conv.Strategy)
			if wh := conv.Webhook; wh != nil {
				reviewVersions = convert.SliceAnyToInterface(wh.ConversionReviewVersions)
				if cc := wh.ClientConfig; cc != nil {
					if cc.URL != nil {
						url = *cc.URL
					}
					if svc := cc.Service; svc != nil {
						if svc.Path != nil {
							servicePath = *svc.Path
						}
						servicePort = 443
						if svc.Port != nil {
							servicePort = int64(*svc.Port)
						}
					}
				}
			}
		}

		ts := obj.GetCreationTimestamp()
		r, err := CreateResource(k.MqlRuntime, "k8s.customresourcedefinition", map[string]*llx.RawData{
			"id":                           llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
			"uid":                          llx.StringData(string(obj.GetUID())),
			"resourceVersion":              llx.StringData(obj.GetResourceVersion()),
			"name":                         llx.StringData(obj.GetName()),
			"kind":                         llx.StringData(objT.GetKind()),
			"created":                      creationTimestampData(ts),
			"group":                        llx.StringData(crd.Spec.Group),
			"names":                        llx.DictData(names),
			"scope":                        llx.StringData(string(crd.Spec.Scope)),
			"storedVersions":               llx.ArrayData(convert.SliceAnyToInterface(crd.Status.StoredVersions), types.String),
			"conversionStrategy":           llx.StringData(strategy),
			"conversionWebhookUrl":         llx.StringData(url),
			"conversionWebhookServicePath": llx.StringData(servicePath),
			"conversionWebhookServicePort": llx.IntData(servicePort),
			"conversionReviewVersions":     llx.ArrayData(reviewVersions, types.String),
			"preserveUnknownFields":        llx.BoolData(crd.Spec.PreserveUnknownFields),
			"conditions":                   llx.ArrayData(conditions, types.Dict),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sCustomresourcedefinition).obj = crd
		return r, nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(list))
	for _, r := range list {
		if r != nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func initK8sCustomresourcedefinition(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initResource[*mqlK8sCustomresourcedefinition](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] {
		return k.GetCustomResourceDefinitions()
	})
}

func (k *mqlK8sCustomresourcedefinition) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sCustomresourcedefinition) manifest() (map[string]any, error) {
	return convert.JsonToDict(k.obj)
}

func (k *mqlK8sCustomresourcedefinition) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sCustomresourcedefinition) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sCustomresourcedefinition) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sCustomresourcedefinition) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

func (k *mqlK8sCustomresourcedefinition) versions() ([]any, error) {
	out := make([]any, 0, len(k.obj.Spec.Versions))
	for i := range k.obj.Spec.Versions {
		v := k.obj.Spec.Versions[i]
		args, err := crdVersionArgs(k.Id.Data, v)
		if err != nil {
			return nil, err
		}
		r, err := CreateResource(k.MqlRuntime, "k8s.customresourcedefinition.version", args)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func crdVersionArgs(crdID string, v apiextensionsv1.CustomResourceDefinitionVersion) (map[string]*llx.RawData, error) {
	schema := llx.NilData
	if v.Schema != nil && v.Schema.OpenAPIV3Schema != nil {
		d, err := convert.JsonToDict(v.Schema.OpenAPIV3Schema)
		if err != nil {
			return nil, err
		}
		schema = llx.DictData(d)
	}
	subresources := llx.NilData
	if v.Subresources != nil {
		d, err := convert.JsonToDict(v.Subresources)
		if err != nil {
			return nil, err
		}
		subresources = llx.DictData(d)
	}
	columns, err := convert.JsonToDictSlice(v.AdditionalPrinterColumns)
	if err != nil {
		return nil, err
	}
	selectable := make([]any, 0, len(v.SelectableFields))
	for _, f := range v.SelectableFields {
		selectable = append(selectable, f.JSONPath)
	}
	warning := ""
	if v.DeprecationWarning != nil {
		warning = *v.DeprecationWarning
	}
	return map[string]*llx.RawData{
		"__id":                     llx.StringData(crdID + "/" + v.Name),
		"name":                     llx.StringData(v.Name),
		"served":                   llx.BoolData(v.Served),
		"storage":                  llx.BoolData(v.Storage),
		"deprecated":               llx.BoolData(v.Deprecated),
		"deprecationWarning":       llx.StringData(warning),
		"schema":                   schema,
		"subresources":             subresources,
		"additionalPrinterColumns": llx.ArrayData(columns, types.Dict),
		"selectableFields":         llx.ArrayData(selectable, types.String),
	}, nil
}

// conversionWebhookService resolves the conversion webhook's service through
// the cluster-wide list of services.
func (k *mqlK8sCustomresourcedefinition) conversionWebhookService() (*mqlK8sService, error) {
	ref := crdConversionService(k.obj)
	if ref == nil {
		k.ConversionWebhookService.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	o, err := CreateResource(k.MqlRuntime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	services := o.(*mqlK8s).GetServices()
	if services.Error != nil {
		return nil, services.Error
	}
	for i := range services.Data {
		svc, ok := services.Data[i].(*mqlK8sService)
		if ok && svc.Namespace.Data == ref.Namespace && svc.Name.Data == ref.Name {
			return svc, nil
		}
	}
	k.ConversionWebhookService.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// crdConversionService returns the service the API server calls to convert
// objects, or nil when the definition does not convert through a service.
func crdConversionService(crd *apiextensionsv1.CustomResourceDefinition) *apiextensionsv1.ServiceReference {
	conv := crd.Spec.Conversion
	if conv == nil || conv.Strategy != apiextensionsv1.WebhookConverter || conv.Webhook == nil || conv.Webhook.ClientConfig == nil {
		return nil
	}
	svc := conv.Webhook.ClientConfig.Service
	if svc == nil || svc.Name == "" {
		return nil
	}
	return svc
}

// instances returns the custom objects of the defined kind, from the
// cluster-wide list of custom resources.
func (k *mqlK8sCustomresourcedefinition) instances() ([]any, error) {
	o, err := CreateResource(k.MqlRuntime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	all := o.(*mqlK8s).GetCustomresources()
	if all.Error != nil {
		return nil, all.Error
	}
	return crdInstances(all.Data, k.obj.Spec.Group, k.obj.Spec.Names.Kind), nil
}

// crdInstances keeps the custom resources of the given group and kind. A
// custom object can be listed twice, once for its definition and once for the
// placeholder a manifest scan adds, so each object is returned once.
func crdInstances(customResources []any, group, kind string) []any {
	out := []any{}
	seen := map[*mqlK8sCustomresource]struct{}{}
	for i := range customResources {
		cr, ok := customResources[i].(*mqlK8sCustomresource)
		if !ok {
			continue
		}
		if _, dup := seen[cr]; dup {
			continue
		}
		seen[cr] = struct{}{}
		ro, ok := cr.obj.(runtime.Object)
		if !ok {
			continue
		}
		gvk := ro.GetObjectKind().GroupVersionKind()
		if gvk.Group == group && gvk.Kind == kind {
			out = append(out, cr)
		}
	}
	return out
}

func (k *mqlK8sCustomresourcedefinition) conversionWebhookCaCertificates() ([]any, error) {
	return certificateList(k.MqlRuntime, crdConversionCABundle(k.obj))
}

// crdConversionCABundle returns the CA bundle of the definition's conversion
// webhook, or nil when it has none.
func crdConversionCABundle(crd *apiextensionsv1.CustomResourceDefinition) []byte {
	conv := crd.Spec.Conversion
	if conv == nil || conv.Webhook == nil || conv.Webhook.ClientConfig == nil {
		return nil
	}
	return conv.Webhook.ClientConfig.CABundle
}
