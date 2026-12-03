// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

type mqlK8sListenerSetInternal struct {
	obj *gatewayv1.ListenerSet
}

func (k *mqlK8s) listenerSets() ([]any, error) {
	// Gateway API ships as CRDs, so a cluster without them has no
	// ListenerSets rather than a failed scan.
	return k8sOptionalResourceToMql(k.MqlRuntime, gvkString(schema.GroupVersion(gatewayv1.GroupVersion).WithKind("listenersets")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		ts := obj.GetCreationTimestamp()

		ls, ok := resource.(*gatewayv1.ListenerSet)
		if !ok {
			return nil, errors.New("not a k8s listenerset")
		}

		listeners, err := convert.JsonToDictSlice(ls.Spec.Listeners)
		if err != nil {
			return nil, err
		}
		listenerStatus, err := convert.JsonToDictSlice(ls.Status.Listeners)
		if err != nil {
			return nil, err
		}
		conditions, err := convert.JsonToDictSlice(ls.Status.Conditions)
		if err != nil {
			return nil, err
		}

		r, err := CreateResource(k.MqlRuntime, "k8s.listenerSet", map[string]*llx.RawData{
			"id":              llx.StringData(objIdFromK8sObj(obj, objT)),
			"uid":             llx.StringData(string(obj.GetUID())),
			"resourceVersion": llx.StringData(obj.GetResourceVersion()),
			"name":            llx.StringData(obj.GetName()),
			"namespace":       llx.StringData(obj.GetNamespace()),
			"kind":            llx.StringData(objT.GetKind()),
			"created":         creationTimestampData(ts),
			"listeners":       llx.ArrayData(listeners, types.Dict),
			"listenerStatus":  llx.ArrayData(listenerStatus, types.Dict),
			"conditions":      llx.ArrayData(conditions, types.Dict),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sListenerSet).obj = ls
		return r, nil
	})
}

func (k *mqlK8sListenerSet) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sListenerSet) manifest() (map[string]any, error) {
	return convert.JsonToDict(k.obj)
}

func (k *mqlK8sListenerSet) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sListenerSet) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sListenerSet) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sListenerSet) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

func initK8sListenerSet(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initNamespacedResource[*mqlK8sListenerSet](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetListenerSets() })
}

// listenerSetParentGateway returns the namespace and name of the Gateway a
// ListenerSet attaches to, and false when the parent is not a Gateway. An
// omitted or empty group, an omitted kind, and an omitted namespace take the
// API defaults: the Gateway API group, kind Gateway, and the ListenerSet's own
// namespace.
func listenerSetParentGateway(ls *gatewayv1.ListenerSet) (string, string, bool) {
	ref := ls.Spec.ParentRef
	if !parentRefGroupIsGatewayAPI(ref.Group) {
		return "", "", false
	}
	if ref.Kind != nil && *ref.Kind != "Gateway" {
		return "", "", false
	}
	namespace := ls.GetNamespace()
	if ref.Namespace != nil && *ref.Namespace != "" {
		namespace = string(*ref.Namespace)
	}
	return namespace, string(ref.Name), ref.Name != ""
}

func (k *mqlK8sListenerSet) gateway() (*mqlK8sGateway, error) {
	namespace, name, ok := listenerSetParentGateway(k.obj)
	if !ok {
		k.Gateway.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	gateways := cluster.GetGateways()
	if gateways.Error != nil {
		return nil, gateways.Error
	}
	for _, x := range gateways.Data {
		gw, ok := x.(*mqlK8sGateway)
		if ok && gw.Namespace.Data == namespace && gw.Name.Data == name {
			return gw, nil
		}
	}
	k.Gateway.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
