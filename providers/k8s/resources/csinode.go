// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
	storagev1 "k8s.io/api/storage/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

type mqlK8sCsiNodeInternal struct {
	obj *storagev1.CSINode
}

func (k *mqlK8s) csiNodes() ([]any, error) {
	return k8sResourceToMql(k.MqlRuntime, gvkString(storagev1.SchemeGroupVersion.WithKind("csinodes")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		n, ok := resource.(*storagev1.CSINode)
		if !ok {
			return nil, errors.New("not a k8s csinode")
		}

		registrations := make(map[string]any, len(n.Spec.DriverRegistrations))
		for _, reg := range n.Spec.DriverRegistrations {
			registrations[reg.Name] = reg.NodeID
		}

		ts := obj.GetCreationTimestamp()
		r, err := CreateResource(k.MqlRuntime, "k8s.csiNode", map[string]*llx.RawData{
			"id":                  llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
			"uid":                 llx.StringData(string(obj.GetUID())),
			"resourceVersion":     llx.StringData(obj.GetResourceVersion()),
			"name":                llx.StringData(obj.GetName()),
			"kind":                llx.StringData(objT.GetKind()),
			"created":             creationTimestampData(ts),
			"driverRegistrations": llx.MapData(registrations, types.String),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sCsiNode).obj = n
		return r, nil
	})
}

func (k *mqlK8sCsiNode) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sCsiNode) manifest() (map[string]any, error) {
	return convert.JsonToDict(k.obj)
}

func (k *mqlK8sCsiNode) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sCsiNode) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sCsiNode) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sCsiNode) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

func initK8sCsiNode(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initResource[*mqlK8sCsiNode](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetCsiNodes() })
}

// node returns the Node the CSINode describes. The kubelet names a CSINode
// after its node.
func (k *mqlK8sCsiNode) node() (*mqlK8sNode, error) {
	node, err := NewResource(k.MqlRuntime, "k8s.node", map[string]*llx.RawData{
		"name": llx.StringData(k.Name.Data),
	})
	if err != nil {
		// A CSINode can outlive its node until garbage collection removes it,
		// and nodes are not loaded for a namespace-scoped asset.
		if errors.Is(err, ErrResourceNotFound) {
			k.Node.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	return node.(*mqlK8sNode), nil
}

// drivers lists the CSI drivers registered on the node. A driver name is
// unique within a CSINode, so it identifies the entry.
func (k *mqlK8sCsiNode) drivers() ([]any, error) {
	out := make([]any, 0, len(k.obj.Spec.Drivers))
	for _, d := range k.obj.Spec.Drivers {
		var count *int64
		if d.Allocatable != nil && d.Allocatable.Count != nil {
			c := int64(*d.Allocatable.Count)
			count = &c
		}
		r, err := CreateResource(k.MqlRuntime, "k8s.csiNode.driver", map[string]*llx.RawData{
			"__id":               llx.StringData(k.Id.Data + "/driver/" + d.Name),
			"name":               llx.StringData(d.Name),
			"nodeId":             llx.StringData(d.NodeID),
			"topologyKeys":       llx.ArrayData(convert.SliceAnyToInterface(d.TopologyKeys), types.String),
			"allocatableVolumes": llx.IntDataPtr(count),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// csiDriver returns the CSIDriver object of the registered driver. Drivers
// that need no CSIDriver object (no attach, no pod info) may not have one.
func (k *mqlK8sCsiNodeDriver) csiDriver() (*mqlK8sCsiDriver, error) {
	d, err := NewResource(k.MqlRuntime, "k8s.csiDriver", map[string]*llx.RawData{
		"name": llx.StringData(k.Name.Data),
	})
	if err != nil {
		if errors.Is(err, ErrResourceNotFound) {
			k.CsiDriver.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	return d.(*mqlK8sCsiDriver), nil
}

// csiNode returns the node's CSINode, read from an index over the cluster's
// CSINode list.
func (k *mqlK8sNode) csiNode() (*mqlK8sCsiNode, error) {
	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(cluster, "csinodes by name", func() (map[string][]any, error) {
		list := cluster.GetCsiNodes()
		if list.Error != nil {
			return nil, list.Error
		}
		return groupBy(list.Data, func(n *mqlK8sCsiNode) []string { return []string{n.Name.Data} }), nil
	})
	if err != nil {
		return nil, err
	}
	if found := idx[k.Name.Data]; len(found) > 0 {
		return found[0].(*mqlK8sCsiNode), nil
	}
	k.CsiNode.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
