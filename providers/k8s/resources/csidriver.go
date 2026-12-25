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

type mqlK8sCsiDriverInternal struct {
	obj *storagev1.CSIDriver
}

func (k *mqlK8s) csiDrivers() ([]any, error) {
	return k8sResourceToMql(k.MqlRuntime, gvkString(storagev1.SchemeGroupVersion.WithKind("csidrivers")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		ts := obj.GetCreationTimestamp()

		d, ok := resource.(*storagev1.CSIDriver)
		if !ok {
			return nil, errors.New("not a k8s csidriver")
		}

		modes := make([]any, 0, len(d.Spec.VolumeLifecycleModes))
		for _, m := range d.Spec.VolumeLifecycleModes {
			modes = append(modes, string(m))
		}

		var fsGroupPolicy *string
		if d.Spec.FSGroupPolicy != nil {
			p := string(*d.Spec.FSGroupPolicy)
			fsGroupPolicy = &p
		}

		r, err := CreateResource(k.MqlRuntime, "k8s.csiDriver", map[string]*llx.RawData{
			"id":                           llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
			"uid":                          llx.StringData(string(obj.GetUID())),
			"resourceVersion":              llx.StringData(obj.GetResourceVersion()),
			"name":                         llx.StringData(obj.GetName()),
			"kind":                         llx.StringData(objT.GetKind()),
			"created":                      creationTimestampData(ts),
			"attachRequired":               llx.BoolDataPtr(d.Spec.AttachRequired),
			"podInfoOnMount":               llx.BoolDataPtr(d.Spec.PodInfoOnMount),
			"fsGroupPolicy":                llx.StringDataPtr(fsGroupPolicy),
			"volumeLifecycleModes":         llx.ArrayData(modes, types.String),
			"storageCapacity":              llx.BoolDataPtr(d.Spec.StorageCapacity),
			"requiresRepublish":            llx.BoolDataPtr(d.Spec.RequiresRepublish),
			"seLinuxMount":                 llx.BoolDataPtr(d.Spec.SELinuxMount),
			"serviceAccountTokenInSecrets": llx.BoolDataPtr(d.Spec.ServiceAccountTokenInSecrets),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sCsiDriver).obj = d
		return r, nil
	})
}

func (k *mqlK8sCsiDriver) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sCsiDriver) manifest() (map[string]any, error) {
	return convert.JsonToDict(k.obj)
}

func (k *mqlK8sCsiDriver) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sCsiDriver) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sCsiDriver) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sCsiDriver) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

func initK8sCsiDriver(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initResource[*mqlK8sCsiDriver](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetCsiDrivers() })
}

// tokenRequests lists the service account tokens the kubelet requests for the
// driver. The API server rejects two requests with the same audience, so the
// audience identifies a request within its driver.
func (k *mqlK8sCsiDriver) tokenRequests() ([]any, error) {
	res := make([]any, 0, len(k.obj.Spec.TokenRequests))
	for _, tr := range k.obj.Spec.TokenRequests {
		r, err := CreateResource(k.MqlRuntime, "k8s.csiDriver.tokenRequest", map[string]*llx.RawData{
			"__id":              llx.StringData(k.Id.Data + "/tokenRequest/" + tr.Audience),
			"audience":          llx.StringData(tr.Audience),
			"expirationSeconds": llx.IntDataPtr(tr.ExpirationSeconds),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// persistentVolumes lists the volumes whose csiDriver names this driver, read
// from an index over the already-fetched volume list.
func (k *mqlK8sCsiDriver) persistentVolumes() ([]any, error) {
	idx, err := persistentVolumesBy(k.MqlRuntime, "persistentvolumes by csi driver", persistentVolumeCSIDriver)
	if err != nil {
		return nil, err
	}
	return indexLookup(idx, k.Name.Data), nil
}
