// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"k8s.io/apimachinery/pkg/api/meta"
)

// k8sFinalizers returns metadata.finalizers of a Kubernetes object.
func k8sFinalizers(obj any) ([]any, error) {
	m, err := meta.Accessor(obj)
	if err != nil {
		return nil, err
	}
	finalizers := m.GetFinalizers()
	out := make([]any, 0, len(finalizers))
	for _, f := range finalizers {
		out = append(out, f)
	}
	return out, nil
}

// k8sDeletionTimestamp returns metadata.deletionTimestamp of a Kubernetes
// object and marks the field null when the object is not being deleted.
func k8sDeletionTimestamp(field *plugin.TValue[*time.Time], obj any) (*time.Time, error) {
	m, err := meta.Accessor(obj)
	if err != nil {
		return nil, err
	}
	ts := m.GetDeletionTimestamp()
	if ts == nil || ts.IsZero() {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	t := ts.Time
	return &t, nil
}

// k8sGeneration returns metadata.generation of a Kubernetes object.
func k8sGeneration(obj any) (int64, error) {
	m, err := meta.Accessor(obj)
	if err != nil {
		return 0, err
	}
	return m.GetGeneration(), nil
}

func (k *mqlK8sAdmissionMutatingwebhookconfiguration) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sAdmissionMutatingwebhookconfiguration) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sAdmissionMutatingwebhookconfiguration) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sAdmissionValidatingadmissionpolicy) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sAdmissionValidatingadmissionpolicy) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sAdmissionValidatingadmissionpolicy) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sAdmissionValidatingadmissionpolicybinding) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sAdmissionValidatingadmissionpolicybinding) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sAdmissionValidatingadmissionpolicybinding) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sAdmissionValidatingwebhookconfiguration) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sAdmissionValidatingwebhookconfiguration) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sAdmissionValidatingwebhookconfiguration) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sApiservice) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sApiservice) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sApiservice) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sCertificatesigningrequest) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sCertificatesigningrequest) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sCertificatesigningrequest) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sConfigmap) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sConfigmap) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sConfigmap) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sCronjob) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sCronjob) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sCronjob) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sCustomresource) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sCustomresource) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sCustomresource) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sDaemonset) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sDaemonset) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sDaemonset) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sDeployment) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sDeployment) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sDeployment) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sDeviceclass) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sDeviceclass) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sDeviceclass) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sDeviceTaintRule) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sDeviceTaintRule) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sDeviceTaintRule) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sEndpointslice) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sEndpointslice) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sEndpointslice) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sGateway) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sGateway) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sGateway) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sGatewayclass) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sGatewayclass) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sGatewayclass) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sGrpcroute) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sGrpcroute) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sGrpcroute) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sHorizontalpodautoscaler) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sHorizontalpodautoscaler) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sHorizontalpodautoscaler) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sHttproute) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sHttproute) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sHttproute) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sIngress) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sIngress) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sIngress) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sIngressclass) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sIngressclass) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sIngressclass) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sJob) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sJob) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sJob) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sLease) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sLease) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sLease) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sLimitrange) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sLimitrange) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sLimitrange) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sNamespace) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sNamespace) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sNamespace) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sNetworkpolicy) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sNetworkpolicy) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sNetworkpolicy) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sNode) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sNode) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sNode) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sPersistentvolume) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sPersistentvolume) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sPersistentvolume) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sPersistentvolumeclaim) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sPersistentvolumeclaim) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sPersistentvolumeclaim) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sPod) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sPod) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sPod) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sPoddisruptionbudget) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sPoddisruptionbudget) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sPoddisruptionbudget) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sPriorityclass) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sPriorityclass) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sPriorityclass) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sRbacClusterrole) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sRbacClusterrole) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sRbacClusterrole) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sRbacClusterrolebinding) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sRbacClusterrolebinding) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sRbacClusterrolebinding) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sRbacRole) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sRbacRole) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sRbacRole) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sRbacRolebinding) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sRbacRolebinding) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sRbacRolebinding) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sReferencegrant) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sReferencegrant) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sReferencegrant) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sReplicaset) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sReplicaset) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sReplicaset) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sResourceclaim) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sResourceclaim) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sResourceclaim) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sResourceclaimtemplate) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sResourceclaimtemplate) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sResourceclaimtemplate) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sResourcequota) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sResourcequota) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sResourcequota) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sResourceslice) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sResourceslice) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sResourceslice) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sRuntimeclass) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sRuntimeclass) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sRuntimeclass) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sSecret) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sSecret) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sSecret) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sService) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sService) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sService) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sServiceaccount) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sServiceaccount) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sServiceaccount) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sStatefulset) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sStatefulset) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sStatefulset) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sStorageclass) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sStorageclass) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sStorageclass) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sTcproute) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sTcproute) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sTcproute) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sTlsroute) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sTlsroute) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sTlsroute) generation() (int64, error) {
	return k8sGeneration(k.obj)
}

func (k *mqlK8sUdproute) finalizers() ([]any, error) {
	return k8sFinalizers(k.obj)
}

func (k *mqlK8sUdproute) deletionTimestamp() (*time.Time, error) {
	return k8sDeletionTimestamp(&k.DeletionTimestamp, k.obj)
}

func (k *mqlK8sUdproute) generation() (int64, error) {
	return k8sGeneration(k.obj)
}
