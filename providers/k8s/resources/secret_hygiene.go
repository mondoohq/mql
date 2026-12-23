// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/x509"
	"encoding/pem"
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	k8sResources "go.mondoo.com/mql/providers/k8s/connection/shared/resources"
	corev1 "k8s.io/api/core/v1"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/runtime"
)

func (k *mqlK8sSecret) isServiceAccountToken() (bool, error) {
	return k.Type.Data == string(corev1.SecretTypeServiceAccountToken), nil
}

func (k *mqlK8sSecret) isImagePullSecret() (bool, error) {
	return k.Type.Data == string(corev1.SecretTypeDockercfg) ||
		k.Type.Data == string(corev1.SecretTypeDockerConfigJson), nil
}

// isUnused reports whether nothing in the cluster references this Secret: no
// pod consumes it (usedBy is empty), no workload's pod template references it
// (a Deployment scaled to zero or a CronJob between runs has no pods, yet still
// needs the Secret), no Ingress, Gateway, or ListenerSet names it, no
// PersistentVolume names it as a storage driver credential, and no
// ServiceAccount in its namespace lists it among its tokens or image-pull
// secrets or is the account a token Secret authenticates as (its
// kubernetes.io/service-account.name annotation, which Kubernetes 1.24 and
// later use instead of the account's secrets list).
func (k *mqlK8sSecret) isUnused() (bool, error) {
	usedBy := k.GetUsedBy()
	if usedBy.Error != nil {
		return false, usedBy.Error
	}
	if len(usedBy.Data) > 0 {
		return false, nil
	}

	cluster, err := k8sCluster(k.MqlRuntime)
	if err != nil {
		return false, err
	}
	name := k.Name.Data
	namespace := k.Namespace.Data

	saIdx, err := serviceAccountsBySecret(cluster)
	if err != nil {
		return false, err
	}
	if len(saIdx[namespace+"/"+name]) > 0 {
		return false, nil
	}
	tokenOf, err := k.tokenAccount()
	if err != nil || tokenOf != nil {
		return false, err
	}

	used, err := workloadTemplatesReferenceSecret(cluster, namespace, name)
	if err != nil || used {
		return !used, err
	}

	ingresses := cluster.GetIngresses()
	if ingresses.Error != nil {
		return false, ingresses.Error
	}
	for i := range ingresses.Data {
		ing, ok := ingresses.Data[i].(*mqlK8sIngress)
		if !ok || ing.ingress == nil || ing.ingress.Namespace != namespace {
			continue
		}
		for _, tls := range ing.ingress.Spec.TLS {
			if tls.SecretName == name {
				return false, nil
			}
		}
	}

	gatewayRefs, err := gatewaySecretReferences(cluster)
	if err != nil {
		return false, err
	}
	if gatewayRefs[secretKey{namespace: namespace, name: name}] {
		return false, nil
	}

	pvs := cluster.GetPersistentVolumes()
	if pvs.Error != nil {
		return false, pvs.Error
	}
	for i := range pvs.Data {
		pv, ok := pvs.Data[i].(*mqlK8sPersistentvolume)
		if ok && pv.obj != nil && persistentVolumeReferencesSecret(pv.obj, namespace, name) {
			return false, nil
		}
	}
	return true, nil
}

// workloadTemplatesReferenceSecret reports whether the pod template of any
// Deployment, StatefulSet, DaemonSet, ReplicaSet, Job, CronJob, or
// ReplicationController in namespace
// references the named Secret.
func workloadTemplatesReferenceSecret(cluster *mqlK8s, namespace, name string) (bool, error) {
	lists := []func() *plugin.TValue[[]any]{
		cluster.GetDeployments,
		cluster.GetStatefulsets,
		cluster.GetDaemonsets,
		cluster.GetReplicasets,
		cluster.GetJobs,
		cluster.GetCronjobs,
		cluster.GetReplicationcontrollers,
	}
	for _, list := range lists {
		res := list()
		if res.Error != nil {
			return false, res.Error
		}
		for i := range res.Data {
			w, ok := res.Data[i].(workloadObject)
			if !ok {
				continue
			}
			obj := w.workloadObj()
			if obj == nil {
				continue
			}
			meta, err := apimeta.Accessor(obj)
			if err != nil || meta.GetNamespace() != namespace {
				continue
			}
			spec, err := k8sResources.GetPodSpec(obj)
			if err != nil {
				continue
			}
			if podSpecReferencesSecret(spec, name) {
				return true, nil
			}
		}
	}
	return false, nil
}

// workloadObject is implemented by the resources whose object carries a pod
// template.
type workloadObject interface {
	workloadObj() runtime.Object
}

func (k *mqlK8sDeployment) workloadObj() runtime.Object  { return k.obj }
func (k *mqlK8sStatefulset) workloadObj() runtime.Object { return k.obj }
func (k *mqlK8sDaemonset) workloadObj() runtime.Object   { return k.obj }
func (k *mqlK8sReplicaset) workloadObj() runtime.Object  { return k.obj }
func (k *mqlK8sJob) workloadObj() runtime.Object         { return k.obj }
func (k *mqlK8sCronjob) workloadObj() runtime.Object     { return k.obj }
func (k *mqlK8sReplicationcontroller) workloadObj() runtime.Object {
	if k.obj == nil {
		return nil
	}
	return k.obj
}

// persistentVolumeReferencesSecret reports whether a PersistentVolume names
// the Secret as a credential of its storage driver. A PersistentVolume is
// cluster-scoped, so each reference carries its own namespace. Some in-tree
// plugins allow omitting it and resolve it at mount time (for example from the
// pod's namespace), so a reference without a namespace counts for a Secret of
// that name in every namespace: isUnused must not flag a Secret in use.
func persistentVolumeReferencesSecret(pv *corev1.PersistentVolume, namespace, name string) bool {
	inNamespace := func(ns string) bool {
		return ns == "" || ns == namespace
	}
	secretRef := func(ref *corev1.SecretReference) bool {
		return ref != nil && ref.Name == name && inNamespace(ref.Namespace)
	}
	src := pv.Spec.PersistentVolumeSource
	if src.CSI != nil {
		for _, ref := range []*corev1.SecretReference{
			src.CSI.ControllerPublishSecretRef,
			src.CSI.NodeStageSecretRef,
			src.CSI.NodePublishSecretRef,
			src.CSI.ControllerExpandSecretRef,
			src.CSI.NodeExpandSecretRef,
		} {
			if secretRef(ref) {
				return true
			}
		}
	}
	switch {
	case src.CephFS != nil && secretRef(src.CephFS.SecretRef):
		return true
	case src.Cinder != nil && secretRef(src.Cinder.SecretRef):
		return true
	case src.FlexVolume != nil && secretRef(src.FlexVolume.SecretRef):
		return true
	case src.ISCSI != nil && secretRef(src.ISCSI.SecretRef):
		return true
	case src.RBD != nil && secretRef(src.RBD.SecretRef):
		return true
	case src.ScaleIO != nil && secretRef(src.ScaleIO.SecretRef):
		return true
	case src.AzureFile != nil && src.AzureFile.SecretName == name:
		return src.AzureFile.SecretNamespace == nil || inNamespace(*src.AzureFile.SecretNamespace)
	case src.StorageOS != nil && src.StorageOS.SecretRef != nil && src.StorageOS.SecretRef.Name == name:
		return inNamespace(src.StorageOS.SecretRef.Namespace)
	}
	return false
}

// tlsCertificates parses the certificates in the secret's tls.crt chain. It
// returns nil for non-TLS secrets and skips any PEM block that is not a
// parseable certificate rather than failing the whole query.
func (k *mqlK8sSecret) tlsCertificates() []*x509.Certificate {
	if k.obj == nil || k.obj.Type != corev1.SecretTypeTLS {
		return nil
	}
	raw, ok := k.secretValue(corev1.TLSCertKey)
	if !ok {
		return nil
	}
	return parsePEMCertificates(raw)
}

// parsePEMCertificates returns the certificates in a PEM bundle. Blocks that
// are not certificates, or that fail to parse, are skipped so one bad block
// does not hide the rest.
func parsePEMCertificates(raw []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
			certs = append(certs, cert)
		}
	}
	return certs
}

func (k *mqlK8sSecret) hasExpiredCertificate() (bool, error) {
	now := time.Now()
	for _, cert := range k.tlsCertificates() {
		if now.After(cert.NotAfter) {
			return true, nil
		}
	}
	return false, nil
}

// certificateExpiry returns the earliest notAfter across the secret's
// certificates, the binding constraint for the chain. It is null when the
// secret holds no certificate.
func (k *mqlK8sSecret) certificateExpiry() (*time.Time, error) {
	certs := k.tlsCertificates()
	if len(certs) == 0 {
		return nil, nil
	}
	earliest := certs[0].NotAfter
	for _, cert := range certs[1:] {
		if cert.NotAfter.Before(earliest) {
			earliest = cert.NotAfter
		}
	}
	return &earliest, nil
}
