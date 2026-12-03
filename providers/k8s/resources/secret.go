// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"errors"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

type mqlK8sSecretInternal struct {
	lock    sync.Mutex
	obj     *corev1.Secret
	metaObj metav1.Object
}

func (k *mqlK8s) secrets() ([]any, error) {
	return k8sResourceToMql(k.MqlRuntime, gvkString(corev1.SchemeGroupVersion.WithKind("secrets")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		ts := obj.GetCreationTimestamp()

		s, ok := resource.(*corev1.Secret)
		if !ok {
			return nil, errors.New("not a k8s secret")
		}

		r, err := CreateResource(k.MqlRuntime, "k8s.secret", map[string]*llx.RawData{
			"id":              llx.StringData(objIdFromK8sObj(obj, objT)),
			"uid":             llx.StringData(string(obj.GetUID())),
			"resourceVersion": llx.StringData(obj.GetResourceVersion()),
			"name":            llx.StringData(obj.GetName()),
			"namespace":       llx.StringData(obj.GetNamespace()),
			"kind":            llx.StringData(objT.GetKind()),
			"created":         creationTimestampData(ts),
			"type":            llx.StringData(string(s.Type)),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sSecret).obj = s
		r.(*mqlK8sSecret).metaObj = obj
		return r, nil
	})
}

func (k *mqlK8sSecret) manifest() (map[string]any, error) {
	return redactedSecretManifest(k.obj)
}

const (
	redactedSecretValue   = "<redacted>"
	lastAppliedAnnotation = "kubectl.kubernetes.io/last-applied-configuration"
)

// redactedSecretManifest returns the Secret as a dict with every value under
// data and stringData replaced by a placeholder. The keys stay, so checks on
// which keys a Secret holds keep working, but scan results never carry the
// secret material. kubectl apply copies the whole object, values included,
// into the last-applied-configuration annotation, so that is redacted too.
func redactedSecretManifest(s *corev1.Secret) (map[string]any, error) {
	manifest, err := convert.JsonToDict(s)
	if err != nil {
		return nil, err
	}
	redactSecretData(manifest)
	if md, ok := manifest["metadata"].(map[string]any); ok {
		if ann, ok := md["annotations"].(map[string]any); ok {
			if v, ok := ann[lastAppliedAnnotation].(string); ok {
				ann[lastAppliedAnnotation] = redactLastAppliedSecret(v)
			}
		}
	}
	return manifest, nil
}

func redactSecretData(obj map[string]any) {
	for _, field := range []string{"data", "stringData"} {
		values, ok := obj[field].(map[string]any)
		if !ok {
			continue
		}
		for key := range values {
			values[key] = redactedSecretValue
		}
	}
}

// redactLastAppliedSecret redacts the data and stringData values in a
// last-applied-configuration annotation. A value that does not parse as a JSON
// object is replaced whole, since it cannot be shown to hold no secret.
func redactLastAppliedSecret(v string) string {
	var obj map[string]any
	if err := json.Unmarshal([]byte(v), &obj); err != nil || obj == nil {
		return redactedSecretValue
	}
	redactSecretData(obj)
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return redactedSecretValue
	}
	return strings.TrimSuffix(out.String(), "\n")
}

func (k *mqlK8sSecret) id() (string, error) {
	return k.Id.Data, nil
}

func initK8sSecret(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initNamespacedResource[*mqlK8sSecret](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetSecrets() })
}

func (k *mqlK8sSecret) annotations() (map[string]any, error) {
	annotations := convert.MapToInterfaceMap(k.obj.GetAnnotations())
	if v, ok := annotations[lastAppliedAnnotation].(string); ok {
		annotations[lastAppliedAnnotation] = redactLastAppliedSecret(v)
	}
	return annotations, nil
}

func (k *mqlK8sSecret) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sSecret) certificates() ([]any, error) {
	if k.obj.Type != corev1.SecretTypeTLS {
		// this is not an error, it just does not contain a certificate
		return nil, nil
	}

	// Re-encode only the blocks that actually parse. A tls.crt that is
	// truncated, garbage, or carries a stray non-certificate block must not
	// fail the whole field — report the certificates the secret does hold, the
	// way the sibling hygiene predicates already do. The API server accepts
	// such a Secret, so it is a real state, not a scan error.
	certs := k.tlsCertificates()
	if len(certs) == 0 {
		return nil, nil
	}

	var buf bytes.Buffer
	for _, cert := range certs {
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
			return nil, err
		}
	}

	c, err := k.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(buf.String()),
	})
	if err != nil {
		return nil, err
	}

	list, err := k.MqlRuntime.GetSharedData("certificates", c.MqlID(), "list")
	if err != nil {
		return nil, err
	}

	return list.Value.([]any), nil
}

func (k *mqlK8sSecret) usedBy() ([]any, error) {
	o, err := CreateResource(k.MqlRuntime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	pods := o.(*mqlK8s).GetPods()
	if pods.Error != nil {
		return nil, pods.Error
	}

	secretName := k.Name.Data
	namespace := k.Namespace.Data

	out := []any{}
	for i := range pods.Data {
		p, ok := pods.Data[i].(*mqlK8sPod)
		if !ok {
			continue
		}
		if p.Namespace.Data != namespace {
			continue
		}
		pod, err := p.getPod()
		if err != nil {
			continue
		}
		if podReferencesSecret(pod, secretName) {
			out = append(out, p)
		}
	}
	return out, nil
}

func podReferencesSecret(pod *corev1.Pod, secretName string) bool {
	return podSpecReferencesSecret(&pod.Spec, secretName)
}

// podSpecReferencesSecret reports whether a pod spec references the named
// Secret in its namespace: through a volume (secret, projected, or the
// secretRef of a CSI or in-tree volume plugin), imagePullSecrets, or a
// container's env or envFrom.
func podSpecReferencesSecret(spec *corev1.PodSpec, secretName string) bool {
	if spec == nil {
		return false
	}
	for i := range spec.Volumes {
		if volumeReferencesSecret(&spec.Volumes[i].VolumeSource, secretName) {
			return true
		}
	}
	for _, ips := range spec.ImagePullSecrets {
		if ips.Name == secretName {
			return true
		}
	}
	for _, c := range spec.Containers {
		if containerReferencesSecret(c, secretName) {
			return true
		}
	}
	for _, c := range spec.InitContainers {
		if containerReferencesSecret(c, secretName) {
			return true
		}
	}
	for _, c := range spec.EphemeralContainers {
		if containerReferencesSecret(corev1.Container(c.EphemeralContainerCommon), secretName) {
			return true
		}
	}
	return false
}

// volumeReferencesSecret reports whether a pod volume reads the named Secret.
// Every reference here resolves in the pod's own namespace.
func volumeReferencesSecret(v *corev1.VolumeSource, secretName string) bool {
	localRef := func(ref *corev1.LocalObjectReference) bool {
		return ref != nil && ref.Name == secretName
	}
	switch {
	case v.Secret != nil && v.Secret.SecretName == secretName:
		return true
	case v.CSI != nil && localRef(v.CSI.NodePublishSecretRef):
		return true
	case v.AzureFile != nil && v.AzureFile.SecretName == secretName:
		return true
	case v.CephFS != nil && localRef(v.CephFS.SecretRef):
		return true
	case v.Cinder != nil && localRef(v.Cinder.SecretRef):
		return true
	case v.FlexVolume != nil && localRef(v.FlexVolume.SecretRef):
		return true
	case v.ISCSI != nil && localRef(v.ISCSI.SecretRef):
		return true
	case v.RBD != nil && localRef(v.RBD.SecretRef):
		return true
	case v.ScaleIO != nil && localRef(v.ScaleIO.SecretRef):
		return true
	case v.StorageOS != nil && localRef(v.StorageOS.SecretRef):
		return true
	}
	if v.Projected != nil {
		for _, src := range v.Projected.Sources {
			if src.Secret != nil && src.Secret.Name == secretName {
				return true
			}
		}
	}
	return false
}

func containerReferencesSecret(c corev1.Container, secretName string) bool {
	for _, e := range c.Env {
		if e.ValueFrom != nil && e.ValueFrom.SecretKeyRef != nil && e.ValueFrom.SecretKeyRef.Name == secretName {
			return true
		}
	}
	for _, ef := range c.EnvFrom {
		if ef.SecretRef != nil && ef.SecretRef.Name == secretName {
			return true
		}
	}
	return false
}

func (k *mqlK8sSecret) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sSecret) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

func (k *mqlK8sSecret) immutable() (bool, error) {
	return k.obj.Immutable != nil && *k.obj.Immutable, nil
}
