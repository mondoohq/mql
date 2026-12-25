// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // DSA keys are still found in ssh-auth secrets
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/json"
	"encoding/pem"
	"errors"
	"slices"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/network/resources/certificates"
	"golang.org/x/crypto/ssh"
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
			"id":              llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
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
	return certificateResources(k.MqlRuntime, certs)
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
// Secret in its namespace. podSpecReferences decides what counts as a
// reference, so this predicate and the secrets lists agree.
func podSpecReferencesSecret(spec *corev1.PodSpec, secretName string) bool {
	return slices.Contains(podSpecReferences(spec).secrets, secretName)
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

// secretValue returns the value of a key from stringData, which a manifest may
// use instead of data, or from data. The API server writes stringData over the
// same key in data.
func (k *mqlK8sSecret) secretValue(key string) ([]byte, bool) {
	if k.obj == nil {
		return nil, false
	}
	if v, ok := k.obj.StringData[key]; ok {
		return []byte(v), true
	}
	v, ok := k.obj.Data[key]
	return v, ok
}

func (k *mqlK8sSecret) caCertificates() ([]any, error) {
	raw, _ := k.secretValue("ca.crt")
	return certificateList(k.MqlRuntime, raw)
}

// privateKey returns the PEM private key of a kubernetes.io/tls or
// kubernetes.io/ssh-auth secret.
func (k *mqlK8sSecret) privateKey() ([]byte, bool) {
	if k.obj == nil {
		return nil, false
	}
	switch k.obj.Type {
	case corev1.SecretTypeTLS:
		return k.secretValue(corev1.TLSPrivateKeyKey)
	case corev1.SecretTypeSSHAuth:
		return k.secretValue(corev1.SSHAuthPrivateKey)
	}
	return nil, false
}

func (k *mqlK8sSecret) privateKeyAlgorithm() (string, error) {
	raw, _ := k.privateKey()
	algorithm, _, ok := privateKeyAlgorithmBits(raw)
	if !ok {
		k.PrivateKeyAlgorithm.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return algorithm, nil
}

func (k *mqlK8sSecret) privateKeyBits() (int64, error) {
	raw, _ := k.privateKey()
	_, bits, ok := privateKeyAlgorithmBits(raw)
	if !ok {
		k.PrivateKeyBits.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return bits, nil
}

// privateKeyAlgorithmBits reads the algorithm and size of the first private
// key in a PEM document, skipping blocks that hold no key, such as the EC
// PARAMETERS block openssl writes before an EC key. A passphrase-protected
// OpenSSH key is read from its public half, which is stored unencrypted. ok is
// false when no key parses or its algorithm is not recognized.
func privateKeyAlgorithmBits(raw []byte) (string, int64, bool) {
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return "", 0, false
		}
		if !strings.HasSuffix(block.Type, "PRIVATE KEY") {
			continue
		}

		var pub crypto.PublicKey
		key, err := ssh.ParseRawPrivateKey(pem.EncodeToMemory(block))
		if err != nil {
			var missing *ssh.PassphraseMissingError
			if !errors.As(err, &missing) || missing.PublicKey == nil {
				return "", 0, false
			}
			cpk, ok := missing.PublicKey.(ssh.CryptoPublicKey)
			if !ok {
				return "", 0, false
			}
			pub = cpk.CryptoPublicKey()
		} else {
			signer, ok := key.(crypto.Signer)
			if !ok {
				// ssh returns ed25519 keys as a pointer, which is not a Signer
				if _, isEd := key.(*ed25519.PrivateKey); isEd {
					return "Ed25519", 256, true
				}
				return "", 0, false
			}
			pub = signer.Public()
		}
		return publicKeyAlgorithmBits(pub)
	}
}

// publicKeyAlgorithmBits names a public key's algorithm the way
// network.certificate does, with its size in bits.
func publicKeyAlgorithmBits(pub crypto.PublicKey) (string, int64, bool) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "RSA", int64(k.N.BitLen()), true
	case *ecdsa.PublicKey:
		return "ECDSA", int64(k.Curve.Params().BitSize), true
	case ed25519.PublicKey:
		return "Ed25519", 256, true
	case *dsa.PublicKey:
		return "DSA", int64(k.P.BitLen()), true
	case *mldsa.PublicKey:
		return "ML-DSA", certificates.PublicKeyBits(k), true
	}
	return "", 0, false
}
