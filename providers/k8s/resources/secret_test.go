// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	corev1 "k8s.io/api/core/v1"
)

func TestSecretManifestRedaction(t *testing.T) {
	// Synthetic: a Secret shaped like `kubectl apply` output, see
	// testdata/secret-redaction.yaml.
	k8sObj, err := NewResource(newManifestRuntime(t, "./testdata/secret-redaction.yaml"), "k8s", nil)
	require.NoError(t, err)
	secrets := k8sObj.(*mqlK8s).GetSecrets()
	require.NoError(t, secrets.Error)
	require.Len(t, secrets.Data, 1)
	secret := secrets.Data[0].(*mqlK8sSecret)

	res := secret.GetManifest()
	require.NoError(t, res.Error)
	manifest, ok := res.Data.(map[string]any)
	require.True(t, ok)
	raw, err := json.Marshal(manifest)
	require.NoError(t, err)
	for _, value := range []string{"aHVudGVyMg==", "hunter2", "admin-user"} {
		assert.NotContains(t, string(raw), value)
	}

	assert.Equal(t, map[string]any{"password": "<redacted>"}, manifest["data"])
	assert.Equal(t, map[string]any{"username": "<redacted>"}, manifest["stringData"])
	assert.Equal(t, "Opaque", manifest["type"])

	annotations := manifest["metadata"].(map[string]any)["annotations"].(map[string]any)
	assert.Equal(t, "payments", annotations["team"])
	var lastApplied map[string]any
	require.NoError(t, json.Unmarshal([]byte(annotations[lastAppliedAnnotation].(string)), &lastApplied))
	assert.Equal(t, map[string]any{"password": "<redacted>"}, lastApplied["data"])
	assert.Equal(t, map[string]any{"username": "<redacted>"}, lastApplied["stringData"])
	assert.Equal(t, "db-credentials", lastApplied["metadata"].(map[string]any)["name"])

	ann := secret.GetAnnotations()
	require.NoError(t, ann.Error)
	assert.Equal(t, annotations[lastAppliedAnnotation], ann.Data[lastAppliedAnnotation])
	assert.Equal(t, "payments", ann.Data["team"])

	// the Secret itself is untouched, so fields that read values still work
	assert.Equal(t, []byte("hunter2"), secret.obj.Data["password"])
}

func TestRedactLastAppliedSecret(t *testing.T) {
	// Synthetic: annotation values a hand-edited object could carry.
	assert.Equal(t, "<redacted>", redactLastAppliedSecret("not json {"))
	assert.Equal(t, "<redacted>", redactLastAppliedSecret("null"))
	assert.Equal(t, `{"kind":"Secret"}`, redactLastAppliedSecret(`{"kind":"Secret"}`))
	assert.Equal(t, `{"data":{"a":"<redacted>","b":"<redacted>"}}`, redactLastAppliedSecret(`{"data":{"a":"eA==","b":"eQ=="}}`))
}

func TestPodSpecReferencesSecret_Volumes(t *testing.T) {
	// Synthetic: one pod volume per secret-bearing volume source.
	local := &corev1.LocalObjectReference{Name: "creds"}
	tests := []struct {
		name string
		src  corev1.VolumeSource
		want bool
	}{
		{"secret", corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "creds"}}, true},
		{"projected", corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{{Secret: &corev1.SecretProjection{LocalObjectReference: *local}}}}}, true},
		{"csi nodePublishSecretRef", corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "secrets-store.csi.k8s.io", NodePublishSecretRef: local}}, true},
		{"csi without secret", corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "secrets-store.csi.k8s.io"}}, false},
		{"azureFile", corev1.VolumeSource{AzureFile: &corev1.AzureFileVolumeSource{SecretName: "creds"}}, true},
		{"cephfs", corev1.VolumeSource{CephFS: &corev1.CephFSVolumeSource{SecretRef: local}}, true},
		{"cinder", corev1.VolumeSource{Cinder: &corev1.CinderVolumeSource{SecretRef: local}}, true},
		{"flexVolume", corev1.VolumeSource{FlexVolume: &corev1.FlexVolumeSource{SecretRef: local}}, true},
		{"iscsi", corev1.VolumeSource{ISCSI: &corev1.ISCSIVolumeSource{SecretRef: local}}, true},
		{"rbd", corev1.VolumeSource{RBD: &corev1.RBDVolumeSource{SecretRef: local}}, true},
		{"scaleIO", corev1.VolumeSource{ScaleIO: &corev1.ScaleIOVolumeSource{SecretRef: local}}, true},
		{"storageos", corev1.VolumeSource{StorageOS: &corev1.StorageOSVolumeSource{SecretRef: local}}, true},
		{"other secret", corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "other"}}, false},
		{"emptyDir", corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := &corev1.PodSpec{Volumes: []corev1.Volume{{Name: "v", VolumeSource: tt.src}}}
			assert.Equal(t, tt.want, podSpecReferencesSecret(spec, "creds"))
		})
	}
	assert.False(t, podSpecReferencesSecret(nil, "creds"))
}

func TestK8sSecretImmutable(t *testing.T) {
	cases := []struct {
		name      string
		immutable *bool
		want      bool
	}{
		// Measured: minikube, Kubernetes v1.37.0, 2026-12-03 (immutable: true).
		{"set true", boolPtr(true), true},
		// Measured: minikube, Kubernetes v1.37.0, 2026-12-03 (immutable: false).
		{"set false", boolPtr(false), false},
		// Measured: minikube, Kubernetes v1.37.0, 2026-12-03 (field absent).
		{"unset", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := &mqlK8sSecret{}
			r.obj = &corev1.Secret{Immutable: tc.immutable}
			got, err := r.immutable()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestPrivateKeyAlgorithmBits(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	ecDER, err := x509.MarshalECPrivateKey(ecKey)
	require.NoError(t, err)
	edPKCS8, err := x509.MarshalPKCS8PrivateKey(edKey)
	require.NoError(t, err)
	openSSH, err := ssh.MarshalPrivateKey(edKey, "deploy key")
	require.NoError(t, err)
	openSSHEncrypted, err := ssh.MarshalPrivateKeyWithPassphrase(ecKey, "deploy key", []byte("secret"))
	require.NoError(t, err)

	// Synthetic: keys generated here, in the encodings openssl, cert-manager
	// and ssh-keygen write.
	cases := []struct {
		name      string
		raw       []byte
		algorithm string
		bits      int64
	}{
		{"pkcs1 rsa", pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}), "RSA", 2048},
		{
			"ec key after EC PARAMETERS",
			append(pem.EncodeToMemory(&pem.Block{Type: "EC PARAMETERS", Bytes: []byte{0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22}}),
				pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: ecDER})...),
			"ECDSA", 384,
		},
		{"pkcs8 ed25519", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edPKCS8}), "Ed25519", 256},
		{"openssh ed25519", pem.EncodeToMemory(openSSH), "Ed25519", 256},
		{"passphrase-protected openssh", pem.EncodeToMemory(openSSHEncrypted), "ECDSA", 384},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			algorithm, bits, ok := privateKeyAlgorithmBits(tc.raw)
			require.True(t, ok)
			assert.Equal(t, tc.algorithm, algorithm)
			assert.Equal(t, tc.bits, bits)
		})
	}

	t.Run("no key", func(t *testing.T) {
		// Synthetic: empty, a certificate only, and a key block that does not parse.
		for _, raw := range [][]byte{
			nil,
			pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("x")}),
			pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("garbage")}),
		} {
			_, _, ok := privateKeyAlgorithmBits(raw)
			assert.False(t, ok)
		}
	})
}

func TestSecretPrivateKeyAndCA(t *testing.T) {
	// Synthetic: which key each secret type reads, from data or stringData.
	tlsSecret := &mqlK8sSecret{}
	tlsSecret.obj = &corev1.Secret{
		Type:       corev1.SecretTypeTLS,
		Data:       map[string][]byte{"tls.key": []byte("tls key")},
		StringData: map[string]string{"ca.crt": "ca"},
	}
	raw, ok := tlsSecret.privateKey()
	assert.True(t, ok)
	assert.Equal(t, []byte("tls key"), raw)
	raw, ok = tlsSecret.secretValue("ca.crt")
	assert.True(t, ok)
	assert.Equal(t, []byte("ca"), raw)

	// Synthetic: the API server writes stringData over the same key in data.
	both := &mqlK8sSecret{}
	both.obj = &corev1.Secret{
		Data:       map[string][]byte{"tls.crt": []byte("old")},
		StringData: map[string]string{"tls.crt": "new"},
	}
	raw, ok = both.secretValue("tls.crt")
	assert.True(t, ok)
	assert.Equal(t, []byte("new"), raw)

	sshSecret := &mqlK8sSecret{}
	sshSecret.obj = &corev1.Secret{
		Type:       corev1.SecretTypeSSHAuth,
		StringData: map[string]string{"ssh-privatekey": "ssh key"},
	}
	raw, ok = sshSecret.privateKey()
	assert.True(t, ok)
	assert.Equal(t, []byte("ssh key"), raw)

	opaque := &mqlK8sSecret{}
	opaque.obj = &corev1.Secret{
		Type: corev1.SecretTypeOpaque,
		Data: map[string][]byte{"tls.key": []byte("not read")},
	}
	_, ok = opaque.privateKey()
	assert.False(t, ok)
	_, ok = opaque.secretValue("ca.crt")
	assert.False(t, ok)
}
