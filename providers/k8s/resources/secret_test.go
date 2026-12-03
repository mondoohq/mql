// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
