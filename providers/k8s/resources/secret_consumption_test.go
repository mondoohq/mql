// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// TestSecretConsumptionRollups_Fixtures checks the workload-side Secret rollups:
// secret-consumer references Secrets via env, a mounted volume, and an image
// pull secret, while hardened references none.
func TestSecretConsumptionRollups_Fixtures(t *testing.T) {
	k8s := workloadSecurityK8s(t)

	t.Run("workload that consumes secrets", func(t *testing.T) {
		d := deploymentByName(t, k8s, "secret-consumer")
		assert.True(t, d.GetUsesSecretsAsEnv().Data, "usesSecretsAsEnv")
		assert.True(t, d.GetMountsSecretVolumes().Data, "mountsSecretVolumes")
		assert.ElementsMatch(t,
			[]any{"api-secret", "env-secret", "tls-secret", "registry-creds"},
			d.GetConsumedSecrets().Data, "consumedSecrets")
	})

	t.Run("workload that consumes no secrets", func(t *testing.T) {
		d := deploymentByName(t, k8s, "hardened")
		assert.False(t, d.GetUsesSecretsAsEnv().Data, "usesSecretsAsEnv")
		assert.False(t, d.GetMountsSecretVolumes().Data, "mountsSecretVolumes")
		assert.Empty(t, d.GetConsumedSecrets().Data, "consumedSecrets")
	})
}

func TestSecretConsumptionRollups_Helpers(t *testing.T) {
	t.Run("nil spec", func(t *testing.T) {
		assert.False(t, specUsesSecretsAsEnv(nil))
		assert.False(t, specMountsSecretVolumes(nil))
		assert.Empty(t, specConsumedSecrets(nil))
	})

	t.Run("env secretKeyRef only", func(t *testing.T) {
		spec := &corev1.PodSpec{Containers: []corev1.Container{{
			Name: "a",
			Env: []corev1.EnvVar{{Name: "K", ValueFrom: &corev1.EnvVarSource{
				SecretKeyRef: &corev1.SecretKeySelector{
					Name: "s1", Key: "k",
				},
			}}},
		}}}
		assert.True(t, specUsesSecretsAsEnv(spec))
		assert.False(t, specMountsSecretVolumes(spec))
		assert.ElementsMatch(t, []any{"s1"}, specConsumedSecrets(spec))
	})

	t.Run("projected secret volume and dedup", func(t *testing.T) {
		spec := &corev1.PodSpec{
			Volumes: []corev1.Volume{
				{Name: "v1", Secret: &corev1.SecretVolumeSource{SecretName: "shared"}},
				{Name: "v2", Projected: &corev1.ProjectedVolumeSource{
					Sources: []corev1.VolumeProjection{{Secret: &corev1.SecretProjection{
						Name: "shared",
					}}},
				}},
			},
			Containers: []corev1.Container{{
				Name:    "a",
				EnvFrom: []corev1.EnvFromSource{{SecretRef: &corev1.SecretEnvSource{Name: "shared"}}},
			}},
		}
		assert.True(t, specMountsSecretVolumes(spec))
		assert.True(t, specUsesSecretsAsEnv(spec))
		// "shared" is referenced three ways but appears once.
		assert.ElementsMatch(t, []any{"shared"}, specConsumedSecrets(spec))
	})

	t.Run("configmap refs are not secrets", func(t *testing.T) {
		spec := &corev1.PodSpec{Containers: []corev1.Container{{
			Name:    "a",
			EnvFrom: []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{Name: "cm"}}},
		}}}
		assert.False(t, specUsesSecretsAsEnv(spec))
		assert.Empty(t, specConsumedSecrets(spec))
	})
}

// Synthetic: one pod spec per reference source; no live cluster was used.
func TestPodSpecReferences_Sources(t *testing.T) {
	local := func(name string) *corev1.LocalObjectReference { return &corev1.LocalObjectReference{Name: name} }
	withContainer := func(c corev1.Container) *corev1.PodSpec {
		c.Name = "c"
		return &corev1.PodSpec{Containers: []corev1.Container{c}}
	}
	withVolume := func(vs corev1.VolumeSource) *corev1.PodSpec {
		return &corev1.PodSpec{Volumes: []corev1.Volume{{Name: "v", VolumeSource: vs}}}
	}

	tests := []struct {
		name       string
		spec       *corev1.PodSpec
		secrets    []string
		configMaps []string
	}{
		{"nil spec", nil, nil, nil},
		{"env secretKeyRef", withContainer(corev1.Container{Env: []corev1.EnvVar{{Name: "A", ValueFrom: &corev1.EnvVarSource{
			SecretKeyRef: &corev1.SecretKeySelector{LocalObjectReference: *local("s"), Key: "k"},
		}}}}), []string{"s"}, nil},
		{"env configMapKeyRef", withContainer(corev1.Container{Env: []corev1.EnvVar{{Name: "A", ValueFrom: &corev1.EnvVarSource{
			ConfigMapKeyRef: &corev1.ConfigMapKeySelector{LocalObjectReference: *local("cm"), Key: "k"},
		}}}}), nil, []string{"cm"}},
		{"env literal value", withContainer(corev1.Container{Env: []corev1.EnvVar{{Name: "A", Value: "x"}}}), nil, nil},
		{"envFrom secretRef", withContainer(corev1.Container{EnvFrom: []corev1.EnvFromSource{{
			SecretRef: &corev1.SecretEnvSource{LocalObjectReference: *local("s")},
		}}}), []string{"s"}, nil},
		{"envFrom configMapRef", withContainer(corev1.Container{EnvFrom: []corev1.EnvFromSource{{
			ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: *local("cm")},
		}}}), nil, []string{"cm"}},
		{"secret volume", withVolume(corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "s"}}), []string{"s"}, nil},
		{"configMap volume", withVolume(corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{LocalObjectReference: *local("cm")}}), nil, []string{"cm"}},
		{"projected sources", withVolume(corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{
			{Secret: &corev1.SecretProjection{LocalObjectReference: *local("s")}},
			{ConfigMap: &corev1.ConfigMapProjection{LocalObjectReference: *local("cm")}},
		}}}), []string{"s"}, []string{"cm"}},
		{"csi nodePublishSecretRef", withVolume(corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "d", NodePublishSecretRef: local("s")}}), []string{"s"}, nil},
		{"csi without secret", withVolume(corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "d"}}), nil, nil},
		{"azureFile secretName", withVolume(corev1.VolumeSource{AzureFile: &corev1.AzureFileVolumeSource{SecretName: "s", ShareName: "x"}}), []string{"s"}, nil},
		{"cephfs secretRef", withVolume(corev1.VolumeSource{CephFS: &corev1.CephFSVolumeSource{SecretRef: local("s")}}), []string{"s"}, nil},
		{"cinder secretRef", withVolume(corev1.VolumeSource{Cinder: &corev1.CinderVolumeSource{SecretRef: local("s")}}), []string{"s"}, nil},
		{"flexVolume secretRef", withVolume(corev1.VolumeSource{FlexVolume: &corev1.FlexVolumeSource{SecretRef: local("s")}}), []string{"s"}, nil},
		{"iscsi secretRef", withVolume(corev1.VolumeSource{ISCSI: &corev1.ISCSIVolumeSource{SecretRef: local("s")}}), []string{"s"}, nil},
		{"rbd secretRef", withVolume(corev1.VolumeSource{RBD: &corev1.RBDVolumeSource{SecretRef: local("s")}}), []string{"s"}, nil},
		{"scaleIO secretRef", withVolume(corev1.VolumeSource{ScaleIO: &corev1.ScaleIOVolumeSource{SecretRef: local("s")}}), []string{"s"}, nil},
		{"storageos secretRef", withVolume(corev1.VolumeSource{StorageOS: &corev1.StorageOSVolumeSource{SecretRef: local("s")}}), []string{"s"}, nil},
		{"imagePullSecrets", &corev1.PodSpec{ImagePullSecrets: []corev1.LocalObjectReference{{Name: "s"}}}, []string{"s"}, nil},
		{"init container", &corev1.PodSpec{InitContainers: []corev1.Container{{Name: "i", EnvFrom: []corev1.EnvFromSource{
			{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: *local("s")}},
			{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: *local("cm")}},
		}}}}, []string{"s"}, []string{"cm"}},
		{"ephemeral container", &corev1.PodSpec{EphemeralContainers: []corev1.EphemeralContainer{{EphemeralContainerCommon: corev1.EphemeralContainerCommon{
			Name: "e", EnvFrom: []corev1.EnvFromSource{
				{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: *local("s")}},
				{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: *local("cm")}},
			},
		}}}}, []string{"s"}, []string{"cm"}},
		{"empty names are skipped", &corev1.PodSpec{
			ImagePullSecrets: []corev1.LocalObjectReference{{Name: ""}},
			Volumes:          []corev1.Volume{{Name: "v", VolumeSource: corev1.VolumeSource{CephFS: &corev1.CephFSVolumeSource{SecretRef: local("")}}}},
		}, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			refs := podSpecReferences(tt.spec)
			assert.Equal(t, tt.secrets, refs.secrets, "secrets")
			assert.Equal(t, tt.configMaps, refs.configMaps, "configMaps")
			for _, s := range tt.secrets {
				assert.True(t, podSpecReferencesSecret(tt.spec, s), "podSpecReferencesSecret(%q)", s)
			}
		})
	}
}

// Synthetic: the same Secret and ConfigMap referenced through several paths
// appear once, in order of first appearance.
func TestPodSpecReferences_Dedupe(t *testing.T) {
	spec := &corev1.PodSpec{
		ImagePullSecrets: []corev1.LocalObjectReference{{Name: "a"}, {Name: "b"}},
		Volumes: []corev1.Volume{
			{Name: "v1", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "b"}}},
			{Name: "v2", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: "cm"},
			}}},
		},
		Containers: []corev1.Container{{
			Name: "c",
			EnvFrom: []corev1.EnvFromSource{
				{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "a"}}},
				{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "cm"}}},
			},
		}},
		InitContainers: []corev1.Container{{
			Name: "i",
			EnvFrom: []corev1.EnvFromSource{
				{SecretRef: &corev1.SecretEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "a"}}},
			},
		}},
	}
	refs := podSpecReferences(spec)
	assert.Equal(t, []string{"a", "b"}, refs.secrets)
	assert.Equal(t, []string{"cm"}, refs.configMaps)
	assert.Equal(t, []any{"a", "b"}, specConsumedSecrets(spec))
}

// Synthetic: a nil spec resolves to an empty list without listing anything,
// and a spec read error is returned rather than an empty list.
func TestSpecSecretsAndConfigMaps_NoReferences(t *testing.T) {
	got, err := specSecrets(nil, "ns", nil, nil)
	require.NoError(t, err)
	assert.Empty(t, got)
	got, err = specConfigMaps(nil, "ns", nil, nil)
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = specSecrets(nil, "ns", nil, assert.AnError)
	assert.ErrorIs(t, err, assert.AnError)
	_, err = specConfigMaps(nil, "ns", nil, assert.AnError)
	assert.ErrorIs(t, err, assert.AnError)
}

func resourceNames(t *testing.T, list []any) []string {
	t.Helper()
	out := []string{}
	for _, x := range list {
		obj, ok := x.(K8sNamespacedObject)
		require.True(t, ok, "%T is not a namespaced object", x)
		out = append(out, obj.GetNamespace().Data+"/"+obj.GetName().Data)
	}
	return out
}

// Synthetic: testdata/secret_consumption.yaml, written for this test; verified
// against manifests, not a live cluster.
func TestWorkloadSecretsAndConfigMaps_Fixture(t *testing.T) {
	k := k8sFromManifestFile(t, "testdata/secret_consumption.yaml")

	deployments := k.GetDeployments()
	require.NoError(t, deployments.Error)
	require.Len(t, deployments.Data, 1)
	d := deployments.Data[0].(*mqlK8sDeployment)

	secrets := d.GetSecrets()
	require.NoError(t, secrets.Error)
	// missing-secret does not exist and only-other lives in another
	// namespace, so neither resolves.
	assert.Equal(t, []string{
		"app/env-secret", "app/envfrom-secret", "app/init-secret",
		"app/vol-secret", "app/csi-secret", "app/registry",
	}, resourceNames(t, secrets.Data))

	configMaps := d.GetConfigMaps()
	require.NoError(t, configMaps.Error)
	assert.Equal(t, []string{
		"app/env-cm", "app/envfrom-cm", "app/vol-cm", "app/projected-cm",
	}, resourceNames(t, configMaps.Data))

	// The deprecated name list still reports every referenced name, resolved
	// or not.
	assert.ElementsMatch(t, []any{
		"env-secret", "missing-secret", "only-other", "envfrom-secret", "init-secret",
		"vol-secret", "csi-secret", "registry",
	}, d.GetConsumedSecrets().Data)

	// The lists hold the same resources k8s.secrets and k8s.configmaps list.
	all := k.GetSecrets()
	require.NoError(t, all.Error)
	for _, s := range secrets.Data {
		assert.Contains(t, all.Data, s)
	}

	cronjobs := k.GetCronjobs()
	require.NoError(t, cronjobs.Error)
	require.Len(t, cronjobs.Data, 1)
	cj := cronjobs.Data[0].(*mqlK8sCronjob)
	assert.Equal(t, []string{"app/envfrom-secret"}, resourceNames(t, cj.GetSecrets().Data))
	assert.Equal(t, []string{"app/envfrom-cm"}, resourceNames(t, cj.GetConfigMaps().Data))

	pods := k.GetPods()
	require.NoError(t, pods.Error)
	require.Len(t, pods.Data, 1)
	p := pods.Data[0].(*mqlK8sPod)
	assert.Empty(t, p.GetSecrets().Data)
	assert.Empty(t, p.GetConfigMaps().Data)
}
