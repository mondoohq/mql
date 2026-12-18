// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	corev1 "k8s.io/api/core/v1"
)

func TestVolumeSourceType(t *testing.T) {
	tests := []struct {
		name     string
		source   corev1.VolumeSource
		expected string
	}{
		{
			name:     "no source at all",
			source:   corev1.VolumeSource{},
			expected: "",
		},
		{
			name:     "hostPath",
			source:   corev1.VolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/run"}},
			expected: "hostPath",
		},
		{
			name:     "emptyDir",
			source:   corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
			expected: "emptyDir",
		},
		{
			name:     "secret",
			source:   corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "creds"}},
			expected: "secret",
		},
		{
			name:     "configMap",
			source:   corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{}},
			expected: "configMap",
		},
		{
			name:     "projected",
			source:   corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{}},
			expected: "projected",
		},
		{
			name:     "persistentVolumeClaim",
			source:   corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"}},
			expected: "persistentVolumeClaim",
		},
		{
			name:     "csi",
			source:   corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: "secrets-store.csi.k8s.io"}},
			expected: "csi",
		},
		{
			name:     "downwardAPI",
			source:   corev1.VolumeSource{DownwardAPI: &corev1.DownwardAPIVolumeSource{}},
			expected: "downwardAPI",
		},
		{
			name:     "ephemeral",
			source:   corev1.VolumeSource{Ephemeral: &corev1.EphemeralVolumeSource{}},
			expected: "ephemeral",
		},
		{
			name:     "nfs",
			source:   corev1.VolumeSource{NFS: &corev1.NFSVolumeSource{Server: "10.0.0.1"}},
			expected: "nfs",
		},
		{
			name:     "iscsi",
			source:   corev1.VolumeSource{ISCSI: &corev1.ISCSIVolumeSource{}},
			expected: "iscsi",
		},
		{
			name:     "image",
			source:   corev1.VolumeSource{Image: &corev1.ImageVolumeSource{}},
			expected: "image",
		},
		{
			// hostPath is checked first, so a spec that somehow carries two
			// sources still reports the one that decides host reachability.
			name: "hostPath wins over a second source",
			source: corev1.VolumeSource{
				HostPath: &corev1.HostPathVolumeSource{Path: "/"},
				EmptyDir: &corev1.EmptyDirVolumeSource{},
			},
			expected: "hostPath",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, volumeSourceType(test.source))
		})
	}
}

func TestVolumeSecretNames(t *testing.T) {
	tests := []struct {
		name     string
		source   corev1.VolumeSource
		expected []string
	}{
		{
			name:     "no secret",
			source:   corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}},
			expected: nil,
		},
		{
			name:     "plain secret source",
			source:   corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "creds"}},
			expected: []string{"creds"},
		},
		{
			name:     "secret source with an empty name is skipped",
			source:   corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{}},
			expected: nil,
		},
		{
			name: "every projected secret source is reported",
			source: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
				Sources: []corev1.VolumeProjection{
					{Secret: &corev1.SecretProjection{Name: "one"}},
					{ConfigMap: &corev1.ConfigMapProjection{Name: "cm"}},
					{Secret: &corev1.SecretProjection{Name: "two"}},
					{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token"}},
				},
			}},
			expected: []string{"one", "two"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, volumeSecretNames(test.source))
		})
	}
}

func TestVolumeConfigMapNames(t *testing.T) {
	tests := []struct {
		name     string
		source   corev1.VolumeSource
		expected []string
	}{
		{
			name:     "no configMap",
			source:   corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "creds"}},
			expected: nil,
		},
		{
			name:     "plain configMap source",
			source:   corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{Name: "settings"}},
			expected: []string{"settings"},
		},
		{
			name: "every projected configMap source is reported",
			source: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
				Sources: []corev1.VolumeProjection{
					{ConfigMap: &corev1.ConfigMapProjection{Name: "ca"}},
					{Secret: &corev1.SecretProjection{Name: "s"}},
					{ConfigMap: &corev1.ConfigMapProjection{Name: "extra"}},
				},
			}},
			expected: []string{"ca", "extra"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.expected, volumeConfigMapNames(test.source))
		})
	}
}

func TestProjectedServiceAccountTokens(t *testing.T) {
	expiry := int64(3600)

	t.Run("a non-projected volume carries none", func(t *testing.T) {
		assert.Equal(t, []any{}, projectedServiceAccountTokens(
			corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: "creds"}}))
	})

	t.Run("a projected volume with no token source carries none", func(t *testing.T) {
		assert.Equal(t, []any{}, projectedServiceAccountTokens(
			corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
				Sources: []corev1.VolumeProjection{
					{ConfigMap: &corev1.ConfigMapProjection{Name: "ca"}},
				},
			}}))
	})

	t.Run("audience and expiry are reported per token", func(t *testing.T) {
		got := projectedServiceAccountTokens(corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
			Sources: []corev1.VolumeProjection{
				{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{
					Audience: "vault", ExpirationSeconds: &expiry, Path: "token",
				}},
			},
		}})
		assert.Equal(t, []any{map[string]any{
			"audience":          "vault",
			"expirationSeconds": int64(3600),
			"path":              "token",
		}}, got)
	})

	t.Run("an unrequested expiry stays null rather than becoming zero", func(t *testing.T) {
		// A manifest that omits expirationSeconds has not asked for a
		// lifetime; the kubelet picks one. Reporting 0 would read as "this pod
		// requested a token that expires immediately".
		got := projectedServiceAccountTokens(corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
			Sources: []corev1.VolumeProjection{
				{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token"}},
			},
		}})
		assert.Equal(t, []any{map[string]any{
			"audience":          "",
			"expirationSeconds": nil,
			"path":              "token",
		}}, got)
	})
}

// Synthetic: the claim a volume uses, for a pod and for a pod template.
func TestVolumeClaimName(t *testing.T) {
	pvc := corev1.Volume{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "shared"}}}
	eph := corev1.Volume{Name: "cache", VolumeSource: corev1.VolumeSource{Ephemeral: &corev1.EphemeralVolumeSource{}}}
	empty := corev1.Volume{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}}

	assert.Equal(t, "shared", volumeClaimName(pvc, "app"))
	assert.Equal(t, "shared", volumeClaimName(pvc, ""))
	assert.Equal(t, "app-cache", volumeClaimName(eph, "app"))
	assert.Equal(t, "", volumeClaimName(eph, ""))
	assert.Equal(t, "", volumeClaimName(empty, "app"))
}

// Synthetic: storage_edges.yaml volumes of a pod and of a Deployment template.
func TestVolumePersistentVolumeClaim(t *testing.T) {
	runtime := storageEdgesRuntime(t)
	claimOf := func(vols []any) map[string]string {
		out := map[string]string{}
		for _, v := range vols {
			vol := v.(*mqlK8sVolume)
			c := vol.GetPersistentVolumeClaim()
			require.NoError(t, c.Error)
			if c.Data == nil {
				assert.NotZero(t, c.State&plugin.StateIsNull, vol.Name.Data)
				out[vol.Name.Data] = ""
				continue
			}
			out[vol.Name.Data] = c.Data.Namespace.Data + "/" + c.Data.Name.Data
		}
		return out
	}

	obj, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData("scratch"),
		"namespace": llx.StringData("apps"),
	})
	require.NoError(t, err)
	vols := obj.(*mqlK8sPod).GetVolumes()
	require.NoError(t, vols.Error)
	assert.Equal(t, map[string]string{
		"shared": "apps/data-web-0",
		"cache":  "apps/scratch-cache",
		"gone":   "",
		"tmp":    "",
		"sticky": "",
	}, claimOf(vols.Data))

	obj, err = NewResource(runtime, "k8s.deployment", map[string]*llx.RawData{
		"name":      llx.StringData("templ"),
		"namespace": llx.StringData("apps"),
	})
	require.NoError(t, err)
	vols = obj.(*mqlK8sDeployment).GetVolumes()
	require.NoError(t, vols.Error)
	assert.Equal(t, map[string]string{"cache": ""}, claimOf(vols.Data))
}

// TestVolumeEmptyDirMode checks that an emptyDir's mode reads as its integer
// value and that an unset mode stays null.
// Synthetic: a manifest with mode 01777 (EmptyDirVolumeMode, Beta in
// Kubernetes 1.38); no cluster showed this.
func TestVolumeEmptyDirMode(t *testing.T) {
	runtime := storageEdgesRuntime(t)
	obj, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData("scratch"),
		"namespace": llx.StringData("apps"),
	})
	require.NoError(t, err)
	vols := obj.(*mqlK8sPod).GetVolumes()
	require.NoError(t, vols.Error)
	byName := map[string]*mqlK8sVolume{}
	for _, v := range vols.Data {
		byName[v.(*mqlK8sVolume).Name.Data] = v.(*mqlK8sVolume)
	}
	require.Contains(t, byName, "sticky")
	assert.Equal(t, int64(0o1777), byName["sticky"].EmptyDirMode.Data)
	assert.NotZero(t, byName["tmp"].EmptyDirMode.State&plugin.StateIsNull, "emptyDir without mode")
	assert.NotZero(t, byName["shared"].EmptyDirMode.State&plugin.StateIsNull, "not an emptyDir")
	assert.NotZero(t, byName["tmp"].DefaultFileUser.State&plugin.StateIsNull, "emptyDir has no file owner")
}

// TestVolumeFileUsers checks the owner UIDs of atomically written volume files.
// Synthetic: sources shaped after the k8s.io/api v0.38.0 types
// (AtomicWriteVolumeUserFields, Beta in Kubernetes 1.38); no cluster showed this.
func TestVolumeFileUsers(t *testing.T) {
	uid := func(v int64) *int64 { return &v }

	assert.Nil(t, volumeDefaultFileUser(corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}))
	assert.Nil(t, volumeDefaultFileUser(corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{}}))
	assert.Equal(t, int64(1000), *volumeDefaultFileUser(corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{DefaultUser: uid(1000)}}))
	assert.Equal(t, int64(2000), *volumeDefaultFileUser(corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{DefaultUser: uid(2000)}}))

	assert.Equal(t, []any{}, volumeFileUsers(corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
		Items: []corev1.KeyToPath{{Key: "a", Path: "a"}},
	}}), "items without an owner")

	projected := corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{
		{Secret: &corev1.SecretProjection{Items: []corev1.KeyToPath{{Key: "a", Path: "a", User: uid(0)}, {Key: "b", Path: "b", User: uid(1000)}}}},
		{ConfigMap: &corev1.ConfigMapProjection{Items: []corev1.KeyToPath{{Key: "c", Path: "c", User: uid(1000)}}}},
		{DownwardAPI: &corev1.DownwardAPIProjection{Items: []corev1.DownwardAPIVolumeFile{{Path: "labels", User: uid(3000)}}}},
		{ServiceAccountToken: &corev1.ServiceAccountTokenProjection{Path: "token", User: uid(4000)}},
	}}}
	assert.Equal(t, []any{int64(0), int64(1000), int64(3000), int64(4000)}, volumeFileUsers(projected))
}
