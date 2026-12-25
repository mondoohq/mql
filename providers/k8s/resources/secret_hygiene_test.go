// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
)

// Synthetic: a throwaway self-signed P-256 CA generated for this test.
const testCAPEM = `-----BEGIN CERTIFICATE-----
MIIBZzCCAQ6gAwIBAgIUCrgKgszssjisu9Mcv9SIL+GPdkYwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwObXFsdi10ZXN0LXJvb3QwIBcNMjYxMjAzMTc0MjAzWhgPMjEy
NjExMDkxNzQyMDNaMBkxFzAVBgNVBAMMDm1xbHYtdGVzdC1yb290MFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAE54zJ+DgXMAlePCTRW9771tfnFlstMMY7WZq01hPI
S6O4SADPL6l5X8h2KnXxg9ljwmQqhqLQaqXB3s1VUmgapaMyMDAwHQYDVR0OBBYE
FM4nzA755F1ynMFaFvuYdsH7jPL3MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0E
AwIDRwAwRAIgcGj7ZAI7r+anKYkPIEvGMOrEiT80MMv//eEy2f83Rq0CIDUgOAm2
7ZJWrzq2/Fdm13bho25b1qSEfQD8MtEsgzwb
-----END CERTIFICATE-----
`

func TestParsePEMCertificates(t *testing.T) {
	t.Run("skips a block that does not parse", func(t *testing.T) {
		// Synthetic: a CERTIFICATE block holding garbage ahead of a valid one;
		// the API server rejects this in a ClusterTrustBundle, a manifest does not.
		bundle := "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n" + testCAPEM
		certs := parsePEMCertificates([]byte(bundle))
		require.Len(t, certs, 1)
		assert.Equal(t, "mqlv-test-root", certs[0].Subject.CommonName)
	})

	t.Run("skips blocks that are not certificates", func(t *testing.T) {
		// Synthetic: a private-key block next to the certificate.
		bundle := "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" + testCAPEM + testCAPEM
		assert.Len(t, parsePEMCertificates([]byte(bundle)), 2)
	})

	t.Run("empty input", func(t *testing.T) {
		assert.Empty(t, parsePEMCertificates(nil))
	})
}

func TestSecretIsUnused_References(t *testing.T) {
	// Synthetic: see testdata/secret-references.yaml. The Deployment scaled to
	// zero, CronJob volume, Ingress TLS and pod CSI cases were also checked on
	// minikube, and the Gateway listener case on k3s v1.37.4 (2026-12-23).
	k8sObj, err := NewResource(newManifestRuntime(t, "./testdata/secret-references.yaml"), "k8s", nil)
	require.NoError(t, err)
	secrets := k8sObj.(*mqlK8s).GetSecrets()
	require.NoError(t, secrets.Error)
	got := map[string]bool{}
	for i := range secrets.Data {
		s := secrets.Data[i].(*mqlK8sSecret)
		unused := s.GetIsUnused()
		require.NoError(t, unused.Error, s.Name.Data)
		got[s.Namespace.Data+"/"+s.Name.Data] = unused.Data
	}
	assert.Equal(t, map[string]bool{
		"app/deploy-env":         false, // env of a Deployment with replicas: 0
		"app/cron-volume":        false, // volume of a CronJob between runs
		"app/sts-projected":      false, // projected volume of a StatefulSet with replicas: 0
		"app/rc-env":             false, // envFrom of a ReplicationController with replicas: 0
		"app/ingress-tls":        false, // Ingress spec.tls[].secretName
		"app/csi-credentials":    false, // pod CSI volume nodePublishSecretRef
		"storage/pv-credentials": false, // PersistentVolume CSI nodeStageSecretRef
		"app/gateway-tls":        false, // Gateway listener certificateRefs of another namespace
		"app/listenerset-tls":    false, // ListenerSet listener certificateRefs
		"app/client-ca":          false, // Gateway frontend validation caCertificateRefs
		"app/backend-client":     false, // Gateway backend clientCertificateRef
		"app/orphan":             true,
		"app/other-ns":           true, // referenced only by a workload in another namespace
	}, got)
}

func TestPersistentVolumeReferencesSecret(t *testing.T) {
	// Synthetic: PersistentVolume secret references of each driver shape.
	ref := func(ns string) *corev1.SecretReference { return &corev1.SecretReference{Name: "creds", Namespace: ns} }
	pv := func(src corev1.PersistentVolumeSource) *corev1.PersistentVolume {
		return &corev1.PersistentVolume{Spec: corev1.PersistentVolumeSpec{PersistentVolumeSource: src}}
	}
	azureNs := "storage"
	tests := []struct {
		name string
		pv   *corev1.PersistentVolume
		want bool
	}{
		{"csi controller publish", pv(corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{ControllerPublishSecretRef: ref("storage")}}), true},
		{"csi node expand", pv(corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{NodeExpandSecretRef: ref("storage")}}), true},
		{"csi other namespace", pv(corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{NodePublishSecretRef: ref("kube-system")}}), false},
		{"csi no secret", pv(corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{Driver: "x"}}), false},
		{"rbd without namespace", pv(corev1.PersistentVolumeSource{RBD: &corev1.RBDPersistentVolumeSource{SecretRef: ref("")}}), true},
		{"cephfs", pv(corev1.PersistentVolumeSource{CephFS: &corev1.CephFSPersistentVolumeSource{SecretRef: ref("storage")}}), true},
		{"azure file with namespace", pv(corev1.PersistentVolumeSource{AzureFile: &corev1.AzureFilePersistentVolumeSource{SecretName: "creds", SecretNamespace: &azureNs}}), true},
		{"azure file other name", pv(corev1.PersistentVolumeSource{AzureFile: &corev1.AzureFilePersistentVolumeSource{SecretName: "x", SecretNamespace: &azureNs}}), false},
		{"hostPath", pv(corev1.PersistentVolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/data"}}), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, persistentVolumeReferencesSecret(tt.pv, "storage", "creds"))
		})
	}
}

func TestSecretCertificateFromStringData(t *testing.T) {
	// Synthetic: a TLS Secret as a manifest writes it, in stringData. The API
	// server never returns stringData.
	s := &mqlK8sSecret{}
	s.obj = &corev1.Secret{
		Type:       corev1.SecretTypeTLS,
		StringData: map[string]string{"tls.crt": testCAPEM},
	}
	certs := s.tlsCertificates()
	require.Len(t, certs, 1)
	assert.Equal(t, "mqlv-test-root", certs[0].Subject.CommonName)
}
