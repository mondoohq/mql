// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"
	corev1 "k8s.io/api/core/v1"
)

// TestAutomountFromSpecAndAccount pins the Kubernetes precedence rule. The
// account level used to be ignored entirely, so a workload whose ServiceAccount
// disables automounting was reported as mounting a token.
func TestAutomountFromSpecAndAccount(t *testing.T) {
	tests := []struct {
		name    string
		pod     *bool
		account *bool
		want    bool
	}{
		{name: "neither set defaults to true", want: true},
		{name: "pod true", pod: new(true), want: true},
		{name: "pod false", pod: new(false), want: false},
		{name: "account false applies when pod is unset", account: new(false), want: false},
		{name: "account true applies when pod is unset", account: new(true), want: true},
		{name: "pod true overrides account false", pod: new(true), account: new(false), want: true},
		{name: "pod false overrides account true", pod: new(false), account: new(true), want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, automountFromSpecAndAccount(tt.pod, tt.account))
		})
	}
}

// TestPodServiceAccountName pins which account a pod spec runs as, since that
// is the account whose automount setting applies.
func TestPodServiceAccountName(t *testing.T) {
	tests := []struct {
		name string
		spec *corev1.PodSpec
		want string
	}{
		{name: "nil spec", spec: nil, want: "default"},
		{name: "empty spec falls back to default", spec: &corev1.PodSpec{}, want: "default"},
		{name: "serviceAccountName wins", spec: &corev1.PodSpec{ServiceAccountName: "app"}, want: "app"},
		{
			name: "deprecated field is honored when the current one is empty",
			spec: &corev1.PodSpec{DeprecatedServiceAccount: "legacy"},
			want: "legacy",
		},
		{
			name: "current field wins over deprecated",
			spec: &corev1.PodSpec{ServiceAccountName: "app", DeprecatedServiceAccount: "legacy"},
			want: "app",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, podServiceAccountName(tt.spec))
		})
	}
}

// serviceAccountResolutionRuntime loads testdata/serviceaccount_resolution.yaml,
// shared by the serviceAccount accessor tests of pods and workload kinds.
func serviceAccountResolutionRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Options: map[string]string{}}},
	}, manifest.WithManifestFile("./testdata/serviceaccount_resolution.yaml"))
	require.NoError(t, err)
	rt := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	rt.Connection = conn
	return rt
}

// Synthetic: name and namespace resolution against the fixture's accounts; no
// cluster was scanned for this.
func TestSpecServiceAccount(t *testing.T) {
	rt := serviceAccountResolutionRuntime(t)

	tests := []struct {
		name      string
		namespace string
		spec      *corev1.PodSpec
		want      string // namespace/name, empty for no account
	}{
		{name: "empty name resolves to default", namespace: "team", spec: &corev1.PodSpec{}, want: "team/default"},
		{name: "named account", namespace: "team", spec: &corev1.PodSpec{ServiceAccountName: "app"}, want: "team/app"},
		{name: "deprecated field", namespace: "team", spec: &corev1.PodSpec{DeprecatedServiceAccount: "legacy"}, want: "team/legacy"},
		{name: "account of the same name in another namespace", namespace: "other", spec: &corev1.PodSpec{ServiceAccountName: "app"}, want: "other/app"},
		{name: "missing account", namespace: "team", spec: &corev1.PodSpec{ServiceAccountName: "ghost"}},
		{name: "namespace without a default account", namespace: "other", spec: &corev1.PodSpec{}},
		{name: "no pod spec", namespace: "team", spec: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sa, err := specServiceAccount(rt, tt.namespace, tt.spec)
			require.NoError(t, err)
			if tt.want == "" {
				assert.Nil(t, sa)
				return
			}
			require.NotNil(t, sa)
			assert.Equal(t, tt.want, sa.GetNamespace().Data+"/"+sa.GetName().Data)
		})
	}
}
