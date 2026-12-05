// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"
)

// TestServiceAccountAutomountDefault pins the auto-mount default and guards the
// fix for the nil-pointer dereference that occurred when
// AutomountServiceAccountToken was unset: an unset field must default to true
// (core/v1 semantics) without dereferencing a nil pointer, while explicit
// true/false values are preserved.
func TestServiceAccountAutomountDefault(t *testing.T) {
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Options: map[string]string{}}},
	}, manifest.WithManifestFile("testdata/serviceaccount_automount.yaml"))
	require.NoError(t, err)
	require.NotNil(t, conn)

	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = conn

	cases := map[string]bool{
		"sa-default":        true,  // unset -> defaults to true (must not panic)
		"sa-explicit-true":  true,  // explicit true preserved
		"sa-explicit-false": false, // explicit false preserved
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			obj, err := NewResource(runtime, "k8s.serviceaccount", map[string]*llx.RawData{
				"name":      llx.StringData(name),
				"namespace": llx.StringData("default"),
			})
			require.NoError(t, err)
			sa := obj.(*mqlK8sServiceaccount)
			got := sa.GetAutomountServiceAccountToken()
			require.NoError(t, got.Error)
			assert.Equal(t, want, got.Data)
		})
	}
}

// Synthetic: pods map to the account they run as, the unnamed account is
// `default`, the deprecated serviceAccount field counts, and an account of the
// same name in another namespace gets none of them.
func TestServiceAccountPods(t *testing.T) {
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Options: map[string]string{}}},
	}, manifest.WithManifestFile("testdata/serviceaccount_pods.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = conn

	cases := []struct {
		namespace, name string
		want            []string
	}{
		{"team-a", "app", []string{"runs-as-app", "legacy-field"}},
		{"team-a", "default", []string{"names-no-account"}},
		{"team-a", "idle", []string{}},
		{"team-b", "app", []string{"same-name-other-namespace"}},
	}
	for _, tc := range cases {
		t.Run(tc.namespace+"/"+tc.name, func(t *testing.T) {
			obj, err := NewResource(runtime, "k8s.serviceaccount", map[string]*llx.RawData{
				"name":      llx.StringData(tc.name),
				"namespace": llx.StringData(tc.namespace),
			})
			require.NoError(t, err)
			pods := obj.(*mqlK8sServiceaccount).GetPods()
			require.NoError(t, pods.Error)
			got := []string{}
			for _, p := range pods.Data {
				got = append(got, p.(*mqlK8sPod).Name.Data)
			}
			assert.ElementsMatch(t, tc.want, got)
		})
	}
}

func cloudIdentityK8s(t *testing.T) *mqlK8s {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Options: map[string]string{}}},
	}, manifest.WithManifestFile("testdata/serviceaccount_cloud_identity.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = conn
	obj, err := CreateResource(runtime, "k8s", nil)
	require.NoError(t, err)
	return obj.(*mqlK8s)
}

// Synthetic: no live cluster here. Annotation keys and value shapes follow
// amazon-eks-pod-identity-webhook, the GKE Workload Identity docs, and
// azure-workload-identity.
func TestServiceAccountCloudIdentity(t *testing.T) {
	sas := cloudIdentityK8s(t).GetServiceaccounts()
	sa := func(name string) *mqlK8sServiceaccount {
		return findByName(t, sas, name, func(s *mqlK8sServiceaccount) string { return s.Name.Data })
	}

	t.Run("EKS IRSA role ARN", func(t *testing.T) {
		s := sa("eks-irsa")
		assertValue(t, s.GetAwsIamRoleArn(), "arn:aws:iam::111122223333:role/app-reader", "awsIamRoleArn")
		assertNull(t, s.GetGcpServiceAccountEmail(), "gcpServiceAccountEmail")
		assertNull(t, s.GetAzureClientId(), "azureClientId")
		assertNull(t, s.GetAzureTenantId(), "azureTenantId")
	})

	t.Run("IRSA in another partition, role path, surrounding spaces", func(t *testing.T) {
		assertValue(t, sa("eks-irsa-govcloud").GetAwsIamRoleArn(),
			"arn:aws-us-gov:iam::111122223333:role/path/app-reader", "awsIamRoleArn")
	})

	t.Run("GKE Workload Identity", func(t *testing.T) {
		s := sa("gke-wi")
		assertValue(t, s.GetGcpServiceAccountEmail(), "app-reader@example-project.iam.gserviceaccount.com", "gcpServiceAccountEmail")
		assertNull(t, s.GetAwsIamRoleArn(), "awsIamRoleArn")
	})

	t.Run("Azure Workload Identity", func(t *testing.T) {
		s := sa("azure-wi")
		assertValue(t, s.GetAzureClientId(), "7d3c2f4e-1a2b-4c5d-8e9f-0a1b2c3d4e5f", "azureClientId")
		assertValue(t, s.GetAzureTenantId(), "0f1e2d3c-4b5a-6978-8a9b-cadbecfd0e1f", "azureTenantId")
		assertNull(t, s.GetAwsIamRoleArn(), "awsIamRoleArn")
	})

	// An unrelated annotation, empty or blank values, and malformed values (an
	// IAM user ARN, a bare name, a non-GUID, a braced GUID) all read null.
	for _, name := range []string{"no-identity", "empty-values", "malformed-values"} {
		t.Run(name, func(t *testing.T) {
			s := sa(name)
			assertNull(t, s.GetAwsIamRoleArn(), "awsIamRoleArn")
			assertNull(t, s.GetGcpServiceAccountEmail(), "gcpServiceAccountEmail")
			assertNull(t, s.GetAzureClientId(), "azureClientId")
			assertNull(t, s.GetAzureTenantId(), "azureTenantId")
		})
	}
}

// Synthetic: email shapes the GKE annotation may carry.
func TestIsEmailAddress(t *testing.T) {
	assert.True(t, isEmailAddress("app@example-project.iam.gserviceaccount.com"))
	assert.True(t, isEmailAddress("123456789-compute@developer.gserviceaccount.com"))
	assert.False(t, isEmailAddress("app"))
	assert.False(t, isEmailAddress("@example-project.iam.gserviceaccount.com"))
	assert.False(t, isEmailAddress("app@"))
	assert.False(t, isEmailAddress("a@b@c"))
	assert.False(t, isEmailAddress("app @example.com"))
}
