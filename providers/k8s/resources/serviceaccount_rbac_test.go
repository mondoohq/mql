// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func serviceAccountByName(t *testing.T, k8s *mqlK8s, namespace, name string) *mqlK8sServiceaccount {
	t.Helper()
	sas := k8s.GetServiceaccounts()
	require.NoError(t, sas.Error)
	for i := range sas.Data {
		sa := sas.Data[i].(*mqlK8sServiceaccount)
		if sa.GetName().Data == name && sa.GetNamespace().Data == namespace {
			return sa
		}
	}
	require.FailNowf(t, "serviceaccount not found", "serviceaccount %s/%s not found", namespace, name)
	return nil
}

func TestServiceAccountRbacRollups(t *testing.T) {
	k8sObj, err := NewResource(rbacRuntime(t), "k8s", nil)
	require.NoError(t, err)
	k8s := k8sObj.(*mqlK8s)

	t.Run("cluster-admin service account", func(t *testing.T) {
		sa := serviceAccountByName(t, k8s, "default", "admin-sa")
		assert.True(t, sa.GetIsClusterAdmin().Data, "isClusterAdmin")
		assert.True(t, sa.GetCanEscalatePrivileges().Data, "canEscalatePrivileges")
		assert.True(t, sa.GetCanReadSecrets().Data, "canReadSecrets")
		assert.True(t, sa.GetHasWildcardPermissions().Data, "hasWildcardPermissions")

		// bound via a ClusterRoleBinding, not a RoleBinding
		crbs := sa.GetClusterRoleBindings()
		require.NoError(t, crbs.Error)
		assert.Len(t, crbs.Data, 1, "clusterRoleBindings")
		rbs := sa.GetRoleBindings()
		require.NoError(t, rbs.Error)
		assert.Empty(t, rbs.Data, "roleBindings")
	})

	t.Run("benign service account", func(t *testing.T) {
		sa := serviceAccountByName(t, k8s, "default", "reader-sa")
		assert.False(t, sa.GetIsClusterAdmin().Data, "isClusterAdmin")
		assert.False(t, sa.GetCanEscalatePrivileges().Data, "canEscalatePrivileges")
		assert.False(t, sa.GetCanReadSecrets().Data, "canReadSecrets")
		assert.False(t, sa.GetHasWildcardPermissions().Data, "hasWildcardPermissions")

		rbs := sa.GetRoleBindings()
		require.NoError(t, rbs.Error)
		assert.Len(t, rbs.Data, 1, "roleBindings")
	})

	t.Run("secret-reading service account via cluster role", func(t *testing.T) {
		// secret-sa is bound (via a RoleBinding) to the ClusterRole secret-reader.
		sa := serviceAccountByName(t, k8s, "default", "secret-sa")
		assert.True(t, sa.GetCanReadSecrets().Data, "canReadSecrets")
		assert.False(t, sa.GetIsClusterAdmin().Data, "isClusterAdmin")
		assert.False(t, sa.GetCanEscalatePrivileges().Data, "canEscalatePrivileges")
	})

	t.Run("privilege-escalating service account", func(t *testing.T) {
		sa := serviceAccountByName(t, k8s, "default", "binder-sa")
		assert.True(t, sa.GetCanEscalatePrivileges().Data, "canEscalatePrivileges")
		assert.False(t, sa.GetIsClusterAdmin().Data, "isClusterAdmin")
		assert.False(t, sa.GetCanReadSecrets().Data, "canReadSecrets")
	})

	t.Run("namespaced-only binding has no cluster bindings", func(t *testing.T) {
		// binder-sa is bound only via a RoleBinding, so its clusterRoleBindings
		// list is empty.
		sa := serviceAccountByName(t, k8s, "default", "binder-sa")
		crbs := sa.GetClusterRoleBindings()
		require.NoError(t, crbs.Error)
		assert.Empty(t, crbs.Data, "clusterRoleBindings")
	})
}

func TestServiceAccountRbacRollups_GroupBindings(t *testing.T) {
	// Synthetic: bindings that reach service accounts only through
	// system:serviceaccounts[:<ns>] and system:authenticated. The live case
	// (a ClusterRoleBinding to group system:serviceaccounts) was checked on
	// minikube; the fixture covers each group separately.
	k8sObj, err := NewResource(newManifestRuntime(t, "./testdata/rbac-group-bindings.yaml"), "k8s", nil)
	require.NoError(t, err)
	k8s := k8sObj.(*mqlK8s)

	t.Run("namespace service-account group grants cluster-admin", func(t *testing.T) {
		sa := serviceAccountByName(t, k8s, "team-a", "app")
		assert.True(t, sa.GetIsClusterAdmin().Data, "isClusterAdmin")
		assert.True(t, sa.GetHasWildcardPermissions().Data, "hasWildcardPermissions")
		crbs := sa.GetClusterRoleBindings()
		require.NoError(t, crbs.Error)
		names := []string{}
		for _, c := range crbs.Data {
			names = append(names, c.(*mqlK8sRbacClusterrolebinding).GetName().Data)
		}
		assert.ElementsMatch(t, []string{"team-a-admins", "authenticated-binders"}, names)
	})

	t.Run("other namespace's group does not apply", func(t *testing.T) {
		sa := serviceAccountByName(t, k8s, "team-b", "app")
		assert.False(t, sa.GetIsClusterAdmin().Data, "isClusterAdmin")
		assert.False(t, sa.GetHasWildcardPermissions().Data, "hasWildcardPermissions")
	})

	t.Run("all service accounts group", func(t *testing.T) {
		sa := serviceAccountByName(t, k8s, "team-b", "app")
		assert.True(t, sa.GetCanReadSecrets().Data, "canReadSecrets")
		rbs := sa.GetRoleBindings()
		require.NoError(t, rbs.Error)
		require.Len(t, rbs.Data, 1)
		assert.Equal(t, "all-sa-secrets", rbs.Data[0].(*mqlK8sRbacRolebinding).GetName().Data)
	})

	t.Run("authenticated group", func(t *testing.T) {
		sa := serviceAccountByName(t, k8s, "team-b", "app")
		assert.True(t, sa.GetCanEscalatePrivileges().Data, "canEscalatePrivileges")
	})
}
