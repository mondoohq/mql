// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rbacv1 "k8s.io/api/rbac/v1"
)

func clusterRoleBindingByName(t *testing.T, k8s *mqlK8s, name string) *mqlK8sRbacClusterrolebinding {
	t.Helper()
	bindings := k8s.GetClusterrolebindings()
	require.NoError(t, bindings.Error)
	for i := range bindings.Data {
		b := bindings.Data[i].(*mqlK8sRbacClusterrolebinding)
		if b.GetName().Data == name {
			return b
		}
	}
	require.FailNowf(t, "clusterrolebinding not found", "clusterrolebinding %q not found", name)
	return nil
}

func roleBindingByName(t *testing.T, k8s *mqlK8s, name string) *mqlK8sRbacRolebinding {
	t.Helper()
	bindings := k8s.GetRolebindings()
	require.NoError(t, bindings.Error)
	for i := range bindings.Data {
		b := bindings.Data[i].(*mqlK8sRbacRolebinding)
		if b.GetName().Data == name {
			return b
		}
	}
	require.FailNowf(t, "rolebinding not found", "rolebinding %q not found", name)
	return nil
}

func TestRbacRoleGrantsClusterAdmin(t *testing.T) {
	k8sObj, err := NewResource(rbacRuntime(t), "k8s", nil)
	require.NoError(t, err)
	k8s := k8sObj.(*mqlK8s)

	assert.True(t, clusterRoleByName(t, k8s, "wildcard-admin").GetGrantsClusterAdmin().Data, "wildcard-admin")
	assert.False(t, clusterRoleByName(t, k8s, "secret-reader").GetGrantsClusterAdmin().Data, "secret-reader")
	// A role that escalates but isn't a full wildcard is not cluster-admin.
	assert.False(t, clusterRoleByName(t, k8s, "escalator").GetGrantsClusterAdmin().Data, "escalator")
	assert.False(t, roleByName(t, k8s, "binder").GetGrantsClusterAdmin().Data, "binder")
}

// TestRbacClusterRoleBindingRollups checks that a ClusterRoleBinding surfaces
// the danger of the ClusterRole it grants.
func TestRbacClusterRoleBindingRollups(t *testing.T) {
	k8sObj, err := NewResource(rbacRuntime(t), "k8s", nil)
	require.NoError(t, err)
	k8s := k8sObj.(*mqlK8s)

	b := clusterRoleBindingByName(t, k8s, "admin-binding")
	assert.True(t, b.GetGrantsClusterAdmin().Data, "grantsClusterAdmin")
	assert.True(t, b.GetHasWildcardRule().Data, "hasWildcardRule")
	assert.True(t, b.GetAllowsPrivilegeEscalation().Data, "allowsPrivilegeEscalation")
	assert.True(t, b.GetCanReadSecrets().Data, "canReadSecrets")
}

// TestRbacRoleBindingRollups checks the rollups for RoleBindings that reference
// a namespaced Role and ones that reference a ClusterRole.
func TestRbacRoleBindingRollups(t *testing.T) {
	k8sObj, err := NewResource(rbacRuntime(t), "k8s", nil)
	require.NoError(t, err)
	k8s := k8sObj.(*mqlK8s)

	t.Run("benign role binding", func(t *testing.T) {
		b := roleBindingByName(t, k8s, "reader-binding")
		assert.False(t, b.GetGrantsClusterAdmin().Data, "grantsClusterAdmin")
		assert.False(t, b.GetHasWildcardRule().Data, "hasWildcardRule")
		assert.False(t, b.GetAllowsPrivilegeEscalation().Data, "allowsPrivilegeEscalation")
		assert.False(t, b.GetCanReadSecrets().Data, "canReadSecrets")
	})

	t.Run("role binding to escalating role", func(t *testing.T) {
		b := roleBindingByName(t, k8s, "binder-binding")
		assert.True(t, b.GetAllowsPrivilegeEscalation().Data, "allowsPrivilegeEscalation")
		assert.False(t, b.GetGrantsClusterAdmin().Data, "grantsClusterAdmin")
		assert.False(t, b.GetCanReadSecrets().Data, "canReadSecrets")
	})

	t.Run("role binding referencing a cluster role", func(t *testing.T) {
		// secret-binding -> ClusterRole secret-reader, resolved via the
		// clusterRole() path.
		b := roleBindingByName(t, k8s, "secret-binding")
		assert.True(t, b.GetCanReadSecrets().Data, "canReadSecrets")
		assert.False(t, b.GetGrantsClusterAdmin().Data, "grantsClusterAdmin")
		assert.False(t, b.GetAllowsPrivilegeEscalation().Data, "allowsPrivilegeEscalation")
	})
}

// refusalConnection is a connection to a live API server, which reports the
// kinds it refused to list.
type refusalConnection struct {
	*stubConnection
	refused string
}

func (c refusalConnection) ListRefusal(kind string) error {
	if kind == c.refused {
		return errors.New(kind + " is forbidden")
	}
	return nil
}

// Synthetic: a manifest that binds the built-in cluster-admin role without
// declaring it, and one that binds a role nobody declares.
func TestUnlistedClusterRoleRules(t *testing.T) {
	k8sObj, err := NewResource(newManifestRuntime(t, "./testdata/rbac-builtin-role.yaml"), "k8s", nil)
	require.NoError(t, err)
	k8s := k8sObj.(*mqlK8s)

	admin := clusterRoleBindingByName(t, k8s, "deployer-admin")
	assert.Nil(t, admin.GetClusterRole().Data, "the manifest does not declare the role")
	assert.True(t, admin.GetGrantsClusterAdmin().Data, "deployer-admin")
	assert.False(t, clusterRoleBindingByName(t, k8s, "unknown-role").GetGrantsClusterAdmin().Data, "unknown-role")
	assert.True(t, serviceAccountByName(t, k8s, "ci", "deployer").GetIsClusterAdmin().Data, "isClusterAdmin")

	ref := rbacv1.RoleRef{Kind: "ClusterRole", Name: "cluster-admin"}
	live := stubRuntime(nil)
	live.Connection = refusalConnection{stubConnection: &stubConnection{}}
	assert.Empty(t, unlistedClusterRoleRules(live, ref), "a live cluster that listed its roles has deleted it")
	live.Connection = refusalConnection{stubConnection: &stubConnection{}, refused: "clusterroles"}
	assert.True(t, rbacGrantsClusterAdmin(unlistedClusterRoleRules(live, ref)), "a live cluster that refused the list")
}
