// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestReferenceTo(t *testing.T) {
	tests := []struct {
		name                      string
		apiVersion, kind, refName string
		wantKind, wantGroup       string
		want                      bool
	}{
		// Synthetic: the shapes the replicaset and deployment controllers write.
		{"apps replicaset", "apps/v1", "ReplicaSet", "web-5d4", "ReplicaSet", "apps", true},
		{"batch job", "batch/v1", "Job", "backup-1", "Job", "batch", true},
		// Synthetic: the kubelet's owner reference on a mirror pod.
		{"core node", "v1", "Node", "n1", "Node", "", true},
		// Synthetic: a Deployment kind served by a CRD group is not an apps Deployment.
		{"same kind other group", "example.com/v1", "Deployment", "web", "Deployment", "apps", false},
		{"other kind", "apps/v1", "StatefulSet", "web", "Deployment", "apps", false},
		{"no name", "apps/v1", "Deployment", "", "Deployment", "apps", false},
		{"malformed apiVersion", "a/b/c", "Deployment", "web", "Deployment", "apps", false},
		// Synthetic: a hand-written manifest reference without apiVersion matches on kind.
		{"no apiVersion", "", "Deployment", "web", "Deployment", "apps", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, referenceTo(tt.apiVersion, tt.kind, tt.refName, tt.wantKind, tt.wantGroup))
		})
	}
}

func testDeployment(namespace, name, uid string) *mqlK8sDeployment {
	return &mqlK8sDeployment{
		Namespace: plugin.TValue[string]{Data: namespace, State: plugin.StateIsSet},
		Name:      plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
		Uid:       plugin.TValue[string]{Data: uid, State: plugin.StateIsSet},
	}
}

func TestLookupByName(t *testing.T) {
	prod := testDeployment("prod", "web", "uid-prod")
	dev := testDeployment("dev", "web", "uid-dev")
	noUID := testDeployment("stage", "web", "")
	root := &mqlK8s{}
	list := func(*mqlK8s) *plugin.TValue[[]any] {
		return &plugin.TValue[[]any]{Data: []any{prod, dev, noUID}, State: plugin.StateIsSet}
	}
	nsOf := func(d *mqlK8sDeployment) string { return d.Namespace.Data }
	lookup := func(ns, name, uid string) *mqlK8sDeployment {
		got, err := lookupByName(root, "Deployment.apps", list, nsOf, ns, name, uid)
		require.NoError(t, err)
		return got
	}

	// Synthetic: the owner is looked up in the owning object's namespace.
	assert.Same(t, dev, lookup("dev", "web", "uid-dev"))
	assert.Same(t, prod, lookup("prod", "web", "uid-prod"))
	// Synthetic: an owner deleted and recreated under the same name has a new uid.
	assert.Nil(t, lookup("prod", "web", "uid-old"))
	// Synthetic: a reference without uid matches on namespace and name.
	assert.Same(t, prod, lookup("prod", "web", ""))
	// Synthetic: a manifest object without uid matches any reference uid.
	assert.Same(t, noUID, lookup("stage", "web", "uid-any"))
	assert.Nil(t, lookup("other", "web", ""))
	assert.Nil(t, lookup("prod", "gone", ""))
}

func TestLookupByNameClusterScoped(t *testing.T) {
	node := &mqlK8sNode{
		Name: plugin.TValue[string]{Data: "n1", State: plugin.StateIsSet},
		Uid:  plugin.TValue[string]{Data: "uid-n1", State: plugin.StateIsSet},
	}
	root := &mqlK8s{}
	list := func(*mqlK8s) *plugin.TValue[[]any] {
		return &plugin.TValue[[]any]{Data: []any{node}, State: plugin.StateIsSet}
	}
	// Synthetic: a mirror pod in kube-system names its node; the node has no namespace.
	got, err := lookupByName[*mqlK8sNode](root, "Node.", list, nil, "kube-system", "n1", "uid-n1")
	require.NoError(t, err)
	assert.Same(t, node, got)

	got, err = lookupByName[*mqlK8sNode](root, "Node.", list, nil, "kube-system", "n1", "uid-other")
	require.NoError(t, err)
	assert.Nil(t, got)
}

func TestCustomResourceGroup(t *testing.T) {
	assert.Equal(t, "cert-manager.io", customResourceGroup("cert-manager.io/v1"))
	assert.Equal(t, "gateway.networking.k8s.io", customResourceGroup("gateway.networking.k8s.io/v1"))
	// Synthetic: built-in groups have no dot, so no custom resource lookup runs.
	assert.Equal(t, "", customResourceGroup("apps/v1"))
	assert.Equal(t, "", customResourceGroup("v1"))
	assert.Equal(t, "", customResourceGroup(""))
	assert.Equal(t, "", customResourceGroup("a/b/c"))
}

func testOwnerCustomResource(apiVersion, kind, namespace, name, uid string) *mqlK8sCustomresource {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion(apiVersion)
	u.SetKind(kind)
	u.SetNamespace(namespace)
	u.SetName(name)
	cr := &mqlK8sCustomresource{
		Kind:      plugin.TValue[string]{Data: kind, State: plugin.StateIsSet},
		Namespace: plugin.TValue[string]{Data: namespace, State: plugin.StateIsSet},
		Name:      plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
		Uid:       plugin.TValue[string]{Data: uid, State: plugin.StateIsSet},
	}
	cr.obj = u
	return cr
}

func TestMatchesCustomResource(t *testing.T) {
	// Synthetic: a cert-manager Certificate owning its Secret.
	ref := metav1.OwnerReference{APIVersion: "cert-manager.io/v1", Kind: "Certificate", Name: "tls", UID: "uid-c"}
	cert := testOwnerCustomResource("cert-manager.io/v1", "Certificate", "prod", "tls", "uid-c")
	assert.True(t, matchesCustomResource(ref, "prod", "cert-manager.io", cert))
	// Synthetic: same name in another namespace.
	assert.False(t, matchesCustomResource(ref, "dev", "cert-manager.io", cert))
	// Synthetic: same kind and name served by another group.
	other := testOwnerCustomResource("example.com/v1", "Certificate", "prod", "tls", "uid-c")
	assert.False(t, matchesCustomResource(ref, "prod", "cert-manager.io", other))
	// Synthetic: owner recreated under the same name.
	stale := testOwnerCustomResource("cert-manager.io/v1", "Certificate", "prod", "tls", "uid-new")
	assert.False(t, matchesCustomResource(ref, "prod", "cert-manager.io", stale))
	// Synthetic: a cluster-scoped owner matches from any namespace.
	clusterRef := metav1.OwnerReference{APIVersion: "cert-manager.io/v1", Kind: "ClusterIssuer", Name: "le"}
	issuer := testOwnerCustomResource("cert-manager.io/v1", "ClusterIssuer", "", "le", "uid-i")
	assert.True(t, matchesCustomResource(clusterRef, "prod", "cert-manager.io", issuer))
}
