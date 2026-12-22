// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
)

func TestNamespaceInferred(t *testing.T) {
	const content = `apiVersion: v1
kind: Namespace
metadata: {name: declared}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: a, namespace: declared}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: b, namespace: referenced}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: c}
`
	runtime := manifestRuntime(t, manifest.WithManifestContent([]byte(content)))
	inferred := func() map[string]bool {
		root, err := k8sRoot(runtime)
		require.NoError(t, err)
		nss := root.GetNamespaces()
		require.NoError(t, nss.Error)
		out := map[string]bool{}
		for _, item := range nss.Data {
			ns := item.(*mqlK8sNamespace)
			out[ns.Name.Data] = ns.Inferred.Data
		}
		return out
	}
	assert.Equal(t, map[string]bool{"declared": false, "referenced": true, "default": true}, inferred())

	// A connection to a cluster, which reads no manifest, infers none.
	assert.False(t, namespaceInferred(struct{ shared.Connection }{runtime.Connection.(shared.Connection)}, "referenced"))
}
