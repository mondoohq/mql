// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	kustomizeTypes "sigs.k8s.io/kustomize/api/types"
)

// Synthetic: a JSON6902 value whose map has an unquoted integer key, as in a
// ConfigMap's data. The key reads as a string and the value serializes.
func TestDecodeJSON6902_IntegerMapKeys(t *testing.T) {
	patch := &kustomizeTypes.Patch{Patch: "- op: add\n  path: /data\n  value:\n    404: not found\n    nested:\n      500: error\n"}
	p, err := newMqlKustomizePatch(newTestRuntime(), t.TempDir(), 0, patch, hintNone)
	require.NoError(t, err)
	ops, err := p.operations()
	require.NoError(t, err)
	require.Len(t, ops, 1)
	op := ops[0].(*mqlKustomizePatchOperation)
	assert.Equal(t, map[string]any{"404": "not found", "nested": map[string]any{"500": "error"}}, op.Value.Data)
	assert.Empty(t, llx.DictData(op.Value.Data).Result().Error)
}

// Synthetic: a remote patch is reported by its path, with no content and no
// operations, and nothing is fetched.
func TestNewMqlKustomizePatch_RemotePath(t *testing.T) {
	srv := failOnRequest(t)
	p, err := newMqlKustomizePatch(newTestRuntime(), t.TempDir(), 0, &kustomizeTypes.Patch{Path: srv.URL + "/p.yaml"}, hintNone)
	require.NoError(t, err)
	assert.Equal(t, srv.URL+"/p.yaml", p.Path.Data)
	assert.Empty(t, p.Content.Data)
	ops, err := p.operations()
	require.NoError(t, err)
	assert.Empty(t, ops)
}
