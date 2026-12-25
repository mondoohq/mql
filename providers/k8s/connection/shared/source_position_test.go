// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package shared

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildManifestPositionIndex(t *testing.T) {
	manifest := []byte(`apiVersion: v1
kind: Namespace
metadata:
  name: web
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: settings
  namespace: web
data:
  key: value
---
apiVersion: v1
kind: List
items:
  - apiVersion: v1
    kind: Service
    metadata:
      name: frontend
      namespace: web
---
apiVersion: v1
kind: ConfigMap
metadata:
  namespace: web
`)

	index := BuildManifestPositionIndex(manifest, "deploy/web.yaml", nil)

	assert.Equal(t, map[PositionKey]SourcePosition{
		{ObjectID: "namespace:web", Occurrence: 1}:          {Path: "deploy/web.yaml", StartLine: 1, EndLine: 4},
		{ObjectID: "configmap:web:settings", Occurrence: 1}: {Path: "deploy/web.yaml", StartLine: 6, EndLine: 12},
		{ObjectID: "service:web:frontend", Occurrence: 1}:   {Path: "deploy/web.yaml", StartLine: 17, EndLine: 21},
	}, index, "a List is expanded to its items, and a document without a name is skipped")
}

func TestBuildManifestPositionIndex_Empty(t *testing.T) {
	assert.Empty(t, BuildManifestPositionIndex(nil, "x.yaml", nil))
}

func TestLoadManifestFiles_Directory(t *testing.T) {
	dir := "../../resources/testdata/source-context"
	files, err := LoadManifestFiles(dir)
	require.NoError(t, err)
	require.Len(t, files, 2)

	for i, name := range []string{"a.yaml", "b.yaml"} {
		assert.Equal(t, filepath.Join(dir, name), files[i].Path)
		assert.Contains(t, string(files[i].Content), "name: web-"+name[:1])
	}

	// The merged stream is what the parser reads; it keeps the separator
	// between files.
	merged := string(MergeManifests(files))
	assert.Equal(t, string(files[0].Content)+"\n---\n"+string(files[1].Content)+"\n---\n", merged)
}

func TestBuildManifestPositionIndex_RepeatedObject(t *testing.T) {
	index := BuildManifestPositionIndex([]byte("kind: Pod\nmetadata: {name: a}\n---\nkind: Pod\nmetadata: {name: a}\n"), "a.yaml", nil)
	assert.Equal(t, map[PositionKey]SourcePosition{
		{ObjectID: "pod:a", Occurrence: 1}: {Path: "a.yaml", StartLine: 1, EndLine: 2},
		{ObjectID: "pod:a", Occurrence: 2}: {Path: "a.yaml", StartLine: 4, EndLine: 5},
	}, index)
}
