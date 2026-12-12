// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: `mql run cloudformation <dir>` used to fail with a bare
// "read <dir>: is a directory".
func TestCloudformationRejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	asset := &inventory.Asset{Connections: []*inventory.Config{{
		Options: map[string]string{"path": dir},
	}}}
	_, err := NewCloudformationConnection(0, asset, &inventory.Config{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is a directory, the cloudformation provider reads a single template file")
	assert.False(t, plugin.IsNoMatchError(err), err)
}

// Synthetic: CloudFormation's own limit is 1 MB; a file far above it is not a
// template and is not read. A sparse file keeps the test cheap.
func TestCloudformationSkipsOversizedFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "big.yaml")
	f, err := os.Create(path)
	require.NoError(t, err)
	_, err = f.WriteString("AWSTemplateFormatVersion: '2010-09-09'\n")
	require.NoError(t, err)
	require.NoError(t, f.Truncate(maxTemplateSize+1))
	require.NoError(t, f.Close())

	asset := &inventory.Asset{Connections: []*inventory.Config{{
		Options: map[string]string{"path": path},
	}}}
	_, err = NewCloudformationConnection(0, asset, &inventory.Config{})
	require.Error(t, err)
	assert.True(t, plugin.IsNoMatchError(err), err)
}

func TestHasTemplateMarker(t *testing.T) {
	tests := map[string]bool{
		// Synthetic: top-level keys, plain and quoted, YAML and JSON.
		"AWSTemplateFormatVersion: '2010-09-09'\n": true,
		"---\nResources:\n":                        true,
		"'Outputs' :\n":                            true,
		"\xef\xbb\xbfResources:\n":                 true,
		"{\n  \"Resources\": {}\n}":                true,
		"  {\"Parameters\":{}}":                    true,
		// Synthetic: YAML flow mappings with plain and single-quoted keys,
		// and explicit block keys.
		"{Resources: {B: {Type: AWS::S3::Bucket}}}":   true,
		"{'Resources': {B: {Type: AWS::S3::Bucket}}}": true,
		"{ AWSTemplateFormatVersion : 2010-09-09 }":   true,
		"? Resources\n: B: {Type: AWS::S3::Bucket}\n": true,
		"? 'Outputs' : {}\n":                          true,
		"Resources\nkind: Pod\n":                      false,
		"{\"ResourcesList\": []}":                     false,
		// Synthetic: the words, but not as a top-level key.
		"# Resources: none\nkind: Pod\n":                      false,
		"spec:\n  Resources:\n    cpu: 1\n":                   false,
		"description: Resources: the CPU and memory\n":        false,
		"ResourcesList: []\n":                                 false,
		"{\"name\": \"app\", \"description\": \"Resources\"}": false,
	}
	for body, want := range tests {
		assert.Equal(t, want, hasTemplateMarker([]byte(body)), "%q", body)
	}
}

// Synthetic: a template cloned from git sits in a temporary directory; its
// path is reported relative to the repository.
func TestDisplayPath(t *testing.T) {
	root := filepath.Join(t.TempDir(), "clone")
	conn := &CloudformationConnection{path: filepath.Join(root, "stacks", "app.yaml"), cloneRoot: root}
	assert.Equal(t, "stacks/app.yaml", conn.DisplayPath())

	conn = &CloudformationConnection{path: "/work/app.yaml"}
	assert.Equal(t, "/work/app.yaml", conn.DisplayPath())

	conn = &CloudformationConnection{path: "/elsewhere/app.yaml", cloneRoot: root}
	assert.Equal(t, "/elsewhere/app.yaml", conn.DisplayPath())
}

// Synthetic: the flow and explicit-key forms of a template connect.
func TestCloudformationAcceptsFlowAndExplicitKeyTemplates(t *testing.T) {
	for _, body := range []string{
		"{Resources: {B: {Type: AWS::S3::Bucket}}}\n",
		"{'Resources': {B: {Type: AWS::S3::Bucket}}}\n",
		"? Resources\n: B:\n    Type: AWS::S3::Bucket\n",
	} {
		path := filepath.Join(t.TempDir(), "stack.yaml")
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
		asset := &inventory.Asset{Connections: []*inventory.Config{{
			Options: map[string]string{"path": path},
		}}}
		_, err := NewCloudformationConnection(0, asset, &inventory.Config{})
		assert.NoError(t, err, "%q", body)
	}
}

// Synthetic: the AWS::LanguageExtensions short forms rain does not wrap.
func TestParseTemplateWrapsLanguageExtensionTags(t *testing.T) {
	tpl, err := parseTemplate([]byte("Outputs:\n  N:\n    Value: !Length [a, b]\n  J:\n    Value: !ToJsonString {k: v}\n  R:\n    Value: !Ref X\n"))
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, tpl.Node.Content[0].Decode(&doc))
	outputs := doc["Outputs"].(map[string]any)
	assert.Equal(t, map[string]any{"Fn::Length": []any{"a", "b"}}, outputs["N"].(map[string]any)["Value"])
	assert.Equal(t, map[string]any{"Fn::ToJsonString": map[string]any{"k": "v"}}, outputs["J"].(map[string]any)["Value"])
	assert.Equal(t, map[string]any{"Ref": "X"}, outputs["R"].(map[string]any)["Value"])
}
