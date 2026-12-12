// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestBicepResourcesUnterminatedFile(t *testing.T) {
	// Synthetic: one file ends inside an open resource body; no target showed this.
	runtime := armFixtureRuntime(t, map[string]string{
		"bad.bicep":  "resource a 'Microsoft.Web/sites@2023-01-01' = {\n  name: 'a'\n\nresource b 'Microsoft.Web/sites@2023-01-01' = {\n  name: 'b'\n}\n",
		"good.bicep": "resource c 'Microsoft.Web/sites@2023-01-01' = {\n  name: 'c'\n}\n",
	})
	root, err := CreateResource(runtime, "bicep", map[string]*llx.RawData{})
	require.NoError(t, err)
	b := root.(*mqlBicep)

	files, err := b.files()
	require.NoError(t, err)
	require.Len(t, files, 2)
	for _, f := range files {
		mf := f.(*mqlBicepFile)
		_, err := mf.resources()
		if mf.Path.Data == "bad.bicep" {
			assert.True(t, errors.Is(err, llx.ErrMalformedData), "bad.bicep: %v", err)
		} else {
			assert.NoError(t, err)
		}
	}

	// The aggregate keeps the readable file's resources.
	all, err := b.resources()
	require.NoError(t, err)
	require.Len(t, all, 1)
	assert.Equal(t, "c", all[0].(*mqlBicepResource).SymbolicName.Data)
}
