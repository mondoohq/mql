// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/bicep/connection"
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

func TestNewMqlBicepFileCachedDoesNotReparse(t *testing.T) {
	// Synthetic: a file reached a second time is not parsed again.
	var src strings.Builder
	for i := 0; i < 200; i++ {
		src.WriteString("resource r" + strconv.Itoa(i) + " 'Microsoft.Web/sites@2023-01-01' = {\n  name: 'n'\n  properties: { a: 1 }\n}\n")
	}
	runtime := armFixtureRuntime(t, map[string]string{"main.bicep": src.String()})
	conn := runtime.Connection.(*connection.BicepConnection)
	f := conn.BicepFiles()[0]

	first, err := newMqlBicepFile(runtime, f)
	require.NoError(t, err)
	allocs := testing.AllocsPerRun(5, func() {
		again, err := newMqlBicepFile(runtime, f)
		require.NoError(t, err)
		require.Same(t, first, again)
	})
	// Parsing this file allocates thousands of times; a cache hit only builds
	// the lookup key.
	assert.Less(t, allocs, float64(20))
}
