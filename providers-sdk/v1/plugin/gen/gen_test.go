// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package gen

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestWritePlatformList(t *testing.T) {
	fs = afero.NewMemMapFs()
	conf := &plugin.Provider{
		Name: "example",
		Platforms: []*plugin.PlatformInfo{
			{Name: "example-org", Title: "Example Organization", Family: []string{"example"}, Kind: []string{"api"}, Runtime: []string{"example"}},
			{Name: "example-user"},
		},
	}

	require.NoError(t, writePlatformList("plugin", conf))

	data, err := afero.ReadFile(fs, "plugin/resources/example.platforms.json")
	require.NoError(t, err)
	assert.Equal(t, `{
  "provider": "example",
  "platforms": [
    {
      "name": "example-org",
      "title": "Example Organization",
      "family": [
        "example"
      ],
      "kind": [
        "api"
      ],
      "runtime": [
        "example"
      ]
    },
    {
      "name": "example-user"
    }
  ]
}
`, string(data))
}

func TestWritePlatformList_NoPlatforms(t *testing.T) {
	fs = afero.NewMemMapFs()

	require.NoError(t, writePlatformList("plugin", &plugin.Provider{Name: "example"}))

	data, err := afero.ReadFile(fs, "plugin/resources/example.platforms.json")
	require.NoError(t, err)
	assert.Equal(t, "{\n  \"provider\": \"example\"\n}\n", string(data))
}
