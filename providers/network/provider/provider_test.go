// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

func TestParseTarget(t *testing.T) {
	testCases := []struct {
		name           string
		target         string
		expectedHost   string
		expectedPort   int
		expectedScheme string
		expectedPath   string
		expectError    bool
	}{
		{
			name:           "Normal HTTP URL",
			target:         "http://example.com/path",
			expectedHost:   "example.com",
			expectedPort:   80,
			expectedScheme: "http",
			expectedPath:   "/path",
			expectError:    false,
		},
		{
			name:           "Normal HTTPS URL",
			target:         "https://example.com",
			expectedHost:   "example.com",
			expectedPort:   443,
			expectedScheme: "https",
			expectedPath:   "",
			expectError:    false,
		},
		{
			name:           "URL without scheme",
			target:         "example.com",
			expectedHost:   "example.com",
			expectedPort:   0,
			expectedScheme: "",
			expectedPath:   "",
			expectError:    false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			host, port, scheme, path, err := parseTarget(tc.target)

			if tc.expectError {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tc.expectedHost, host)
				assert.Equal(t, tc.expectedPort, port)
				assert.Equal(t, tc.expectedScheme, scheme)
				assert.Equal(t, tc.expectedPath, path)
			}
		})
	}
}

// TestParseCLIDiscover: --discover reaches the connection, so none scans a
// domain alone. It was dropped, and every scan of a name discovered its hosts.
func TestParseCLIDiscover(t *testing.T) {
	srv := &Service{}

	res, err := srv.ParseCLI(&plugin.ParseCLIReq{Connector: "host", Args: []string{"example.com"}})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Nil(t, conf.Discover, "no flag: no discovery on the connection, which means auto")
	assert.True(t, discoversHosts(conf))

	res, err = srv.ParseCLI(&plugin.ParseCLIReq{
		Connector: "host",
		Args:      []string{"example.com"},
		Flags: map[string]*llx.Primitive{
			"discover": llx.ArrayPrimitive([]*llx.Primitive{llx.StringPrimitive("none")}, types.String),
		},
	})
	require.NoError(t, err)
	conf = res.Asset.Connections[0]
	require.NotNil(t, conf.Discover)
	assert.Equal(t, []string{"none"}, conf.Discover.Targets)
	assert.False(t, discoversHosts(conf), "none: the domain alone")
}
