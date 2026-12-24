// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cmd

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/upstream/health"
)

func TestClientStatus_ConfigFileSerialization(t *testing.T) {
	tests := []struct {
		name         string
		configFile   string
		expectKey    bool
		expectedPath string
	}{
		{
			name:         "with a config file path",
			configFile:   "/home/user/.config/mondoo/mondoo.yml",
			expectKey:    true,
			expectedPath: "/home/user/.config/mondoo/mondoo.yml",
		},
		{
			name:       "without a config file path",
			configFile: "",
			expectKey:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := json.Marshal(ClientStatus{ConfigFile: tt.configFile})
			require.NoError(t, err)

			var decoded map[string]any
			require.NoError(t, json.Unmarshal(data, &decoded))

			value, present := decoded["configFile"]
			if tt.expectKey {
				assert.True(t, present, "configFile should be present in JSON output when set")
				assert.Equal(t, tt.expectedPath, value, "configFile should round-trip the path")
			} else {
				assert.False(t, present, "configFile should be omitted from JSON output when empty")
			}
		})
	}
}

func TestReportedConfigFile(t *testing.T) {
	const path = "/home/user/.config/mondoo/mondoo.yml"

	tests := []struct {
		name           string
		loaded         bool
		configFileUsed string
		expected       string
	}{
		{
			name:           "config file loaded",
			loaded:         true,
			configFileUsed: path,
			expected:       path,
		},
		{
			// regression: viper.ConfigFileUsed() returns the autodetected
			// default path even when no file exists, so a path with loaded=false
			// must not be reported — otherwise the "Config File" line contradicts
			// the "no configuration file provided" message.
			name:           "default path present but nothing loaded",
			loaded:         false,
			configFileUsed: path,
			expected:       "",
		},
		{
			name:           "loaded without a file path (e.g. base64 config)",
			loaded:         true,
			configFileUsed: "",
			expected:       "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, reportedConfigFile(tt.loaded, tt.configFileUsed))
		})
	}
}

// Synthetic: endpoints and mirrors configured with a user name and password.
func TestStatusDropURLUserinfo(t *testing.T) {
	s := Status{
		Client: ClientStatus{
			UpdatesURL:   "https://user:pw@mirror.example.com",
			ProvidersURL: "https://user:pw@mirror.example.com/providers",
		},
		Ingest: &health.IngestStatus{Endpoint: "https://user:pw@ingest.example.com"},
	}
	s.Upstream.API.Endpoint = "https://user:pw@api.example.com"

	s.dropURLUserinfo()

	assert.Equal(t, "https://mirror.example.com", s.Client.UpdatesURL)
	assert.Equal(t, "https://mirror.example.com/providers", s.Client.ProvidersURL)
	assert.Equal(t, "https://api.example.com", s.Upstream.API.Endpoint)
	assert.Equal(t, "https://ingest.example.com", s.Ingest.Endpoint)

	assert.NotPanics(t, (&Status{}).dropURLUserinfo, "a status without an ingest probe")
}
