// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseBicepConfig(t *testing.T) {
	// Synthetic: built from the documented bicepconfig.json keys, with line
	// and block comments, which Bicep CLI 0.46.1 accepts (measured
	// 2026-12-10 with `bicep build` next to a commented config).
	data := []byte(`{
  // Registry aliases
  "moduleAliases": {
    "br": {
      "public": { "registry": "mcr.microsoft.com", "modulePath": "bicep" } // "//" in a comment
    },
    "ts": {
      "CoreSpecs": { "subscription": "00000000-0000-0000-0000-000000000000", "resourceGroup": "specs" }
    }
  },
  /* Linter settings */
  "analyzers": {
    "core": {
      "enabled": true,
      "rules": {
        "no-unused-params": { "level": "warning" },
        "outputs-should-not-contain-secrets": { "level": "error" },
        "no-hardcoded-env-urls": { "level": "off", "disallowedhosts": ["management.core.windows.net"] },
        "no-level": { "disallowedhosts": [] },
        "not-an-object": "error"
      }
    }
  },
  "experimentalFeaturesEnabled": {
    "extensibility": true,
    "assertions": false,
    "notABool": "yes"
  },
  "extensions": {
    "graph": "br:mcr.microsoft.com/bicep/extensions/microsoftgraph/v1.0:0.1.8-preview", // trailing
    "kubernetes": "builtin:",
    "commentInString": "br:example.io/a//b:1.0 /* not a comment */"
  }
}`)
	cfg, err := parseBicepConfig(data)
	require.NoError(t, err)

	assert.True(t, cfg.linterEnabled)
	assert.Equal(t, map[string]string{
		"no-unused-params":                   "warning",
		"outputs-should-not-contain-secrets": "error",
		"no-hardcoded-env-urls":              "off",
	}, cfg.analyzerRules)
	assert.Equal(t, map[string]bool{"extensibility": true, "assertions": false}, cfg.experimentalFeatures)
	assert.Equal(t, map[string]string{
		"graph":           "br:mcr.microsoft.com/bicep/extensions/microsoftgraph/v1.0:0.1.8-preview",
		"kubernetes":      "builtin:",
		"commentInString": "br:example.io/a//b:1.0 /* not a comment */",
	}, cfg.extensions)

	aliases, ok := cfg.moduleAliases.(map[string]any)
	require.True(t, ok)
	br := aliases["br"].(map[string]any)
	public := br["public"].(map[string]any)
	assert.Equal(t, "mcr.microsoft.com", public["registry"])
	assert.Equal(t, "bicep", public["modulePath"])
	ts := aliases["ts"].(map[string]any)
	assert.Equal(t, "specs", ts["CoreSpecs"].(map[string]any)["resourceGroup"])
}

func TestParseBicepConfigDefaults(t *testing.T) {
	// Synthetic: an empty configuration keeps the Bicep defaults.
	cfg, err := parseBicepConfig([]byte(`{}`))
	require.NoError(t, err)
	assert.True(t, cfg.linterEnabled, "the linter is on unless disabled")
	assert.Nil(t, cfg.moduleAliases)
	assert.Empty(t, cfg.analyzerRules)
	assert.Empty(t, cfg.experimentalFeatures)
	assert.Empty(t, cfg.extensions)
}

func TestParseBicepConfigLinterDisabled(t *testing.T) {
	// Synthetic: the linter switched off.
	cfg, err := parseBicepConfig([]byte(`{"analyzers":{"core":{"enabled":false}}}`))
	require.NoError(t, err)
	assert.False(t, cfg.linterEnabled)
}

func TestParseBicepConfigLegacyProviders(t *testing.T) {
	// Synthetic: the older `providers` key, and a name declared under both
	// keys, where `extensions` wins.
	cfg, err := parseBicepConfig([]byte(`{
  "providers": { "k8s": "builtin:", "graph": "br:old/graph:1.0" },
  "extensions": { "graph": "br:new/graph:2.0" }
}`))
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"k8s": "builtin:", "graph": "br:new/graph:2.0"}, cfg.extensions)
}

func TestParseBicepConfigNonStringExtension(t *testing.T) {
	// Synthetic: an extension value that is not a string keeps its JSON text.
	cfg, err := parseBicepConfig([]byte(`{"extensions":{"custom":{"source":"x"}}}`))
	require.NoError(t, err)
	assert.Equal(t, `{"source":"x"}`, cfg.extensions["custom"])
}

func TestParseBicepConfigMalformed(t *testing.T) {
	// Synthetic: input Bicep itself refuses. The trailing comma is measured:
	// Bicep CLI 0.46.1 (2026-12-10) fails with BCP271 "The JSON object
	// contains a trailing comma at the end which is not supported".
	for _, data := range []string{
		`{"analyzers": {"core": {"enabled": true,}}}`,
		`{"a": 1} /* unterminated`,
		`{"moduleAliases": `,
		`not json`,
		`{"analyzers": "core"}`,
	} {
		_, err := parseBicepConfig([]byte(data))
		assert.Error(t, err, data)
	}
}

func TestStripJSONComments(t *testing.T) {
	// Synthetic: comment markers in and out of strings, escaped quotes, and an
	// unterminated block comment.
	cases := []struct{ in, want string }{
		{"{\"a\": 1} // c\n", "{\"a\": 1}     \n"},
		{"{/* x\ny */\"a\": 1}", "{    \n    \"a\": 1}"},
		{`{"a": "//not", "b": "/*not*/"}`, `{"a": "//not", "b": "/*not*/"}`},
		{`{"a": "q\"//"} //c`, `{"a": "q\"//"}    `},
		{"1 /* open", "1 /* open"},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, string(stripJSONComments([]byte(tc.in))), tc.in)
	}
}
