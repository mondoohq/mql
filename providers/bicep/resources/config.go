// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/json"

	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
)

// bicepConfig is the part of a `bicepconfig.json` that bicep.config exposes.
type bicepConfig struct {
	moduleAliases        any
	linterEnabled        bool
	analyzerRules        map[string]string
	experimentalFeatures map[string]bool
	extensions           map[string]string
}

// bicepConfigJSON mirrors the bicepconfig.json keys bicep.config reads. Values
// whose shape varies or that a hand-edited file may get wrong are kept raw and
// decoded one entry at a time, so a single odd entry doesn't hide the rest.
type bicepConfigJSON struct {
	ModuleAliases json.RawMessage `json:"moduleAliases"`
	Analyzers     struct {
		Core struct {
			Enabled *bool                      `json:"enabled"`
			Rules   map[string]json.RawMessage `json:"rules"`
		} `json:"core"`
	} `json:"analyzers"`
	ExperimentalFeaturesEnabled map[string]json.RawMessage `json:"experimentalFeaturesEnabled"`
	Extensions                  map[string]json.RawMessage `json:"extensions"`
	// Providers is the name the extensions map had before Bicep renamed
	// provider to extension.
	Providers map[string]json.RawMessage `json:"providers"`
}

// parseBicepConfig decodes a bicepconfig.json. Bicep reads the file as JSON
// with `//` and `/* */` comments, so those are blanked first. Like Bicep, it
// rejects trailing commas.
func parseBicepConfig(data []byte) (*bicepConfig, error) {
	var raw bicepConfigJSON
	if err := json.Unmarshal(stripJSONComments(data), &raw); err != nil {
		return nil, err
	}

	cfg := &bicepConfig{
		linterEnabled:        true,
		analyzerRules:        map[string]string{},
		experimentalFeatures: map[string]bool{},
		extensions:           map[string]string{},
	}

	if len(raw.ModuleAliases) > 0 {
		var aliases any
		if err := json.Unmarshal(raw.ModuleAliases, &aliases); err != nil {
			return nil, err
		}
		dict, err := convert.JsonToDict(aliases)
		if err != nil {
			return nil, err
		}
		cfg.moduleAliases = dict
	}

	if raw.Analyzers.Core.Enabled != nil {
		cfg.linterEnabled = *raw.Analyzers.Core.Enabled
	}
	for rule, v := range raw.Analyzers.Core.Rules {
		var r struct {
			Level string `json:"level"`
		}
		if err := json.Unmarshal(v, &r); err != nil || r.Level == "" {
			continue
		}
		cfg.analyzerRules[rule] = r.Level
	}

	for feature, v := range raw.ExperimentalFeaturesEnabled {
		var enabled bool
		if err := json.Unmarshal(v, &enabled); err != nil {
			continue
		}
		cfg.experimentalFeatures[feature] = enabled
	}

	// The older `providers` key is read first so `extensions` wins for a name
	// both declare.
	for _, m := range []map[string]json.RawMessage{raw.Providers, raw.Extensions} {
		for name, v := range m {
			cfg.extensions[name] = extensionSource(v)
		}
	}

	return cfg, nil
}

// stripJSONComments returns data with every `//` line comment and `/* */`
// block comment replaced by spaces. Comment markers inside JSON strings are
// left alone, and so is an unterminated block comment. Newlines are kept, so
// a JSON syntax error still reports the line it is on.
func stripJSONComments(data []byte) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	inStr := false
	for i := 0; i < len(out); i++ {
		c := out[i]
		switch {
		case inStr:
			switch c {
			case '\\':
				i++
			case '"':
				inStr = false
			}
		case c == '"':
			inStr = true
		case c == '/' && i+1 < len(out) && out[i+1] == '/':
			for ; i < len(out) && out[i] != '\n'; i++ {
				out[i] = ' '
			}
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			end := bytes.Index(out[i+2:], []byte("*/"))
			if end < 0 {
				// Unterminated: left in place, so the JSON decode fails on
				// it the way Bicep does.
				return out
			}
			stop := i + 2 + end + 2
			for j := i; j < stop; j++ {
				if out[j] != '\n' {
					out[j] = ' '
				}
			}
			i = stop - 1
		}
	}
	return out
}

// extensionSource renders one value of the extensions map: the string Bicep
// documents, or the raw JSON text of any other shape so the entry isn't lost.
func extensionSource(v json.RawMessage) string {
	var s string
	if err := json.Unmarshal(v, &s); err == nil {
		return s
	}
	return string(v)
}

func stringMapToAny(m map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func boolMapToAny(m map[string]bool) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
