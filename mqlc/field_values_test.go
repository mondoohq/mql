// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mqlc_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/mqlc"
)

func fieldValuesConf() mqlc.CompilerConfig {
	limited := conf
	limited.FieldValues = map[string][]string{
		"asset.platform": {"ubuntu", "tailscale-org", "tailscale-device"},
		"asset.family":   {"linux", "tailscale"},
	}
	return limited
}

func TestFieldValues_Rejected(t *testing.T) {
	cases := []struct {
		name string
		mql  string
		want string
	}{
		{"string that is not a value", `asset.platform == "tailscale"`, `"tailscale" is not a value of asset.platform`},
		{"single quotes", `asset.platform == 'tailscale'`, `"tailscale" is not a value of asset.platform`},
		{"not equal", `asset.platform != "tailscale"`, `"tailscale" is not a value of asset.platform`},
		{"string on the left", `"tailscale" == asset.platform`, `"tailscale" is not a value of asset.platform`},
		{"one side of an or", `asset.platform == "tailscale" || asset.platform == "tailscale-org"`, `"tailscale" is not a value of asset.platform`},
		{"second side of an or", `asset.platform == "ubuntu" || asset.platform == "okta"`, `"okta" is not a value of asset.platform`},
		{"in parentheses", `asset.family.contains("linux") && (asset.platform == "ubuntu" || asset.platform == "debian")`, `"debian" is not a value of asset.platform`},
		{"before another resource", `asset.platform == "tailscale" && file("/etc/passwd").exists`, `"tailscale" is not a value of asset.platform`},
		{"after another resource", `file("/etc/passwd").exists && asset.platform == "tailscale"`, `"tailscale" is not a value of asset.platform`},
		{"second statement", "file(\"/etc/passwd\").exists\nasset.platform == \"tailscale\"", `"tailscale" is not a value of asset.platform`},
		{"regular expression that matches no value", `asset.platform == /^okta/`, `/^okta/ matches no value of asset.platform`},
		{"contains with a string that is not a value", `asset.family.contains("tailscale-org")`, `"tailscale-org" is not a value of asset.family`},
		{"contains with a regular expression that matches no value", `asset.family.contains(/^deb/)`, `/^deb/ matches no value of asset.family`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := mqlc.Compile(tc.mql, nil, fieldValuesConf())
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestFieldValues_Accepted(t *testing.T) {
	cases := []struct {
		name string
		mql  string
	}{
		{"string that is a value", `asset.platform == "ubuntu"`},
		{"not equal with a value", `asset.platform != "tailscale-org"`},
		{"string on the left", `"ubuntu" == asset.platform`},
		{"regular expression that matches a value", `asset.platform == /^tailscale-/`},
		{"contains with a value", `asset.family.contains("linux")`},
		{"contains with a regular expression that matches a value", `asset.family.contains(/tail/)`},
		{"contains with a condition", `asset.family.contains(_ == "made-up")`},
		{"a field with no limit", `asset.kind == "made-up"`},
		{"another resource", `file("/etc/passwd").path == "made-up"`},
		{"a value from another field", `asset.platform == asset.kind`},
		{"a value from a variable", "p = \"made-up\"\nasset.platform == p"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := mqlc.Compile(tc.mql, nil, fieldValuesConf())
			assert.NoError(t, err)
		})
	}
}

// Without FieldValues the compiler accepts each value, as it always did.
func TestFieldValues_NotSet(t *testing.T) {
	_, err := mqlc.Compile(`asset.platform == "made-up" && asset.family.contains("made-up")`, nil, conf)
	assert.NoError(t, err)
}
