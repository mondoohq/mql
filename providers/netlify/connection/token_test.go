// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import "testing"

func TestTokenFromEnv(t *testing.T) {
	// Synthetic: precedence between the vendor and deprecated variables.
	tests := []struct {
		name      string
		env       map[string]string
		wantToken string
		wantName  string
	}{
		{"none set", map[string]string{}, "", ""},
		{"cli variable wins", map[string]string{EnvAuthToken: "cli", EnvAPIToken: "tf", EnvDeprecatedToken: "old"}, "cli", EnvAuthToken},
		{"terraform variable before deprecated", map[string]string{EnvAPIToken: "tf", EnvDeprecatedToken: "old"}, "tf", EnvAPIToken},
		{"deprecated variable last", map[string]string{EnvDeprecatedToken: "old"}, "old", EnvDeprecatedToken},
		{"whitespace is unset", map[string]string{EnvAuthToken: "  ", EnvDeprecatedToken: "old"}, "old", EnvDeprecatedToken},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, name := tokenFromEnv(func(k string) string { return tt.env[k] })
			if token != tt.wantToken || name != tt.wantName {
				t.Errorf("tokenFromEnv() = (%q, %q), want (%q, %q)", token, name, tt.wantToken, tt.wantName)
			}
		})
	}
}
