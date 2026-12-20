// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestTokenFromConfig(t *testing.T) {
	passwordCred := vault.NewPasswordCredential("", "from-credential")
	otherCred := &vault.Credential{Type: vault.CredentialType_json, Secret: []byte("ignored")}

	tests := []struct {
		name      string
		apiKeyEnv string
		keyEnv    string
		conf      *inventory.Config
		want      string
	}{
		{
			name:      "MISTRAL_API_KEY env",
			apiKeyEnv: "from-api-key-env",
			conf:      &inventory.Config{},
			want:      "from-api-key-env",
		},
		{
			name:   "MISTRAL_KEY fallback when API key empty",
			keyEnv: "from-key-env",
			conf:   &inventory.Config{},
			want:   "from-key-env",
		},
		{
			name:      "option overrides env",
			apiKeyEnv: "from-env",
			conf:      &inventory.Config{Options: map[string]string{OptionToken: "from-option"}},
			want:      "from-option",
		},
		{
			name:      "option overrides credential and env",
			apiKeyEnv: "from-env",
			conf: &inventory.Config{
				Options:     map[string]string{OptionToken: "from-option"},
				Credentials: []*vault.Credential{passwordCred},
			},
			want: "from-option",
		},
		{
			name:      "credential overrides env",
			apiKeyEnv: "from-env",
			keyEnv:    "from-key-env",
			conf:      &inventory.Config{Credentials: []*vault.Credential{passwordCred}},
			want:      "from-credential",
		},
		{
			name:      "credential with a user name is used",
			apiKeyEnv: "from-env",
			conf:      &inventory.Config{Credentials: []*vault.Credential{vault.NewPasswordCredential("someone", "from-user-credential")}},
			want:      "from-user-credential",
		},
		{
			name:      "blank option falls through to credential",
			apiKeyEnv: "from-env",
			conf: &inventory.Config{
				Options:     map[string]string{OptionToken: "   "},
				Credentials: []*vault.Credential{passwordCred},
			},
			want: "from-credential",
		},
		{
			name:      "MISTRAL_API_KEY wins over MISTRAL_KEY",
			apiKeyEnv: "from-api-key-env",
			keyEnv:    "from-key-env",
			conf:      &inventory.Config{},
			want:      "from-api-key-env",
		},
		{
			name: "non-password credential is ignored",
			conf: &inventory.Config{
				Options:     map[string]string{OptionToken: "from-option"},
				Credentials: []*vault.Credential{otherCred},
			},
			want: "from-option",
		},
		{
			name:      "surrounding whitespace trimmed",
			apiKeyEnv: "  spaced-token  ",
			conf:      &inventory.Config{},
			want:      "spaced-token",
		},
		{
			name: "nothing configured yields empty",
			conf: &inventory.Config{},
			want: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Neutralize any host env, then apply the case's values.
			t.Setenv("MISTRAL_API_KEY", tc.apiKeyEnv)
			t.Setenv("MISTRAL_KEY", tc.keyEnv)

			assert.Equal(t, tc.want, tokenFromConfig(tc.conf))
		})
	}
}

func TestTokenFromEnvSource(t *testing.T) {
	// Synthetic: which variable supplies the key; MISTRAL_KEY is the one that warns.
	tests := []struct {
		name      string
		env       map[string]string
		wantToken string
		wantName  string
	}{
		{"none set", map[string]string{}, "", ""},
		{"vendor variable wins", map[string]string{EnvAPIKey: "new", EnvDeprecatedKey: "old"}, "new", EnvAPIKey},
		{"deprecated variable", map[string]string{EnvDeprecatedKey: "old"}, "old", EnvDeprecatedKey},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			token, name := tokenFromEnv(func(k string) string { return tt.env[k] })
			assert.Equal(t, tt.wantToken, token)
			assert.Equal(t, tt.wantName, name)
		})
	}
}
