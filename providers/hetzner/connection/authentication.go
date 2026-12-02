// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	OPTION_TOKEN    = "token"
	OPTION_ENDPOINT = "endpoint"
	OPTION_CONTEXT  = "context"

	HCLOUD_TOKEN_VAR    = "HCLOUD_TOKEN"
	HCLOUD_ENDPOINT_VAR = "HCLOUD_ENDPOINT"
	HCLOUD_CONTEXT_VAR  = "HCLOUD_CONTEXT"
	HCLOUD_CONFIG_VAR   = "HCLOUD_CONFIG"
)

// GetToken resolves the Hetzner Cloud API token. The first source that has
// one wins:
//  1. password credential attached to the inventory config (last one wins)
//  2. --token flag (Options[OPTION_TOKEN])
//  3. --context flag: that context of the hcloud CLI config
//  4. HCLOUD_TOKEN environment variable
//  5. HCLOUD_CONTEXT environment variable: that context of the hcloud CLI config
//  6. active_context of the hcloud CLI config
//
// The hcloud CLI config is HCLOUD_CONFIG, or ~/.config/hcloud/cli.toml
// (%APPDATA%\hcloud\cli.toml on Windows). A context asked for by name that
// can't be loaded is an error; a missing config file is not, when no context
// was named.
func GetToken(conf *inventory.Config) (string, bool, error) {
	var token string
	for _, cred := range conf.Credentials {
		if cred.Type != vault.CredentialType_password {
			log.Warn().Str("credential-type", cred.Type.String()).Msg("hetzner> unsupported credential type")
			continue
		}
		if len(cred.Secret) == 0 {
			continue
		}
		token = string(cred.Secret)
	}
	if token != "" {
		return token, true, nil
	}

	if v := conf.Options[OPTION_TOKEN]; v != "" {
		return v, true, nil
	}
	if name := conf.Options[OPTION_CONTEXT]; name != "" {
		return contextToken(name)
	}
	if v := os.Getenv(HCLOUD_TOKEN_VAR); v != "" {
		return v, true, nil
	}
	if name := os.Getenv(HCLOUD_CONTEXT_VAR); name != "" {
		return contextToken(name)
	}
	return contextToken("")
}

func contextToken(name string) (string, bool, error) {
	token, err := tokenFromCLIContext(name)
	if err != nil {
		return "", false, err
	}
	return token, token != "", nil
}

func GetEndpoint(conf *inventory.Config) (string, bool) {
	return getOptionValueFrom(conf.Options, HCLOUD_ENDPOINT_VAR, OPTION_ENDPOINT)
}

func getOptionValueFrom(options map[string]string, envVar, option string) (string, bool) {
	value := os.Getenv(envVar)
	if v, ok := options[option]; ok && len(v) != 0 {
		value = v
	}
	return value, len(value) != 0
}
