// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"bytes"

	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
	"gopkg.in/yaml.v3"
)

// credentialKeyAliases maps the camelCase spelling of the service account keys,
// as the GraphQL API returns them, to the keys of the config file. The aliases
// are lower-cased because viper lower-cases every key it reads.
var credentialKeyAliases = map[string]string{
	"privatekey":  "private_key",
	"scopemrn":    "scope_mrn",
	"parentmrn":   "parent_mrn",
	"spacemrn":    "space_mrn",
	"apiendpoint": "api_endpoint",
}

// normalizeCredentialKeys renames the aliased keys of the loaded configuration,
// so that everything that reads or writes it, including the handling of secrets,
// only ever sees one spelling. If both spellings are present, the snake_case one
// wins and the alias is dropped.
//
// It must run before environment variables are bound, so that only what was
// loaded from the configuration is rewritten.
func normalizeCredentialKeys() {
	settings := viper.AllSettings()
	renamed := false
	for alias, key := range credentialKeyAliases {
		value, ok := settings[alias]
		if !ok {
			continue
		}
		if _, ok := settings[key]; !ok {
			settings[key] = value
		}
		delete(settings, alias)
		renamed = true
	}
	if !renamed {
		return
	}

	// viper cannot remove a key, so the configuration is replaced as a whole.
	data, err := yaml.Marshal(settings)
	if err == nil {
		err = viper.ReadConfig(bytes.NewReader(data))
	}
	if err != nil {
		log.Error().Err(err).Msg("could not read the camelCase keys of the configuration")
	}
}
