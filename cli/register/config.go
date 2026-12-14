// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package register

import (
	"bytes"

	"github.com/spf13/viper"
	cliconfig "go.mondoo.com/mql/cli/config"
	yaml "sigs.k8s.io/yaml"
)

// Store writes the registered credential as the standard mondoo.yml at configPath
// (empty uses the default resolution). It drops the keys an interactive login
// session may have left — auth, scope_mrn and token — so they do not shadow the
// client's key and space, then persists via cli/config.StoreConfig, which writes
// the private key owner-readable only and refuses to write it otherwise.
func (r *Result) Store(configPath string) error {
	viper.Reset()
	cliconfig.UserProvidedPath = configPath
	cliconfig.InitViperConfig()

	if err := dropConfigKeys("auth", "scope_mrn", "token"); err != nil {
		return err
	}
	viper.Set("agent_mrn", r.AgentMrn)
	viper.Set("api_endpoint", r.Credential.GetApiEndpoint())
	viper.Set("space_mrn", r.SpaceMrn)
	viper.Set("mrn", r.Credential.GetMrn())
	viper.Set("private_key", r.Credential.GetPrivateKey())
	viper.Set("certificate", r.Credential.GetCertificate())
	return cliconfig.StoreConfig()
}

// dropConfigKeys removes keys from the loaded config so StoreConfig does not write
// them back. viper cannot unset a key read from a file (setting it to nil leaves
// the file's value visible), so the remaining settings are re-read in its place.
func dropConfigKeys(keys ...string) error {
	settings := viper.AllSettings()
	dropped := false
	for _, key := range keys {
		if _, ok := settings[key]; ok {
			delete(settings, key)
			dropped = true
		}
	}
	if !dropped {
		return nil
	}
	data, err := yaml.Marshal(settings)
	if err != nil {
		return err
	}
	viper.SetConfigType("yaml")
	return viper.ReadConfig(bytes.NewReader(data))
}
