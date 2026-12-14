// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/rsa"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Environment variables read for API key authentication. The names and
// meanings are the OCI CLI's, so a shell or CI job set up for `oci` works
// unchanged:
// https://docs.oracle.com/en-us/iaas/Content/API/SDKDocs/clienvironmentvariables.htm
const (
	EnvProfile     = "OCI_CLI_PROFILE"
	EnvConfigFile  = "OCI_CLI_CONFIG_FILE"
	EnvTenancy     = "OCI_CLI_TENANCY"
	EnvUser        = "OCI_CLI_USER"
	EnvRegion      = "OCI_CLI_REGION"
	EnvFingerprint = "OCI_CLI_FINGERPRINT"
	EnvKeyFile     = "OCI_CLI_KEY_FILE"
	EnvKeyContent  = "OCI_CLI_KEY_CONTENT"
	EnvPassphrase  = "OCI_CLI_PASSPHRASE"
)

const defaultProfile = "DEFAULT"

// apiKeySettings holds the API key values one source supplies. An empty
// value means the source does not set it.
type apiKeySettings struct {
	tenancy     string
	user        string
	fingerprint string
	region      string
	keyContent  []byte
	keyFile     string
	passphrase  string
	profile     string
	configFile  string
}

// settingsFromConfig reads the values given on the command line or in an
// inventory: connection options and the private key credential.
func settingsFromConfig(conf *inventory.Config) (apiKeySettings, error) {
	s := apiKeySettings{
		tenancy:     conf.Options["tenancy"],
		user:        conf.Options["user"],
		fingerprint: conf.Options["fingerprint"],
		region:      conf.Options["region"],
		profile:     conf.Options["profile"],
		configFile:  conf.Options["config-file"],
	}
	for _, cred := range conf.Credentials {
		switch cred.Type {
		case vault.CredentialType_private_key:
			// The inventory loader reads private_key_path into Secret.
			s.keyContent = cred.Secret
			if cred.Password != "" {
				s.passphrase = cred.Password
			}
		case vault.CredentialType_password:
			// --key-secret without --key-path: the passphrase for a key
			// that comes from the environment or the config file.
			s.passphrase = cred.Password
		default:
			return s, errors.New("OCI provider does not support credential type: " + cred.Type.String())
		}
	}
	return s, nil
}

// hasPrivateKeyCredential reports whether the command line or inventory
// supplied a private key.
func hasPrivateKeyCredential(conf *inventory.Config) bool {
	for _, cred := range conf.Credentials {
		if cred.Type == vault.CredentialType_private_key {
			return true
		}
	}
	return false
}

// settingsFromEnv reads the OCI CLI environment variables.
func settingsFromEnv() apiKeySettings {
	s := apiKeySettings{
		tenancy:     os.Getenv(EnvTenancy),
		user:        os.Getenv(EnvUser),
		fingerprint: os.Getenv(EnvFingerprint),
		region:      os.Getenv(EnvRegion),
		keyFile:     os.Getenv(EnvKeyFile),
		passphrase:  os.Getenv(EnvPassphrase),
		profile:     os.Getenv(EnvProfile),
		configFile:  os.Getenv(EnvConfigFile),
	}
	if v := os.Getenv(EnvKeyContent); v != "" {
		s.keyContent = []byte(v)
	}
	return s
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// configFileSource returns the config file layer and a description of it for
// error messages. The file and profile are chosen by flag first, then by
// OCI_CLI_CONFIG_FILE and OCI_CLI_PROFILE. With neither set it is the chain
// common.DefaultConfigProvider composes (~/.oci/config, ~/.oraclebmc/config,
// TF_VAR_* variables), built here so that a passphrase reaches it.
func configFileSource(flags, env apiKeySettings, passphrase string) (common.ConfigurationProvider, string, error) {
	configFile := firstNonEmpty(flags.configFile, env.configFile)
	profile := firstNonEmpty(flags.profile, env.profile)

	if configFile == "" && profile == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, "", errors.Join(errors.New("cannot determine the home directory for the default OCI config file"), err)
		}
		primary, err := common.ConfigurationProviderFromFile(filepath.Join(home, ".oci", "config"), passphrase)
		if err != nil {
			return nil, "", err
		}
		secondary, err := common.ConfigurationProviderFromFile(filepath.Join(home, ".oraclebmc", "config"), passphrase)
		if err != nil {
			return nil, "", err
		}
		envProvider := common.ConfigurationProviderEnvironmentVariables("TF_VAR", passphrase)
		composed, err := common.ComposingConfigurationProvider([]common.ConfigurationProvider{primary, secondary, envProvider})
		if err != nil {
			return nil, "", err
		}
		return composed, "the DEFAULT profile in ~/.oci/config", nil
	}

	if configFile == "" {
		var err error
		configFile, err = defaultOciConfigPath()
		if err != nil {
			return nil, "", err
		}
	}
	if profile == "" {
		profile = defaultProfile
	}
	file, err := common.ConfigurationProviderFromFileWithProfile(configFile, profile, passphrase)
	if err != nil {
		return nil, "", err
	}
	return file, fmt.Sprintf("profile %q in %s", profile, configFile), nil
}

// apiKeyConfigProvider is an API key configuration whose fields were each
// resolved on their own. common.ComposingConfigurationProvider can't do
// this: its KeyID returns the first provider's complete
// tenancy/user/fingerprint triple, so a fingerprint given by flag next to a
// tenancy from the config file would sign with the file's fingerprint.
type apiKeyConfigProvider struct {
	tenancy     string
	user        string
	fingerprint string
	region      string
	key         *rsa.PrivateKey
}

var _ common.ConfigurationProvider = (*apiKeyConfigProvider)(nil)

func (p *apiKeyConfigProvider) TenancyOCID() (string, error)            { return p.tenancy, nil }
func (p *apiKeyConfigProvider) UserOCID() (string, error)               { return p.user, nil }
func (p *apiKeyConfigProvider) KeyFingerprint() (string, error)         { return p.fingerprint, nil }
func (p *apiKeyConfigProvider) Region() (string, error)                 { return p.region, nil }
func (p *apiKeyConfigProvider) PrivateRSAKey() (*rsa.PrivateKey, error) { return p.key, nil }

func (p *apiKeyConfigProvider) KeyID() (string, error) {
	return p.tenancy + "/" + p.user + "/" + p.fingerprint, nil
}

func (p *apiKeyConfigProvider) AuthType() (common.AuthConfig, error) {
	// Same answer as common.NewRawConfigurationProvider: a plain API key.
	return common.AuthConfig{AuthType: common.UnknownAuthenticationType}, nil
}

func (p *apiKeyConfigProvider) String() string {
	return "OCI API key configuration from flags, OCI_CLI_* environment variables and the config file"
}

// apiKeyConfig resolves an API key configuration one field at a time, in the
// OCI CLI's order: command-line flag (or inventory), then OCI_CLI_*
// environment variable, then the config file profile. A partial set of flags
// overrides only the fields it names.
func apiKeyConfig(conf *inventory.Config) (common.ConfigurationProvider, error) {
	flags, err := settingsFromConfig(conf)
	if err != nil {
		return nil, err
	}
	env := settingsFromEnv()
	passphrase := firstNonEmpty(flags.passphrase, env.passphrase)

	file, fileDesc, err := configFileSource(flags, env, passphrase)
	if err != nil {
		return nil, err
	}

	var missing []string
	var fileErr error
	resolve := func(name, flagValue, envName, envValue string, fromFile func() (string, error)) string {
		if flagValue != "" {
			log.Debug().Str("field", name).Msg("oci> value from flag")
			return flagValue
		}
		if envValue != "" {
			log.Debug().Str("field", name).Str("env", envName).Msg("oci> value from environment")
			return envValue
		}
		v, err := fromFile()
		if err == nil && v != "" {
			log.Debug().Str("field", name).Msg("oci> value from config file")
			return v
		}
		if err != nil {
			fileErr = err
		}
		missing = append(missing, fmt.Sprintf("%s (--%s, %s, or %s)", name, name, envName, fileDesc))
		return ""
	}

	res := &apiKeyConfigProvider{
		tenancy:     resolve("tenancy", flags.tenancy, EnvTenancy, env.tenancy, file.TenancyOCID),
		user:        resolve("user", flags.user, EnvUser, env.user, file.UserOCID),
		fingerprint: resolve("fingerprint", flags.fingerprint, EnvFingerprint, env.fingerprint, file.KeyFingerprint),
		region:      resolve("region", flags.region, EnvRegion, env.region, file.Region),
	}

	var keyFromFile bool
	res.key, keyFromFile, err = resolvePrivateKey(flags, env, passphrase, file)
	if err != nil {
		if !keyFromFile {
			return nil, err
		}
		missing = append(missing, fmt.Sprintf("private key (--key-path, %s, %s, or %s)", EnvKeyContent, EnvKeyFile, fileDesc))
		fileErr = err
	}

	if len(missing) > 0 {
		msg := "incomplete OCI API key configuration, missing: " + strings.Join(missing, "; ")
		if fileErr != nil {
			msg += "; config file: " + fileErr.Error()
		}
		return nil, errors.New(msg)
	}
	return res, nil
}

// resolvePrivateKey picks the private key in the same order as the other
// fields. Within one source, inline content wins over a key file path.
// fromFile reports that the key was left to the config file layer, so an
// error there means no source supplied a usable key. Errors never carry key
// material: PrivateKeyFromBytes reports only what is wrong with the key.
func resolvePrivateKey(flags, env apiKeySettings, passphrase string, file common.ConfigurationProvider) (key *rsa.PrivateKey, fromFile bool, err error) {
	var pass *string
	if passphrase != "" {
		pass = &passphrase
	}

	switch {
	case len(flags.keyContent) > 0:
		key, err = common.PrivateKeyFromBytes(flags.keyContent, pass)
		if err != nil {
			return nil, false, fmt.Errorf("cannot parse the OCI private key given by --key-path or the inventory: %w", err)
		}
		return key, false, nil
	case len(env.keyContent) > 0:
		key, err = common.PrivateKeyFromBytes(env.keyContent, pass)
		if err != nil {
			return nil, false, fmt.Errorf("cannot parse the OCI private key in %s: %w", EnvKeyContent, err)
		}
		return key, false, nil
	case env.keyFile != "":
		path := env.keyFile
		if strings.HasPrefix(path, "~/") {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, false, err
			}
			path = filepath.Join(home, path[2:])
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, false, fmt.Errorf("cannot read the OCI private key file named by %s: %w", EnvKeyFile, err)
		}
		key, err = common.PrivateKeyFromBytes(data, pass)
		if err != nil {
			return nil, false, fmt.Errorf("cannot parse the OCI private key file named by %s: %w", EnvKeyFile, err)
		}
		return key, false, nil
	}

	key, err = file.PrivateRSAKey()
	return key, true, err
}
