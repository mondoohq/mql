// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/rs/zerolog/log"
	"sigs.k8s.io/yaml"
)

const (
	// EnvAPIToken is the token variable the bk CLI and the Buildkite
	// Terraform provider read.
	EnvAPIToken = "BUILDKITE_API_TOKEN"
	// EnvOrganizationSlug is the organization variable the bk CLI and the
	// Buildkite Terraform provider read.
	EnvOrganizationSlug = "BUILDKITE_ORGANIZATION_SLUG"
	// EnvOrganization is the organization variable the Buildkite Terraform
	// provider falls back to.
	EnvOrganization = "BUILDKITE_ORGANIZATION"
)

// bkConfig is the part of the bk CLI's bk.yaml that names organizations and,
// for logins made by older bk releases, holds their API tokens. Current bk
// releases keep the token in the OS credential store and leave api_token
// empty.
type bkConfig struct {
	SelectedOrg   string                    `json:"selected_org"`
	Organizations map[string]bkOrganization `json:"organizations"`
}

type bkOrganization struct {
	APIToken string `json:"api_token"`
}

// credentialSources is where the resolver looks for the organization and the
// token. Tests replace it.
type credentialSources struct {
	getenv       func(string) string
	bkConfigPath func() string
}

var defaultCredentialSources = credentialSources{
	getenv:       os.Getenv,
	bkConfigPath: bkConfigPath,
}

// bkConfigPath returns where the bk CLI keeps its user config, in bk's own
// order: $XDG_CONFIG_HOME/bk.yaml, %AppData%\Buildkite CLI\bk.yaml on
// Windows, then ~/.config/bk.yaml on every OS (internal/config/config.go of
// github.com/buildkite/cli).
func bkConfigPath() string {
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, "bk.yaml")
	}
	if dir := os.Getenv("AppData"); runtime.GOOS == "windows" && dir != "" {
		return filepath.Join(dir, "Buildkite CLI", "bk.yaml")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "bk.yaml")
}

// envOrganization returns the organization slug from the environment, in the
// order the Buildkite Terraform provider reads it.
func envOrganization(getenv func(string) string) string {
	for _, env := range []string{EnvOrganizationSlug, EnvOrganization} {
		if v := strings.TrimSpace(getenv(env)); v != "" {
			return v
		}
	}
	return ""
}

// ResolveCLICredentials finds the organization slug and the API token for a
// scan started from the CLI. The organization is the given one (the
// --organization flag), else BUILDKITE_ORGANIZATION_SLUG, else
// BUILDKITE_ORGANIZATION, else the organization selected in the bk CLI. The
// token is the given one (the --token flag), else BUILDKITE_API_TOKEN, else
// the token the bk CLI saved for that organization. Either return value is
// empty with no error when no source has it.
//
// It reads the bk CLI's config, so it runs only for the CLI, never for an
// inventory. The token goes only to the Buildkite API hosts, which are the
// hosts bk uses by default.
func ResolveCLICredentials(org string, token string) (string, string, error) {
	return defaultCredentialSources.resolve(org, token)
}

func (s credentialSources) resolve(org string, token string) (string, string, error) {
	org = strings.TrimSpace(org)
	token = strings.TrimSpace(token)
	if org == "" {
		org = envOrganization(s.getenv)
	}
	if token == "" {
		if t := strings.TrimSpace(s.getenv(EnvAPIToken)); t != "" {
			log.Debug().Str("source", EnvAPIToken).Msg("buildkite> using API token from the environment")
			token = t
		}
	}
	if org != "" && token != "" {
		return org, token, nil
	}

	cfg, path, err := s.readBkConfig()
	if err != nil || cfg == nil {
		return org, token, err
	}
	if org == "" {
		org = strings.TrimSpace(cfg.SelectedOrg)
		if org != "" {
			log.Debug().Str("source", path).Msg("buildkite> using the organization selected in the bk CLI")
		}
	}
	if token == "" && org != "" {
		token, err = cfg.token(org, path)
		if err != nil {
			return org, "", err
		}
		if token != "" {
			log.Debug().Str("source", path).Msg("buildkite> using API token from the bk CLI login")
		}
	}
	return org, token, nil
}

// readBkConfig reads the bk CLI's config. It returns nil with no error when
// the file doesn't exist.
func (s credentialSources) readBkConfig() (*bkConfig, string, error) {
	path := s.bkConfigPath()
	if path == "" {
		return nil, "", nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, path, nil
	}
	if err != nil {
		return nil, path, fmt.Errorf("cannot read bk CLI config %s: %w", path, err)
	}
	var cfg bkConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, path, fmt.Errorf("cannot parse bk CLI config %s: %w", path, err)
	}
	return &cfg, path, nil
}

// token returns the token bk saved for org. An organization bk doesn't know
// has no token, so the scan asks for one; it never gets another
// organization's token. An organization bk knows without a token in the file
// had its token saved in the OS credential store, which isn't read here.
func (c *bkConfig) token(org string, path string) (string, error) {
	entry, ok := c.Organizations[org]
	if !ok {
		return "", nil
	}
	if t := strings.TrimSpace(entry.APIToken); t != "" {
		return t, nil
	}
	return "", fmt.Errorf("the bk CLI keeps the API token of organization %q in the OS credential store, which mql does not read (%s has no token for it); set %s or use --token", org, path, EnvAPIToken)
}
