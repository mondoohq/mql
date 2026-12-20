// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog/log"
	"gopkg.in/ini.v1"
)

const (
	// LINODE_TOKEN_VAR is the token variable of linodego and the Linode
	// Terraform provider.
	LINODE_TOKEN_VAR = "LINODE_TOKEN"
	// LINODE_CLI_TOKEN_VAR is the token variable linode-cli reads.
	LINODE_CLI_TOKEN_VAR = "LINODE_CLI_TOKEN"
	// LINODE_CLI_CONFIG_VAR overrides the path of linode-cli's config file,
	// as it does for linode-cli.
	LINODE_CLI_CONFIG_VAR = "LINODE_CLI_CONFIG"

	// OPTION_AS_USER selects the linode-cli user whose token to use, like
	// `linode-cli --as-user`.
	OPTION_AS_USER = "as-user"

	cliDefaultSection = "DEFAULT"
	cliAliasesSection = "custom_aliases"
)

// tokenSources is where ResolveToken looks for a token. Tests replace it.
type tokenSources struct {
	getenv  func(string) string
	homeDir func() (string, error)
}

var defaultTokenSources = tokenSources{
	getenv:  os.Getenv,
	homeDir: os.UserHomeDir,
}

// ResolveToken finds the Linode personal access token. The first non-empty
// source wins: the explicit token (the --token flag), LINODE_TOKEN,
// LINODE_CLI_TOKEN, then the token linode-cli stored with
// `linode-cli configure` for the user named by asUser, else linode-cli's
// default user. It returns "" with no error when no source has a token.
func ResolveToken(token string, asUser string) (string, error) {
	return defaultTokenSources.resolve(token, asUser)
}

func (s tokenSources) resolve(token string, asUser string) (string, error) {
	if t := strings.TrimSpace(token); t != "" {
		log.Debug().Msg("linode> using the token from the connection credentials")
		return t, nil
	}
	for _, env := range []string{LINODE_TOKEN_VAR, LINODE_CLI_TOKEN_VAR} {
		if t := strings.TrimSpace(s.getenv(env)); t != "" {
			log.Debug().Str("env", env).Msg("linode> using the token from the environment")
			return t, nil
		}
	}
	return s.cliToken(strings.TrimSpace(asUser))
}

// cliConfigPath returns the path of linode-cli's config file, chosen the way
// linode-cli chooses it (linodecli/configuration/helpers.py): LINODE_CLI_CONFIG
// when set, else the legacy ~/.linode-cli when it exists, else linode-cli in
// $XDG_CONFIG_HOME or ~/.config. linode-cli uses ~/.config on every OS.
func (s tokenSources) cliConfigPath() (string, error) {
	home, homeErr := s.homeDir()
	if p := strings.TrimSpace(s.getenv(LINODE_CLI_CONFIG_VAR)); p != "" {
		if homeErr == nil && (p == "~" || strings.HasPrefix(p, "~/")) {
			p = filepath.Join(home, p[1:])
		}
		return p, nil
	}
	if homeErr != nil {
		return "", homeErr
	}
	legacy := filepath.Join(home, ".linode-cli")
	if _, err := os.Stat(legacy); err == nil {
		return legacy, nil
	}
	dir := strings.TrimSpace(s.getenv("XDG_CONFIG_HOME"))
	if dir == "" {
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "linode-cli"), nil
}

// cliToken reads the token of a linode-cli user. An empty asUser means the
// config's default-user. A user that was asked for by name, or that the
// config names as its default, and has no token is an error, so a scan never
// runs against the wrong account.
func (s tokenSources) cliToken(asUser string) (string, error) {
	path, err := s.cliConfigPath()
	if err != nil {
		if asUser != "" {
			return "", fmt.Errorf("linode-cli user %q requested, but the linode-cli config cannot be located: %w", asUser, err)
		}
		return "", nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if asUser != "" {
			return "", fmt.Errorf("linode-cli user %q requested, but there is no linode-cli config at %s", asUser, path)
		}
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("cannot read linode-cli config %s: %w", path, err)
	}
	token, user, err := cliConfigToken(data, asUser, path)
	if err != nil {
		return "", err
	}
	if token != "" {
		log.Debug().Str("path", path).Str("user", user).Msg("linode> using the token stored by linode-cli")
	}
	return token, nil
}

// cliConfigToken returns the token and the user it belongs to from the
// contents of linode-cli's config. The file is an INI file: [DEFAULT] names
// the active user in default-user, and each user has a section named after
// them holding token. Configs written before linode-cli supported several
// users keep a single token in [DEFAULT].
func cliConfigToken(data []byte, asUser string, path string) (string, string, error) {
	// linode-cli writes the file with Python's configparser, which lower-cases
	// keys and inherits [DEFAULT] keys into every section.
	cfg, err := ini.LoadSources(ini.LoadOptions{InsensitiveKeys: true}, data)
	if err != nil {
		return "", "", fmt.Errorf("cannot parse linode-cli config %s: %w", path, err)
	}
	defaults := cfg.Section(cliDefaultSection).KeysHash()

	user := asUser
	if user == "" {
		user = strings.TrimSpace(defaults["default-user"])
	}
	if user == "" {
		if t := strings.TrimSpace(defaults["token"]); t != "" {
			return t, cliDefaultSection, nil
		}
		var users []string
		for _, name := range cfg.SectionStrings() {
			if name != cliDefaultSection && name != cliAliasesSection {
				users = append(users, name)
			}
		}
		switch len(users) {
		case 0:
			return "", "", nil
		case 1:
			// linode-cli makes a lone user the default.
			user = users[0]
		default:
			return "", "", fmt.Errorf("linode-cli config %s has several users and no default user; pass --%s or run `linode-cli set-user <user>`", path, OPTION_AS_USER)
		}
	}

	if user != cliDefaultSection && !cfg.HasSection(user) {
		return "", "", fmt.Errorf("linode-cli user %q is not configured in %s (run `linode-cli configure`)", user, path)
	}
	t := strings.TrimSpace(cfg.Section(user).KeysHash()["token"])
	if t == "" {
		t = strings.TrimSpace(defaults["token"])
	}
	if t == "" {
		return "", "", fmt.Errorf("linode-cli user %q has no token in %s (run `linode-cli configure`, or set %s)", user, path, LINODE_CLI_TOKEN_VAR)
	}
	return t, user, nil
}
