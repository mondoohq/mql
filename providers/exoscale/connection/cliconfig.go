// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/pelletier/go-toml/v2"
	"github.com/rs/zerolog/log"
)

const (
	// OPTION_ACCOUNT selects an account of the exo CLI config.
	OPTION_ACCOUNT = "account"

	// EXOSCALE_ACCOUNT_VAR and EXOSCALE_CONFIG_VAR are what the exo CLI reads
	// to select an account and an alternate config file.
	EXOSCALE_ACCOUNT_VAR = "EXOSCALE_ACCOUNT"
	EXOSCALE_CONFIG_VAR  = "EXOSCALE_CONFIG"

	exoConfigFile = "exoscale.toml"
)

// exoConfig is the part of the exo CLI's exoscale.toml that holds
// credentials, as written by `exo config add`. Keys match case-insensitively,
// as they do for the exo CLI.
type exoConfig struct {
	DefaultAccount string       `toml:"defaultAccount"`
	Accounts       []exoAccount `toml:"accounts"`
}

type exoAccount struct {
	Name          string   `toml:"name"`
	Key           string   `toml:"key"`
	Secret        string   `toml:"secret"`
	SecretCommand []string `toml:"secretCommand"`
	Endpoint      string   `toml:"endpoint"`
	Environment   string   `toml:"environment"`
}

// credentialSources is where ResolveCredentials looks. Tests replace it.
type credentialSources struct {
	getenv      func(string) string
	configPaths func(getenv func(string) string) []string
}

var defaultCredentialSources = credentialSources{
	getenv:      os.Getenv,
	configPaths: exoConfigPaths,
}

// exoConfigPaths lists where the exo CLI looks for exoscale.toml, in its
// order: the OS config directory (~/Library/Application Support/exoscale on
// macOS, $XDG_CONFIG_HOME/exoscale or ~/.config/exoscale on Linux,
// %AppData%\exoscale on Windows; ~/.exoscale for the snap package), then
// ~/.exoscale and the home directory. The exo CLI also tries the current
// directory, which is left out here.
func exoConfigPaths(getenv func(string) string) []string {
	home, _ := os.UserHomeDir()
	var dirs []string
	if getenv("SNAP_USER_COMMON") != "" && home != "" {
		dirs = append(dirs, filepath.Join(home, ".exoscale"))
	} else if dir, err := os.UserConfigDir(); err == nil {
		dirs = append(dirs, filepath.Join(dir, "exoscale"))
	}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, ".exoscale"), home)
	}

	var paths []string
	seen := map[string]bool{}
	for _, d := range dirs {
		p := filepath.Join(d, exoConfigFile)
		if !seen[p] {
			seen[p] = true
			paths = append(paths, p)
		}
	}
	return paths
}

// ResolveCredentials finds the Exoscale API key and secret for the CLI. The
// key and the secret each come from the flag, else EXOSCALE_API_KEY /
// EXOSCALE_API_SECRET, else EXOSCALE_KEY / EXOSCALE_SECRET. Only when none of
// those is set does it read the account of the exo CLI config: account, else
// EXOSCALE_ACCOUNT, else the config's defaultAccount. It returns empty
// strings with no error when no source has credentials.
func ResolveCredentials(key, secret, account string) (string, string, error) {
	return defaultCredentialSources.resolve(key, secret, account)
}

func (s credentialSources) resolve(key, secret, account string) (string, string, error) {
	key, secret = strings.TrimSpace(key), strings.TrimSpace(secret)
	if key == "" {
		key = s.firstEnv(EXOSCALE_API_KEY_VAR, EXOSCALE_LEGACY_KEY_VAR)
	}
	if secret == "" {
		secret = s.firstEnv(EXOSCALE_API_SECRET_VAR, EXOSCALE_LEGACY_SECRET_VAR)
	}
	if key != "" || secret != "" {
		log.Debug().Msg("exoscale> using the API key and secret from the flags or environment")
		return key, secret, nil
	}

	if account == "" {
		account = strings.TrimSpace(s.getenv(EXOSCALE_ACCOUNT_VAR))
	}
	return s.exoAccountCredentials(account)
}

func (s credentialSources) firstEnv(names ...string) string {
	for _, n := range names {
		if v := strings.TrimSpace(s.getenv(n)); v != "" {
			return v
		}
	}
	return ""
}

// exoAccountCredentials reads the key and secret of an account from the
// first exo CLI config that exists, or from EXOSCALE_CONFIG when it is set.
// An account that was asked for by name and is missing is an error, so a
// scan never runs against the wrong organization.
func (s credentialSources) exoAccountCredentials(account string) (string, string, error) {
	paths := s.configPaths(s.getenv)
	explicitPath := strings.TrimSpace(s.getenv(EXOSCALE_CONFIG_VAR))
	if explicitPath != "" {
		paths = []string{explicitPath}
	}

	for _, path := range paths {
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) && explicitPath == "" {
			continue
		}
		if err != nil {
			return "", "", fmt.Errorf("cannot read exo CLI config %s: %w", path, err)
		}
		var cfg exoConfig
		if err := toml.Unmarshal(data, &cfg); err != nil {
			return "", "", fmt.Errorf("cannot parse exo CLI config %s: %w", path, err)
		}
		key, secret, name, err := cfg.credentials(account, path)
		if err != nil {
			return "", "", err
		}
		log.Debug().Str("account", name).Str("path", path).Msg("exoscale> using the API key and secret of an exo CLI account")
		return key, secret, nil
	}
	if account != "" {
		return "", "", fmt.Errorf("exo CLI account %q requested, but no exo CLI config was found", account)
	}
	return "", "", nil
}

func (c *exoConfig) credentials(account string, path string) (string, string, string, error) {
	if account == "" {
		account = strings.TrimSpace(c.DefaultAccount)
	}
	if account == "" {
		names := make([]string, 0, len(c.Accounts))
		for _, a := range c.Accounts {
			names = append(names, a.Name)
		}
		return "", "", "", fmt.Errorf("exo CLI config %s has no default account; pass --%s (available: %s) or run `exo config set <account>`",
			path, OPTION_ACCOUNT, strings.Join(names, ", "))
	}

	var acc *exoAccount
	for i := range c.Accounts {
		if c.Accounts[i].Name == account {
			acc = &c.Accounts[i]
			break
		}
	}
	if acc == nil {
		return "", "", "", fmt.Errorf("exo CLI account %q not found in %s", account, path)
	}

	if err := checkExoEndpoint(acc); err != nil {
		return "", "", "", err
	}

	key, secret := strings.TrimSpace(acc.Key), strings.TrimSpace(acc.Secret)
	if secret == "" && len(acc.SecretCommand) != 0 {
		return "", "", "", fmt.Errorf("exo CLI account %q reads its secret with secretCommand, which mql does not run; "+
			"set %s and %s, or pass --%s and --%s",
			account, EXOSCALE_API_KEY_VAR, EXOSCALE_API_SECRET_VAR, OPTION_API_KEY, OPTION_API_SECRET)
	}
	if key == "" || secret == "" {
		return "", "", "", fmt.Errorf("exo CLI account %q in %s has no API key and secret (run `exo config add`)", account, path)
	}
	return key, secret, account, nil
}

// checkExoEndpoint makes sure an account's credentials only go where the exo
// CLI sends them. The provider always talks to the Exoscale production API,
// so an account configured for another endpoint or environment (a
// pre-production stack, a proxy) is an error rather than a key sent to the
// wrong host.
func checkExoEndpoint(acc *exoAccount) error {
	if env := strings.TrimSpace(acc.Environment); env != "" && env != "api" {
		return fmt.Errorf("exo CLI account %q uses the API environment %q; the exoscale provider only connects to the Exoscale production API", acc.Name, env)
	}
	endpoint := strings.TrimSpace(acc.Endpoint)
	if endpoint == "" || isExoscaleProductionEndpoint(endpoint) {
		return nil
	}
	return fmt.Errorf("exo CLI account %q uses the API endpoint %q; the exoscale provider only connects to the Exoscale production API", acc.Name, endpoint)
}

// isExoscaleProductionEndpoint reports whether endpoint is an https URL on
// api.exoscale.com or a zone endpoint api-<zone>.exoscale.com.
func isExoscaleProductionEndpoint(endpoint string) bool {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "api.exoscale.com" {
		return true
	}
	zone, ok := strings.CutSuffix(host, ".exoscale.com")
	if !ok {
		return false
	}
	zone, ok = strings.CutPrefix(zone, "api-")
	return ok && zone != "" && !strings.Contains(zone, ".")
}
