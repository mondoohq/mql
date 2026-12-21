// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
)

const (
	// EnvAuthToken is the token variable the Netlify CLI reads.
	EnvAuthToken = "NETLIFY_AUTH_TOKEN"
	// EnvAPIToken is the token variable the Netlify Terraform provider reads.
	EnvAPIToken = "NETLIFY_API_TOKEN"
	// EnvDeprecatedToken is a name only this provider reads. It is removed in Mondoo 16.
	EnvDeprecatedToken = "NETLIFY_TOKEN"
)

var deprecatedTokenWarning sync.Once

// TokenFromEnv returns the token from the environment, or the empty string.
// It logs a deprecation warning once per process when the token comes from
// NETLIFY_TOKEN.
func TokenFromEnv() string {
	token, name := tokenFromEnv(os.Getenv)
	if name == EnvDeprecatedToken {
		deprecatedTokenWarning.Do(func() {
			log.Warn().Msgf("%s is deprecated and will be removed in Mondoo 16, use %s instead", EnvDeprecatedToken, EnvAuthToken)
		})
	}
	if name != "" {
		log.Debug().Str("source", name).Msg("netlify> using token from environment")
	}
	return token
}

// tokenFromEnv returns the first non-empty token variable and its name.
func tokenFromEnv(getenv func(string) string) (string, string) {
	for _, name := range []string{EnvAuthToken, EnvAPIToken, EnvDeprecatedToken} {
		if token := strings.TrimSpace(getenv(name)); token != "" {
			return token, name
		}
	}
	return "", ""
}

// cliLoginSources is where TokenFromCLILogin looks for the Netlify CLI's
// global config. Tests replace it.
type cliLoginSources struct {
	goos    string
	getenv  func(string) string
	homeDir func() (string, error)
}

var defaultCLILoginSources = cliLoginSources{
	goos:    runtime.GOOS,
	getenv:  os.Getenv,
	homeDir: os.UserHomeDir,
}

// configPaths returns the Netlify CLI's global config.json and the legacy
// ~/.netlify/config.json. The CLI places the first with env-paths("netlify")
// (github.com/netlify/primitives, packages/dev-utils/src/lib/paths.ts):
// ~/Library/Preferences/netlify on macOS, %APPDATA%\netlify\Config on
// Windows, $XDG_CONFIG_HOME/netlify or ~/.config/netlify elsewhere.
func (s cliLoginSources) configPaths() (string, string, error) {
	home, err := s.homeDir()
	if err != nil {
		return "", "", err
	}
	var dir string
	switch s.goos {
	case "darwin":
		dir = filepath.Join(home, "Library", "Preferences", "netlify")
	case "windows":
		appData := s.getenv("APPDATA")
		if appData == "" {
			appData = filepath.Join(home, "AppData", "Roaming")
		}
		dir = filepath.Join(appData, "netlify", "Config")
	default:
		configHome := s.getenv("XDG_CONFIG_HOME")
		if configHome == "" {
			configHome = filepath.Join(home, ".config")
		}
		dir = filepath.Join(configHome, "netlify")
	}
	return filepath.Join(dir, "config.json"), filepath.Join(home, ".netlify", "config.json"), nil
}

// TokenFromCLILogin returns the token that `netlify login` saved for the
// CLI's current user, or the empty string when the CLI is not logged in. The
// token is only ever sent to api.netlify.com, the one host this provider
// talks to.
func TokenFromCLILogin() (string, error) {
	token, path, err := defaultCLILoginSources.token()
	if token != "" {
		log.Debug().Str("source", path).Msg("netlify> using token from the Netlify CLI login")
	}
	return token, err
}

// token reads the CLI's global config the way the CLI does: the legacy
// ~/.netlify/config.json supplies defaults and the current config.json
// overrides them key by key. The token is users.<userId>.auth.token.
func (s cliLoginSources) token() (string, string, error) {
	current, legacy, err := s.configPaths()
	if err != nil {
		return "", "", fmt.Errorf("cannot locate the Netlify CLI config: %w", err)
	}
	merged := map[string]json.RawMessage{}
	found := ""
	for _, path := range []string{legacy, current} {
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", path, fmt.Errorf("cannot read Netlify CLI config %s: %w", path, err)
		}
		var cfg map[string]json.RawMessage
		if err := json.Unmarshal(data, &cfg); err != nil {
			return "", path, fmt.Errorf("cannot parse Netlify CLI config %s: %w", path, err)
		}
		for k, v := range cfg {
			merged[k] = v
		}
		found = path
	}
	if found == "" {
		return "", "", nil
	}
	return cliLoginToken(merged, found)
}

// cliLoginToken picks the current user's token from a parsed CLI config.
// `netlify logout` sets userId to null, so no userId means not logged in.
// A userId without a token in the file means the CLI keeps the token in the
// OS keychain, which this provider does not read.
func cliLoginToken(cfg map[string]json.RawMessage, path string) (string, string, error) {
	var userID string
	if raw, ok := cfg["userId"]; ok {
		_ = json.Unmarshal(raw, &userID)
	}
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return "", path, nil
	}
	var users map[string]struct {
		Auth struct {
			Token any `json:"token"`
		} `json:"auth"`
	}
	if raw, ok := cfg["users"]; ok {
		_ = json.Unmarshal(raw, &users)
	}
	if token, ok := users[userID].Auth.Token.(string); ok && strings.TrimSpace(token) != "" {
		return strings.TrimSpace(token), path, nil
	}
	return "", path, fmt.Errorf("a valid Netlify token is required (set %s or use --token): the Netlify CLI is logged in as user %s, "+
		"but %s holds no token for it, so the CLI keeps it in the OS keychain, which is not read here "+
		"(set NETLIFY_USE_LEGACY_AUTH_STORAGE=1 and run `netlify login --new` to store it in the file)", EnvAuthToken, userID, path)
}
