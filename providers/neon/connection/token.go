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
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	// EnvAPIKey is the API key variable the Neon CLI and Terraform provider read.
	EnvAPIKey = "NEON_API_KEY"
	// EnvTokenDeprecated is a variable only mql reads. It is removed in Mondoo 16.
	EnvTokenDeprecated = "NEON_TOKEN"

	neonctlCredentialsFile = "credentials.json"
)

// neonctlCredentials is the part of the credentials.json that `neon auth`
// writes: the OAuth token set plus the Neon user ID. expires_at is a Unix
// time in milliseconds.
type neonctlCredentials struct {
	AccessToken string `json:"access_token"`
	ExpiresAt   int64  `json:"expires_at"`
	UserID      string `json:"user_id"`
}

// tokenSources is where ResolveToken looks for a token. Tests replace it.
type tokenSources struct {
	getenv          func(string) string
	credentialsPath func() string
	now             func() time.Time
}

var defaultTokenSources = tokenSources{
	getenv:          os.Getenv,
	credentialsPath: neonctlCredentialsPath,
	now:             time.Now,
}

var deprecatedEnvWarning sync.Once

// neonctlCredentialsPath is where the Neon CLI (neon, formerly neonctl) keeps
// its login when --config-dir is not given: $XDG_CONFIG_HOME/neonctl, else
// ~/.config/neonctl, on every OS (src/config.ts in neondatabase/neonctl).
func neonctlCredentialsPath() string {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "neonctl", neonctlCredentialsFile)
}

// ResolveToken finds the Neon API token. The first non-empty source wins:
// the explicit token (the --token flag), NEON_API_KEY, NEON_TOKEN
// (deprecated), then the OAuth access token the Neon CLI saved with
// `neon auth`. It returns "" with no error when no source has a token.
func ResolveToken(token string) (string, error) {
	return defaultTokenSources.resolve(token)
}

func (s tokenSources) resolve(token string) (string, error) {
	if t := strings.TrimSpace(token); t != "" {
		log.Debug().Msg("neon> using the token from the connection credentials")
		return t, nil
	}
	if t := strings.TrimSpace(s.getenv(EnvAPIKey)); t != "" {
		log.Debug().Msgf("neon> using the token from %s", EnvAPIKey)
		return t, nil
	}
	if t := strings.TrimSpace(s.getenv(EnvTokenDeprecated)); t != "" {
		deprecatedEnvWarning.Do(func() {
			log.Warn().Msgf("%s is deprecated and will be removed in Mondoo 16, use %s instead", EnvTokenDeprecated, EnvAPIKey)
		})
		log.Debug().Msgf("neon> using the token from %s", EnvTokenDeprecated)
		return t, nil
	}
	return s.neonctlToken()
}

// neonctlToken reads the access token of the Neon CLI login. The token is
// short-lived; the CLI refreshes it on its next command, but this provider
// never writes the CLI's files, so an expired token is an error.
func (s tokenSources) neonctlToken() (string, error) {
	path := s.credentialsPath()
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("cannot read Neon CLI credentials %s: %w", path, err)
	}
	var creds neonctlCredentials
	if err := json.Unmarshal(data, &creds); err != nil {
		return "", fmt.Errorf("cannot parse Neon CLI credentials %s: %w", path, err)
	}
	return creds.token(path, s.now())
}

func (c *neonctlCredentials) token(path string, now time.Time) (string, error) {
	t := strings.TrimSpace(c.AccessToken)
	if t == "" {
		return "", fmt.Errorf("the Neon CLI credentials in %s have no access token (run `neon auth`, or use --token or %s)", path, EnvAPIKey)
	}
	expiresAt := time.UnixMilli(c.ExpiresAt)
	if c.ExpiresAt <= 0 || !now.Before(expiresAt) {
		return "", fmt.Errorf("the Neon CLI login in %s has expired (run `neon auth` to log in again, or use --token or %s)", path, EnvAPIKey)
	}
	log.Debug().Str("path", path).Msg("neon> using the Neon CLI login")
	return t, nil
}
