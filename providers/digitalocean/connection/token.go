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

	"sigs.k8s.io/yaml"
)

const (
	// EnvToken is the provider's own token variable.
	EnvToken = "DIGITALOCEAN_TOKEN"
	// EnvAccessToken is the token variable doctl reads.
	EnvAccessToken = "DIGITALOCEAN_ACCESS_TOKEN"
	// EnvContext selects a doctl auth context, as it does for doctl.
	EnvContext = "DIGITALOCEAN_CONTEXT"

	// OptionContext is the connection option holding the doctl auth context.
	OptionContext = "context"

	doctlDefaultContext = "default"
)

// doctlConfig is the part of doctl's config.yaml that holds credentials.
// The token of the "default" context is the top-level access-token; every
// other context, added with `doctl auth init --context <name>`, is an entry
// of auth-contexts.
type doctlConfig struct {
	AccessToken  string            `json:"access-token"`
	Context      string            `json:"context"`
	AuthContexts map[string]string `json:"auth-contexts"`
}

// tokenSources is where ResolveToken looks for a token. Tests replace it.
type tokenSources struct {
	getenv          func(string) string
	doctlConfigPath func() []string
}

var defaultTokenSources = tokenSources{
	getenv:          os.Getenv,
	doctlConfigPath: doctlConfigPaths,
}

// doctlConfigPaths lists where doctl keeps config.yaml, in the order doctl
// itself prefers: the OS config directory (~/Library/Application Support on
// macOS, $XDG_CONFIG_HOME or ~/.config on Linux, %AppData% on Windows), then
// ~/.config, which older doctl releases used on every OS.
func doctlConfigPaths() []string {
	var paths []string
	if dir, err := os.UserConfigDir(); err == nil {
		paths = append(paths, filepath.Join(dir, "doctl", "config.yaml"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		legacy := filepath.Join(home, ".config", "doctl", "config.yaml")
		if len(paths) == 0 || paths[0] != legacy {
			paths = append(paths, legacy)
		}
	}
	return paths
}

// ResolveToken finds the DigitalOcean API token. The first non-empty source
// wins: the explicit token (the --token flag), DIGITALOCEAN_TOKEN,
// DIGITALOCEAN_ACCESS_TOKEN, then the token doctl stored for the auth
// context. The context is authContext, else DIGITALOCEAN_CONTEXT, else the
// current context of doctl's config, else "default". It returns "" with no
// error when no source has a token.
func ResolveToken(token string, authContext string) (string, error) {
	return defaultTokenSources.resolve(token, authContext)
}

func (s tokenSources) resolve(token string, authContext string) (string, error) {
	if t := strings.TrimSpace(token); t != "" {
		return t, nil
	}
	for _, env := range []string{EnvToken, EnvAccessToken} {
		if t := strings.TrimSpace(s.getenv(env)); t != "" {
			return t, nil
		}
	}
	if authContext == "" {
		authContext = strings.TrimSpace(s.getenv(EnvContext))
	}
	return s.doctlToken(authContext)
}

// doctlToken reads the token of an auth context from the first doctl
// config file that exists. An empty authContext means the config's current
// context. A context that was asked for by name and isn't in the file is an
// error, so a scan never runs against the wrong account.
func (s tokenSources) doctlToken(authContext string) (string, error) {
	for _, path := range s.doctlConfigPath() {
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("cannot read doctl config %s: %w", path, err)
		}
		var cfg doctlConfig
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return "", fmt.Errorf("cannot parse doctl config %s: %w", path, err)
		}
		return cfg.token(authContext, path)
	}
	if authContext != "" {
		return "", fmt.Errorf("doctl auth context %q requested, but no doctl config was found", authContext)
	}
	return "", nil
}

func (c *doctlConfig) token(authContext string, path string) (string, error) {
	explicit := authContext != ""
	if !explicit {
		authContext = strings.TrimSpace(c.Context)
	}
	if authContext == "" || authContext == doctlDefaultContext {
		t := strings.TrimSpace(c.AccessToken)
		if t == "" && explicit {
			return "", fmt.Errorf("doctl auth context %q has no token in %s (run `doctl auth init`)", doctlDefaultContext, path)
		}
		return t, nil
	}
	t := strings.TrimSpace(c.AuthContexts[authContext])
	if t == "" {
		return "", fmt.Errorf("doctl auth context %q has no token in %s (run `doctl auth init --context %s`)", authContext, path, authContext)
	}
	return t, nil
}
