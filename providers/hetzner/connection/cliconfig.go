// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/BurntSushi/toml"
)

// cliConfig is the part of the hcloud CLI config file (cli.toml) that holds
// named contexts. Each context carries the API token of one project.
// Written by `hcloud context create`, selected by `hcloud context use`.
type cliConfig struct {
	ActiveContext string       `toml:"active_context"`
	Contexts      []cliContext `toml:"contexts"`
}

type cliContext struct {
	Name  string `toml:"name"`
	Token string `toml:"token"`
}

// defaultCLIConfigPath mirrors the hcloud CLI: ~/.config/hcloud/cli.toml on
// every non-Windows OS (macOS included), %APPDATA%\hcloud\cli.toml on Windows.
func defaultCLIConfigPath() string {
	if runtime.GOOS == "windows" {
		if dir := os.Getenv("APPDATA"); dir != "" {
			return filepath.Join(dir, "hcloud", "cli.toml")
		}
		return ""
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "hcloud", "cli.toml")
}

// cliConfigPath returns the config file to read: HCLOUD_CONFIG if set,
// otherwise the hcloud CLI's default location.
func cliConfigPath() string {
	if p := os.Getenv(HCLOUD_CONFIG_VAR); p != "" {
		return p
	}
	return defaultCLIConfigPath()
}

func parseCLIConfig(data []byte) (*cliConfig, error) {
	var cfg cliConfig
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// contextToken returns the token of the named context, or of the file's
// active_context when name is empty. It returns an error when a context is
// named but not found, or the context has no token. With no name and no
// active_context it returns "", nil.
func (c *cliConfig) contextToken(name string) (string, error) {
	if name == "" {
		name = c.ActiveContext
	}
	if name == "" {
		return "", nil
	}
	for i := range c.Contexts {
		if c.Contexts[i].Name != name {
			continue
		}
		if c.Contexts[i].Token == "" {
			return "", fmt.Errorf("hcloud context %q has no token", name)
		}
		return c.Contexts[i].Token, nil
	}
	return "", fmt.Errorf("hcloud context %q not found", name)
}

// tokenFromCLIContext reads the token of an hcloud CLI context. name selects
// the context; empty means the file's active_context. A missing config file
// is only an error when a context was asked for by name.
func tokenFromCLIContext(name string) (string, error) {
	path := cliConfigPath()
	if path == "" {
		if name != "" {
			return "", fmt.Errorf("cannot load hcloud context %q: no hcloud config path, set %s", name, HCLOUD_CONFIG_VAR)
		}
		return "", nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && name == "" {
			return "", nil
		}
		return "", fmt.Errorf("cannot read hcloud config %s: %w", path, err)
	}

	cfg, err := parseCLIConfig(data)
	if err != nil {
		return "", fmt.Errorf("cannot parse hcloud config %s: %w", path, err)
	}
	token, err := cfg.contextToken(name)
	if err != nil {
		return "", fmt.Errorf("%w in %s", err, path)
	}
	return token, nil
}
