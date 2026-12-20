// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
)

const (
	// EnvToken is the token variable the Vercel CLI reads.
	EnvToken = "VERCEL_TOKEN"
	// EnvAPIToken is the token variable the Vercel Terraform provider reads.
	EnvAPIToken = "VERCEL_API_TOKEN"

	// envTokenStorage overrides the credStorage setting of the Vercel CLI.
	envTokenStorage = "VERCEL_TOKEN_STORAGE"

	vercelAppName       = "com.vercel.cli"
	vercelLegacyAppName = "now"
)

// vercelAuthFile is the part of the Vercel CLI's auth.json that holds the
// login. A token from `vercel login` expires at expiresAt (Unix seconds); the
// CLI renews it with the refresh token on its next request. A token without
// expiresAt does not expire.
type vercelAuthFile struct {
	Token     string   `json:"token"`
	ExpiresAt *float64 `json:"expiresAt"`
}

// vercelGlobalConfig is the part of the Vercel CLI's config.json that says
// where the login is kept.
type vercelGlobalConfig struct {
	CredStorage string `json:"credStorage"`
}

// tokenSources is where ResolveToken looks for a token. Tests replace it.
type tokenSources struct {
	getenv  func(string) string
	goos    string
	homeDir func() (string, error)
	now     func() time.Time
}

var defaultTokenSources = tokenSources{
	getenv:  os.Getenv,
	goos:    runtime.GOOS,
	homeDir: os.UserHomeDir,
	now:     time.Now,
}

// ResolveToken finds the Vercel API token. The first non-empty source wins:
// the explicit token (the --token flag), VERCEL_TOKEN, VERCEL_API_TOKEN, then
// the login the Vercel CLI saved with `vercel login`. It returns "" with no
// error when no source has a token.
//
// Only ParseCLI calls it: the Vercel CLI login belongs to the person running
// the CLI on this machine, and the provider sends it only to apiBaseURL, the
// Vercel API the CLI uses it for.
func ResolveToken(token string) (string, error) {
	return defaultTokenSources.resolve(token)
}

// EnvironmentToken returns the token of VERCEL_TOKEN, else VERCEL_API_TOKEN, else "".
// It never reads the Vercel CLI login, so a connection built from an
// inventory gets only the credentials the inventory or the environment holds.
func EnvironmentToken() string {
	return defaultTokenSources.envToken()
}

func (s tokenSources) envToken() string {
	for _, env := range []string{EnvToken, EnvAPIToken} {
		if t := strings.TrimSpace(s.getenv(env)); t != "" {
			log.Debug().Str("env", env).Msg("vercel> using the token from the environment")
			return t
		}
	}
	return ""
}

func (s tokenSources) resolve(token string) (string, error) {
	if t := strings.TrimSpace(token); t != "" {
		log.Debug().Msg("vercel> using the token from --token")
		return t, nil
	}
	if t := s.envToken(); t != "" {
		return t, nil
	}
	return s.cliToken()
}

// cliGlobalDirs lists the directories the Vercel CLI may keep its config and
// login in, in the order the CLI tries them (getGlobalPathConfig in
// packages/cli-config/src/paths.ts). The CLI uses the first one that exists.
func (s tokenSources) cliGlobalDirs() []string {
	home, _ := s.homeDir()
	appData := s.getenv("APPDATA")
	if appData == "" && home != "" {
		appData = filepath.Join(home, "AppData", "Roaming")
	}
	xdgDataHome := s.getenv("XDG_DATA_HOME")

	// The data directories of xdg-app-paths 5.1.0 for an app name.
	dataDirs := func(name string) []string {
		var dirs []string
		switch {
		case xdgDataHome != "":
			dirs = append(dirs, filepath.Join(xdgDataHome, name))
		case s.goos == "windows":
			if appData != "" {
				dirs = append(dirs, filepath.Join(appData, name, "Data"))
			}
		case s.goos == "darwin":
			if home != "" {
				dirs = append(dirs, filepath.Join(home, "Library", "Application Support", name))
			}
		default:
			if home != "" {
				dirs = append(dirs, filepath.Join(home, ".local", "share", name))
			}
		}
		for _, d := range filepath.SplitList(s.getenv("XDG_DATA_DIRS")) {
			if d != "" {
				dirs = append(dirs, filepath.Join(d, name))
			}
		}
		return dirs
	}

	dirs := dataDirs(vercelAppName)
	if s.goos == "windows" && xdgDataHome == "" && appData != "" {
		// Where releases built with xdg-app-paths 5.5 saved the config.
		dirs = append(dirs, filepath.Join(appData, "xdg.data", vercelAppName))
	}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, ".now"))
	}
	return append(dirs, dataDirs(vercelLegacyAppName)...)
}

func (s tokenSources) cliGlobalDir() string {
	for _, dir := range s.cliGlobalDirs() {
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			return dir
		}
	}
	return ""
}

// cliToken reads the token the Vercel CLI saved at login from auth.json. It
// never writes to the CLI's files: an expired login is an error that says how
// to renew it, and a login kept in the OS keyring is an error that says how
// to pass a token instead.
func (s tokenSources) cliToken() (string, error) {
	dir := s.cliGlobalDir()
	if dir == "" {
		return "", nil
	}
	authPath := filepath.Join(dir, "auth.json")

	var auth vercelAuthFile
	data, err := os.ReadFile(authPath)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return "", fmt.Errorf("cannot read the Vercel CLI login %s: %w", authPath, err)
	default:
		// The error of a failed parse is left out: it can quote the file,
		// which holds the token.
		if json.Unmarshal(bytes.TrimPrefix(data, []byte("\uFEFF")), &auth) != nil {
			return "", fmt.Errorf("cannot parse the Vercel CLI login %s", authPath)
		}
	}

	if t := strings.TrimSpace(auth.Token); t != "" {
		if auth.ExpiresAt != nil && int64(*auth.ExpiresAt) < s.now().Unix() {
			return "", fmt.Errorf("the Vercel CLI login in %s has expired: run `vercel whoami` to renew it (or `vercel login`), or use --token or set %s", authPath, EnvToken)
		}
		log.Debug().Str("path", authPath).Msg("vercel> using the token of the Vercel CLI login")
		return t, nil
	}

	storage := strings.TrimSpace(s.getenv(envTokenStorage))
	if storage == "" {
		storage = s.cliCredStorage(dir)
	}
	if storage == "keyring" || storage == "auto" {
		return "", fmt.Errorf("the Vercel CLI keeps its login in the OS keyring (credStorage %q), which cannot be read here: use --token or set %s", storage, EnvToken)
	}
	return "", nil
}

// cliCredStorage returns the credStorage setting of the Vercel CLI's
// config.json, or "" when it has none.
func (s tokenSources) cliCredStorage(dir string) string {
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		return ""
	}
	var cfg vercelGlobalConfig
	if json.Unmarshal(bytes.TrimPrefix(data, []byte("\uFEFF")), &cfg) != nil {
		return ""
	}
	return strings.TrimSpace(cfg.CredStorage)
}
