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
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"
	"github.com/rs/zerolog/log"
)

const (
	// EnvAPIToken is the API token variable that wrangler, the Cloudflare
	// Terraform provider and cloudflare-go read.
	EnvAPIToken = "CLOUDFLARE_API_TOKEN"
	// EnvLegacyAPIToken is wrangler's older name for EnvAPIToken.
	EnvLegacyAPIToken = "CF_API_TOKEN"
	// EnvDeprecatedToken is the provider's own token variable, replaced by
	// EnvAPIToken.
	EnvDeprecatedToken = "CLOUDFLARE_TOKEN"
	// EnvAuthProfile selects a wrangler auth profile, as it does for wrangler.
	EnvAuthProfile = "CLOUDFLARE_AUTH_PROFILE"

	// OptionAuthSource is the connection option that records where the
	// credential came from, so the connection knows it holds a wrangler OAuth
	// token.
	OptionAuthSource = "auth-source"

	wranglerDefaultProfile = "default"
)

// profileNameRe is the profile name syntax wrangler accepts.
var profileNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)

// TokenSource says where ResolveToken found the token.
type TokenSource string

const (
	SourceNone          TokenSource = ""
	SourceFlag          TokenSource = "flag"
	SourceEnv           TokenSource = "env"
	SourceWranglerOAuth TokenSource = "wrangler-oauth"
	SourceWranglerToken TokenSource = "wrangler-api-token"
)

// FromWrangler reports whether the token was read from wrangler's config.
func (s TokenSource) FromWrangler() bool {
	return s == SourceWranglerOAuth || s == SourceWranglerToken
}

// wranglerAuthConfig is wrangler's per-profile auth file,
// <config dir>/config/<profile>.toml, written by `wrangler login`.
// api_token is only written by the `wrangler config` command of wrangler v1,
// which wrangler still accepts.
type wranglerAuthConfig struct {
	OAuthToken     string   `toml:"oauth_token"`
	RefreshToken   string   `toml:"refresh_token"`
	ExpirationTime string   `toml:"expiration_time"`
	Scopes         []string `toml:"scopes"`
	APIToken       string   `toml:"api_token"`
}

// tokenSources is where ResolveToken looks for a token. Tests replace it.
type tokenSources struct {
	getenv            func(string) string
	wranglerConfigDir func() string
	getwd             func() (string, error)
	now               func() time.Time
	warnDeprecated    func(old, replacement string)
}

var deprecationOnce sync.Once

func warnDeprecatedEnv(old, replacement string) {
	deprecationOnce.Do(func() {
		log.Warn().Msgf("%s is deprecated and will be removed in Mondoo 16, use %s instead", old, replacement)
	})
}

var defaultTokenSources = tokenSources{
	getenv:            os.Getenv,
	wranglerConfigDir: wranglerConfigDir,
	getwd:             os.Getwd,
	now:               time.Now,
	warnDeprecated:    warnDeprecatedEnv,
}

// wranglerConfigDir returns wrangler's global config directory, resolved as
// wrangler does (getGlobalConfigPath in workers-utils): ~/.wrangler when that
// directory exists, else .wrangler under the XDG config directory, which is
// $XDG_CONFIG_HOME when set, else ~/Library/Preferences on macOS,
// %APPDATA%\xdg.config on Windows and ~/.config elsewhere.
func wranglerConfigDir() string {
	home, _ := os.UserHomeDir()
	if home != "" {
		legacy := filepath.Join(home, ".wrangler")
		if fi, err := os.Stat(legacy); err == nil && fi.IsDir() {
			return legacy
		}
	}
	return filepath.Join(xdgConfigDir(runtime.GOOS, os.Getenv, home), ".wrangler")
}

func xdgConfigDir(goos string, getenv func(string) string, home string) string {
	if dir := getenv("XDG_CONFIG_HOME"); dir != "" {
		return dir
	}
	switch goos {
	case "darwin":
		return filepath.Join(home, "Library", "Preferences")
	case "windows":
		appData := getenv("APPDATA")
		if appData == "" {
			appData = filepath.Join(home, "AppData", "Roaming")
		}
		return filepath.Join(appData, "xdg.config")
	default:
		return filepath.Join(home, ".config")
	}
}

// ResolveToken finds the Cloudflare API token for the CLI. The first
// non-empty source wins: the explicit token (the --token flag),
// CLOUDFLARE_API_TOKEN, CF_API_TOKEN, the deprecated CLOUDFLARE_TOKEN, then
// the token wrangler stored with `wrangler login`. It returns "" and
// SourceNone with no error when no source has a token.
func ResolveToken(token string) (string, TokenSource, error) {
	return defaultTokenSources.resolve(token)
}

// ResolveEnvToken is ResolveToken without the wrangler login. Connections
// built from an inventory use it, so a login file on this host is only read
// on the CLI path.
func ResolveEnvToken() (string, TokenSource) {
	return defaultTokenSources.resolveEnv("")
}

func (s tokenSources) resolve(token string) (string, TokenSource, error) {
	if t, src := s.resolveEnv(token); t != "" {
		return t, src, nil
	}
	return s.wranglerToken()
}

func (s tokenSources) resolveEnv(token string) (string, TokenSource) {
	if t := strings.TrimSpace(token); t != "" {
		return t, SourceFlag
	}
	for _, env := range []string{EnvAPIToken, EnvLegacyAPIToken} {
		if t := strings.TrimSpace(s.getenv(env)); t != "" {
			log.Debug().Str("env", env).Msg("cloudflare> using API token from the environment")
			return t, SourceEnv
		}
	}
	if t := strings.TrimSpace(s.getenv(EnvDeprecatedToken)); t != "" {
		s.warnDeprecated(EnvDeprecatedToken, EnvAPIToken)
		log.Debug().Str("env", EnvDeprecatedToken).Msg("cloudflare> using API token from the environment")
		return t, SourceEnv
	}
	return "", SourceNone
}

// wranglerToken reads the token of the active wrangler auth profile. The
// profile is CLOUDFLARE_AUTH_PROFILE, else the profile bound to the working
// directory with `wrangler auth activate`, else "default". A profile chosen by
// name or by directory that has no token is an error, so a scan never runs
// against another account.
func (s tokenSources) wranglerToken() (string, TokenSource, error) {
	dir := s.wranglerConfigDir()
	profile := strings.TrimSpace(s.getenv(EnvAuthProfile))
	chosen := profile != ""
	if profile == "" {
		var err error
		profile, err = s.boundProfile(dir)
		if err != nil {
			return "", SourceNone, err
		}
		chosen = profile != ""
	}
	if profile == "" {
		profile = wranglerDefaultProfile
	}
	if !profileNameRe.MatchString(profile) {
		return "", SourceNone, fmt.Errorf("invalid wrangler auth profile %q", profile)
	}

	path := filepath.Join(dir, "config", profile+".toml")
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		encPath := filepath.Join(dir, "config", profile+".enc")
		if _, encErr := os.Stat(encPath); encErr == nil {
			return "", SourceNone, fmt.Errorf("wrangler keeps the login of profile %q in the OS keyring, which this provider does not read; set %s or use --token", profile, EnvAPIToken)
		}
		if chosen {
			return "", SourceNone, fmt.Errorf("wrangler auth profile %q has no login in %s (run `wrangler login --profile %s`)", profile, path, profile)
		}
		return "", SourceNone, nil
	}
	if err != nil {
		return "", SourceNone, fmt.Errorf("cannot read wrangler config %s: %w", path, err)
	}

	var cfg wranglerAuthConfig
	if _, err := toml.Decode(string(data), &cfg); err != nil {
		return "", SourceNone, fmt.Errorf("cannot parse wrangler config %s: %w", path, err)
	}
	return cfg.token(path, profile, chosen, s.now())
}

func (c *wranglerAuthConfig) token(path string, profile string, chosen bool, now time.Time) (string, TokenSource, error) {
	if t := strings.TrimSpace(c.OAuthToken); t != "" {
		// wrangler writes the expiry as an ISO 8601 timestamp and treats a
		// login without one as expired.
		expiry, err := time.Parse(time.RFC3339, strings.TrimSpace(c.ExpirationTime))
		if err != nil || !now.Before(expiry) {
			return "", SourceNone, fmt.Errorf("the wrangler login in %s has expired; run `wrangler whoami` to refresh it, or `wrangler login`", path)
		}
		log.Debug().Str("profile", profile).Time("expires", expiry).Strs("scopes", c.Scopes).
			Msg("cloudflare> using the OAuth token of the wrangler login")
		return t, SourceWranglerOAuth, nil
	}
	if t := strings.TrimSpace(c.APIToken); t != "" {
		log.Debug().Str("profile", profile).Msg("cloudflare> using the API token from the wrangler config")
		return t, SourceWranglerToken, nil
	}
	if chosen {
		return "", SourceNone, fmt.Errorf("wrangler auth profile %q has no login in %s (run `wrangler login --profile %s`)", profile, path, profile)
	}
	return "", SourceNone, nil
}

// boundProfile returns the profile that `wrangler auth activate` bound to the
// working directory or its closest bound parent, or "" when none is bound.
func (s tokenSources) boundProfile(dir string) (string, error) {
	path := filepath.Join(dir, "profiles", "directory-bindings.json")
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("cannot read wrangler profile bindings %s: %w", path, err)
	}
	var bindings map[string]string
	if err := json.Unmarshal(data, &bindings); err != nil {
		return "", fmt.Errorf("cannot parse wrangler profile bindings %s: %w", path, err)
	}
	cwd, err := s.getwd()
	if err != nil {
		return "", nil
	}
	return profileForDir(filepath.Clean(cwd), bindings), nil
}

// profileForDir picks the binding of the longest directory that is cwd or a
// parent of it, as wrangler does.
func profileForDir(cwd string, bindings map[string]string) string {
	dirs := make([]string, 0, len(bindings))
	for d := range bindings {
		dirs = append(dirs, d)
	}
	sort.Slice(dirs, func(i, j int) bool { return len(dirs[i]) > len(dirs[j]) })
	for _, d := range dirs {
		if cwd == d || strings.HasPrefix(cwd, strings.TrimSuffix(d, string(filepath.Separator))+string(filepath.Separator)) {
			return bindings[d]
		}
	}
	return ""
}
