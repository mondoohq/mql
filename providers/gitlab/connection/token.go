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
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"sigs.k8s.io/yaml"
)

// Environment variables glab reads. The token names are checked in glab's
// order; the host names give the GitLab instance when --url is not set.
// glab's third token name, OAUTH_TOKEN, is left out: glab sends it as an
// OAuth or a personal access token depending on the stored login, so a
// provider without that login cannot tell which it is.
var (
	EnvTokens = []string{"GITLAB_TOKEN", "GITLAB_ACCESS_TOKEN"}
	EnvHosts  = []string{"GITLAB_HOST", "GITLAB_URI", "GL_HOST"}
)

const (
	// envIsOAuth2 set to "true" marks a token from EnvTokens as an OAuth
	// access token, as it does for glab.
	envIsOAuth2      = "GLAB_IS_OAUTH2"
	envGlabConfigDir = "GLAB_CONFIG_DIR"
	defaultHost      = "gitlab.com"

	// glab refreshes an OAuth token this long before it expires, so a token
	// inside the window is one glab itself would no longer send.
	oauthGracePeriod = 5 * time.Minute
)

// MissingTokenError is the error when no source has a token.
const MissingTokenError = "a valid GitLab token is required: pass --token '<yourtoken>', set GITLAB_TOKEN, or log in with `glab auth login`"

// Token is a GitLab API token and how it has to be sent.
type Token struct {
	Value string
	// OAuth marks an OAuth access token, sent as a bearer token. Any other
	// token is sent in the PRIVATE-TOKEN header.
	OAuth bool
}

// glabConfig is the part of glab's config.yml that holds credentials: one
// entry per GitLab host, keyed by host name.
type glabConfig struct {
	Hosts map[string]map[string]any `json:"hosts"`
}

// tokenSources is where ResolveToken looks for a token. Tests replace it.
type tokenSources struct {
	getenv          func(string) string
	glabConfigPaths func() []string
	now             func() time.Time
}

var defaultTokenSources = tokenSources{
	getenv:          os.Getenv,
	glabConfigPaths: glabConfigPaths,
	now:             time.Now,
}

// glabConfigPaths lists where glab looks for config.yml, in glab's order:
// $GLAB_CONFIG_DIR alone when it is set, otherwise ~/.config/glab-cli (the
// legacy location, still preferred when it exists), then the XDG config home
// ($XDG_CONFIG_HOME, else ~/Library/Application Support on macOS,
// %LOCALAPPDATA% on Windows, ~/.config elsewhere), then the OS config
// directory, which differs from the XDG one only on Windows (%AppData%).
// Every path is listed; the reader skips the ones that do not exist, so the
// first existing file wins, as in glab.
func glabConfigPathsFrom(getenv func(string) string) []string {
	if dir := getenv(envGlabConfigDir); dir != "" {
		return []string{filepath.Join(dir, "config.yml")}
	}
	var dirs []string
	home, _ := os.UserHomeDir()
	if home != "" {
		dirs = append(dirs, filepath.Join(home, ".config"))
	}
	if x := getenv("XDG_CONFIG_HOME"); x != "" {
		dirs = append(dirs, x)
	} else {
		switch runtime.GOOS {
		case "darwin":
			if home != "" {
				dirs = append(dirs, filepath.Join(home, "Library", "Application Support"))
			}
		case "windows":
			if x := getenv("LOCALAPPDATA"); x != "" {
				dirs = append(dirs, x)
			}
		}
	}
	if dir, err := os.UserConfigDir(); err == nil {
		dirs = append(dirs, dir)
	}

	var paths []string
	seen := map[string]bool{}
	for _, dir := range dirs {
		p := filepath.Join(dir, "glab-cli", "config.yml")
		if !seen[p] {
			seen[p] = true
			paths = append(paths, p)
		}
	}
	return paths
}

func glabConfigPaths() []string {
	return glabConfigPathsFrom(os.Getenv)
}

// ResolveURL returns the GitLab base URL: the explicit URL (the --url flag),
// else the host glab reads from GITLAB_HOST, GITLAB_URI or GL_HOST. A bare
// host name becomes an https URL. It returns "" when none is set, which means
// gitlab.com.
func ResolveURL(explicit string) string {
	return defaultTokenSources.resolveURL(explicit)
}

func (s tokenSources) resolveURL(explicit string) string {
	if u := strings.TrimSpace(explicit); u != "" {
		return u
	}
	for _, env := range EnvHosts {
		h := strings.TrimSpace(s.getenv(env))
		if h == "" {
			continue
		}
		log.Debug().Str("source", env).Msg("gitlab> using GitLab URL from environment")
		if !strings.Contains(h, "://") {
			h = "https://" + h
		}
		return h
	}
	return ""
}

// ResolveToken finds the GitLab token from the explicit token (the --token
// flag or the token option), else GITLAB_TOKEN, else GITLAB_ACCESS_TOKEN. It
// returns an empty Token with no error when none is set. It never reads
// glab's login: that is ResolveCLIToken, for the CLI only.
func ResolveToken(token string) Token {
	return defaultTokenSources.resolveExplicit(token)
}

// ResolveCLIToken is ResolveToken, then the token `glab auth login` saved for
// the instance at baseURL ("" means gitlab.com). glab's token is only used
// when baseURL is the API endpoint glab itself sends it to (the host entry's
// api_protocol and api_host); a token glab saved for any other host or
// scheme is never sent. Call it only where the user runs the CLI, never for
// an inventory, whose URL the user of this machine did not choose.
func ResolveCLIToken(token string, baseURL string) (Token, error) {
	return defaultTokenSources.resolve(token, baseURL)
}

func (s tokenSources) resolveExplicit(token string) Token {
	if t := strings.TrimSpace(token); t != "" {
		log.Debug().Str("source", "flag").Msg("gitlab> using GitLab token")
		return Token{Value: t}
	}
	for _, env := range EnvTokens {
		if t := strings.TrimSpace(s.getenv(env)); t != "" {
			log.Debug().Str("source", env).Msg("gitlab> using GitLab token")
			return Token{Value: t, OAuth: s.getenv(envIsOAuth2) == "true"}
		}
	}
	return Token{}
}

func (s tokenSources) resolve(token string, baseURL string) (Token, error) {
	if t := s.resolveExplicit(token); t.Value != "" {
		return t, nil
	}
	target, err := parseTarget(baseURL)
	if err != nil {
		return Token{}, err
	}
	return s.glabToken(target)
}

// apiTarget is the scheme and host[:port] a request goes to.
type apiTarget struct {
	scheme string
	host   string
}

func (t apiTarget) String() string { return t.scheme + "://" + t.host }

// parseTarget reduces a GitLab base URL to its scheme and normalized host.
// An empty URL is https://gitlab.com, the provider's default.
func parseTarget(baseURL string) (apiTarget, error) {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		return apiTarget{scheme: "https", host: defaultHost}, nil
	}
	if !strings.Contains(baseURL, "://") {
		baseURL = "https://" + baseURL
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" {
		return apiTarget{}, fmt.Errorf("cannot parse GitLab URL %q", baseURL)
	}
	scheme := strings.ToLower(u.Scheme)
	return apiTarget{scheme: scheme, host: normalizeHost(u.Host, scheme)}, nil
}

// normalizeHost lowercases a host and drops the port that is the default for
// scheme, so "GitLab.example.com:443" and "gitlab.example.com" match.
func normalizeHost(host string, scheme string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if _, rest, ok := strings.Cut(host, "://"); ok {
		host = rest
	}
	host = strings.TrimSuffix(host, "/")
	if (scheme == "https" && strings.HasSuffix(host, ":443")) || (scheme == "http" && strings.HasSuffix(host, ":80")) {
		host = host[:strings.LastIndex(host, ":")]
	}
	return host
}

// glabToken reads the token glab stored for target from the first glab
// config file that exists. A host without a token yields an empty Token,
// unless glab keeps that host's token in the OS keyring or the stored OAuth
// token has expired: both are errors that say what to do.
func (s tokenSources) glabToken(target apiTarget) (Token, error) {
	for _, path := range s.glabConfigPaths() {
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return Token{}, fmt.Errorf("cannot read glab config %s: %w", path, err)
		}
		var cfg glabConfig
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return Token{}, fmt.Errorf("cannot parse glab config %s: %w", path, err)
		}
		return s.hostToken(cfg.Hosts, target, path)
	}
	return Token{}, nil
}

// glabEndpoint is where glab sends the token of a host entry: api_protocol
// (default https) and api_host (default the entry's own host name).
func glabEndpoint(key string, entry map[string]any) apiTarget {
	scheme := strings.ToLower(strings.TrimSpace(stringValue(entry["api_protocol"])))
	if scheme == "" {
		scheme = "https"
	}
	host := strings.TrimSpace(stringValue(entry["api_host"]))
	if host == "" {
		host = key
	}
	return apiTarget{scheme: scheme, host: normalizeHost(host, scheme)}
}

func (s tokenSources) hostToken(hosts map[string]map[string]any, target apiTarget, path string) (Token, error) {
	// The entry named after target's host wins. Otherwise the one entry
	// whose API host it is; two such entries are ambiguous.
	var entry map[string]any
	var key string
	var apiMatches []string
	for k, e := range hosts {
		if normalizeHost(k, target.scheme) == target.host {
			entry, key = e, k
			break
		}
		if glabEndpoint(k, e).host == target.host {
			apiMatches = append(apiMatches, k)
		}
	}
	if entry == nil {
		switch len(apiMatches) {
		case 0:
			return Token{}, nil
		case 1:
			key = apiMatches[0]
			entry = hosts[key]
		default:
			slices.Sort(apiMatches)
			return Token{}, fmt.Errorf("glab config %s has several hosts with the API host %s (%s); pass --token or set GITLAB_TOKEN", path, target.host, strings.Join(apiMatches, ", "))
		}
	}
	host := normalizeHost(key, target.scheme)

	token := strings.TrimSpace(stringValue(entry["token"]))
	if token == "" {
		if stringValue(entry["use_keyring"]) == "true" {
			return Token{}, fmt.Errorf("glab keeps the token for %s in the OS keyring, which mql does not read; pass --token or set GITLAB_TOKEN", host)
		}
		return Token{}, nil
	}

	if endpoint := glabEndpoint(key, entry); endpoint != target {
		return Token{}, fmt.Errorf("glab sends its token for %s to %s, not to %s; pass --token or set GITLAB_TOKEN to use another endpoint", host, endpoint, target)
	}

	if stringValue(entry["is_oauth2"]) != "true" {
		log.Debug().Str("source", path).Str("host", host).Msg("gitlab> using GitLab token from glab")
		return Token{Value: token}, nil
	}

	if raw := strings.TrimSpace(stringValue(entry["oauth2_expiry_date"])); raw != "" {
		expiry, err := parseGlabExpiry(raw)
		if err != nil {
			return Token{}, fmt.Errorf("cannot read the expiry of the glab OAuth token for %s in %s: %w", host, path, err)
		}
		if !s.now().Add(oauthGracePeriod).Before(expiry) {
			return Token{}, fmt.Errorf("the glab OAuth token for %s expired at %s; run `glab auth status --hostname %s` to refresh it, or `glab auth login --hostname %s`", host, expiry.Format(time.RFC3339), host, host)
		}
	}
	log.Debug().Str("source", path).Str("host", host).Msg("gitlab> using GitLab OAuth token from glab")
	return Token{Value: token, OAuth: true}, nil
}

// parseGlabExpiry reads oauth2_expiry_date. glab writes RFC 3339 and still
// accepts the RFC 822 forms older releases wrote.
func parseGlabExpiry(s string) (time.Time, error) {
	for _, layout := range []string{time.RFC3339, time.RFC822, time.RFC822Z} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("unknown time format %q", s)
}

// stringValue renders a YAML scalar as glab reads it: glab stores every value
// as a string, but a hand-edited file may hold an unquoted true.
func stringValue(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	default:
		return fmt.Sprint(x)
	}
}
