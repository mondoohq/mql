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
	"time"

	"github.com/BurntSushi/toml"
	"github.com/golang-jwt/jwt/v5"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// EnvProfile selects an Atlas CLI profile, as it does for the atlas CLI.
	EnvProfile = "MONGODB_ATLAS_PROFILE"
	// EnvMongoCLIProfile is the MongoCLI spelling of EnvProfile, which the
	// atlas CLI still reads.
	EnvMongoCLIProfile = "MCLI_PROFILE"

	atlasCLIDefaultProfile = "default"
	atlasCLICloudGov       = "cloudgov"
	atlasCLIGovURL         = "https://cloud.mongodbgov.com"

	atlasCLIUserAccount       = "user_account"
	atlasCLIUserAccountLegacy = "user_account_legacy"
)

// atlasCLIProfile is the part of an Atlas CLI profile in config.toml that
// mql reads. The atlas CLI writes the secrets to the OS keyring when one is
// available; then the file has the auth_type but none of the secrets.
type atlasCLIProfile struct {
	AuthType      string `toml:"auth_type"`
	Service       string `toml:"service"`
	OrgID         string `toml:"org_id"`
	OpsManagerURL string `toml:"ops_manager_url"`
	BaseURL       string `toml:"base_url"`
	PublicAPIKey  string `toml:"public_api_key"`
	PrivateAPIKey string `toml:"private_api_key"`
	ClientID      string `toml:"client_id"`
	ClientSecret  string `toml:"client_secret"`
	AccessToken   string `toml:"access_token"`
	RefreshToken  string `toml:"refresh_token"`
	TokenExpiry   string `toml:"token_expiry"`
}

// AtlasCLICredentials are the credentials of one Atlas CLI profile, together
// with the API host that profile talks to. They are applied to a connection
// as one unit, so a profile's secret never goes to another host.
type AtlasCLICredentials struct {
	Profile      string
	Path         string
	BaseURL      string
	OrgID        string
	PublicKey    string
	PrivateKey   string
	ClientID     string
	ClientSecret string
	AccessToken  string
}

// Source names where the credentials came from, for logs. It never holds a
// secret.
func (c *AtlasCLICredentials) Source() string {
	return fmt.Sprintf("atlas CLI profile %q in %s", c.Profile, c.Path)
}

// Apply puts the profile's credentials and its API host into conf. It
// replaces any base URL already in conf, since the profile's secret may
// only go to the host the profile names.
func (c *AtlasCLICredentials) Apply(conf *inventory.Config) {
	if conf.Options == nil {
		conf.Options = map[string]string{}
	}
	delete(conf.Options, OptionBaseURL)
	if c.BaseURL != "" {
		conf.Options[OptionBaseURL] = c.BaseURL
	}
	if c.OrgID != "" && conf.Options[OptionOrgID] == "" {
		conf.Options[OptionOrgID] = c.OrgID
	}
	switch {
	case c.ClientID != "":
		conf.Options[OptionClientID] = c.ClientID
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(CredentialClientSecret, c.ClientSecret))
	case c.PublicKey != "":
		conf.Options[OptionPublicKey] = c.PublicKey
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(CredentialPrivateKey, c.PrivateKey))
	case c.AccessToken != "":
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(CredentialAccessToken, c.AccessToken))
	}
}

// atlasCLISources is where ResolveAtlasCLIProfile looks. Tests replace it.
type atlasCLISources struct {
	getenv     func(string) string
	configPath func() (string, error)
	now        func() time.Time
}

var defaultAtlasCLISources = atlasCLISources{
	getenv:     os.Getenv,
	configPath: atlasCLIConfigPath,
	now:        time.Now,
}

// atlasCLIConfigPath is where the atlas CLI keeps config.toml: the OS config
// directory (~/Library/Application Support on macOS, $XDG_CONFIG_HOME or
// ~/.config on Linux, %AppData% on Windows) plus atlascli, as in
// CLIConfigHome of github.com/mongodb/atlas-cli-core/config.
func atlasCLIConfigPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "atlascli", "config.toml"), nil
}

// ResolveAtlasCLIProfile reads the credentials of an Atlas CLI profile. The
// profile is profileName (the --profile flag), else MONGODB_ATLAS_PROFILE,
// else MCLI_PROFILE, else the only profile in the file, else "default". A
// profile that was named and has no usable credential is an error. It
// returns nil with no error when no profile was named and none applies.
func ResolveAtlasCLIProfile(profileName string) (*AtlasCLICredentials, error) {
	return defaultAtlasCLISources.resolve(profileName)
}

func (s atlasCLISources) resolve(profileName string) (*AtlasCLICredentials, error) {
	name := strings.TrimSpace(profileName)
	for _, env := range []string{EnvProfile, EnvMongoCLIProfile} {
		if name != "" {
			break
		}
		name = strings.TrimSpace(s.getenv(env))
	}
	explicit := name != ""
	// The atlas CLI lower-cases profile names.
	name = strings.ToLower(name)

	path, err := s.configPath()
	if err != nil {
		if explicit {
			return nil, fmt.Errorf("atlas CLI profile %q requested, but the atlas CLI config directory is unknown: %w", name, err)
		}
		return nil, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if explicit {
			return nil, fmt.Errorf("atlas CLI profile %q requested, but %s does not exist (run `atlas auth login --profile %s`)", name, path, name)
		}
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read atlas CLI config %s: %w", path, err)
	}

	profiles, err := parseAtlasCLIConfig(data)
	if err != nil {
		return nil, fmt.Errorf("cannot parse atlas CLI config %s: %w", path, err)
	}

	if !explicit {
		name = atlasCLIDefaultProfile
		if len(profiles) == 1 {
			for only := range profiles {
				name = only
			}
		}
	}
	profile, ok := profiles[name]
	if !ok {
		if explicit {
			return nil, fmt.Errorf("atlas CLI profile %q not found in %s", name, path)
		}
		return nil, nil
	}
	return profile.credentials(name, path, explicit, s.now())
}

// parseAtlasCLIConfig returns the profiles of config.toml: every table. Top
// level keys such as version and telemetry_enabled are global settings.
func parseAtlasCLIConfig(data []byte) (map[string]atlasCLIProfile, error) {
	var raw map[string]toml.Primitive
	md, err := toml.Decode(string(data), &raw)
	if err != nil {
		return nil, err
	}
	profiles := map[string]atlasCLIProfile{}
	for key, prim := range raw {
		if md.Type(key) != "Hash" {
			continue
		}
		var p atlasCLIProfile
		if err := md.PrimitiveDecode(prim, &p); err != nil {
			return nil, fmt.Errorf("profile %q: %w", key, err)
		}
		profiles[strings.ToLower(key)] = p
	}
	return profiles, nil
}

func (p *atlasCLIProfile) credentials(name, path string, explicit bool, now time.Time) (*AtlasCLICredentials, error) {
	baseURL, err := p.apiBaseURL()
	if err != nil {
		return nil, fmt.Errorf("atlas CLI profile %q in %s: %w", name, path, err)
	}
	creds := &AtlasCLICredentials{
		Profile: name,
		Path:    path,
		BaseURL: baseURL,
		OrgID:   strings.TrimSpace(p.OrgID),
	}

	clientID, clientSecret := strings.TrimSpace(p.ClientID), strings.TrimSpace(p.ClientSecret)
	publicKey, privateKey := strings.TrimSpace(p.PublicAPIKey), strings.TrimSpace(p.PrivateAPIKey)
	accessToken := strings.TrimSpace(p.AccessToken)

	// Same order as Profile.AuthType in atlas-cli-core: a service account,
	// then an API key, then the auth_type the profile records.
	switch {
	case clientID != "" && clientSecret != "":
		creds.ClientID, creds.ClientSecret = clientID, clientSecret
		return creds, nil
	case publicKey != "" && privateKey != "":
		creds.PublicKey, creds.PrivateKey = publicKey, privateKey
		return creds, nil
	case accessToken != "" && (p.AuthType == atlasCLIUserAccount || p.AuthType == atlasCLIUserAccountLegacy || p.AuthType == ""):
		expiry, err := p.accessTokenExpiry()
		if err != nil {
			return nil, fmt.Errorf("atlas CLI profile %q in %s: cannot read the access token's expiry: %w", name, path, err)
		}
		if !expiry.IsZero() && !now.Before(expiry.Add(-time.Minute)) {
			return nil, fmt.Errorf("the atlas CLI login of profile %q expired at %s; run any atlas command with --profile %s (such as `atlas projects list --profile %s`) to refresh it, or `atlas auth login --profile %s` to log in again",
				name, expiry.UTC().Format(time.RFC3339), name, name, name)
		}
		creds.AccessToken = accessToken
		return creds, nil
	}

	if p.AuthType != "" {
		return nil, fmt.Errorf("atlas CLI profile %q (%s) has no credentials in %s; the atlas CLI likely stored them in the OS keyring, which mql does not read. Pass --public-key/--private-key or --client-id/--client-secret, or set MONGODB_ATLAS_PUBLIC_API_KEY/MONGODB_ATLAS_PRIVATE_API_KEY or MONGODB_ATLAS_CLIENT_ID/MONGODB_ATLAS_CLIENT_SECRET",
			name, p.AuthType, path)
	}
	if explicit {
		return nil, fmt.Errorf("atlas CLI profile %q has no credentials in %s (run `atlas auth login --profile %s`)", name, path, name)
	}
	return nil, nil
}

// apiBaseURL is the API host the atlas CLI uses for the profile, as in
// baseURLOption of the atlas CLI's internal/store: ops_manager_url (or its
// alias base_url), else the Atlas for Government host for the cloudgov
// service, else "" for the default cloud.mongodb.com.
func (p *atlasCLIProfile) apiBaseURL() (string, error) {
	raw := strings.TrimSpace(p.OpsManagerURL)
	if raw == "" {
		raw = strings.TrimSpace(p.BaseURL)
	}
	if raw == "" {
		if strings.TrimSpace(p.Service) == atlasCLICloudGov {
			return atlasCLIGovURL, nil
		}
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("ops_manager_url %q is not an http(s) URL", raw)
	}
	return strings.TrimSuffix(raw, "/"), nil
}

// accessTokenExpiry is when the profile's access token expires: token_expiry,
// which `atlas auth login` writes, else the token's own exp claim. A zero
// time means the token states no expiry.
func (p *atlasCLIProfile) accessTokenExpiry() (time.Time, error) {
	if v := strings.TrimSpace(p.TokenExpiry); v != "" {
		return time.Parse(time.RFC3339, v)
	}
	claims := jwt.RegisteredClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(strings.TrimSpace(p.AccessToken), &claims); err != nil {
		return time.Time{}, err
	}
	if claims.ExpiresAt == nil {
		return time.Time{}, nil
	}
	return claims.ExpiresAt.Time, nil
}
