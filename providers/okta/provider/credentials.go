// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"gopkg.in/yaml.v3"
)

// Environment variables. The OKTA_API_* names, OKTA_ORG_NAME and
// OKTA_BASE_URL are the ones the Okta Terraform provider reads. The
// OKTA_CLIENT_* names are the ones the Okta Go SDK reads (the envconfig tags
// of okta.Configuration). OKTA_TOKEN is the provider's own name and is
// deprecated.
const (
	envOrgName      = "OKTA_ORG_NAME"
	envBaseURL      = "OKTA_BASE_URL"
	envAPIToken     = "OKTA_API_TOKEN"
	envAPIClientID  = "OKTA_API_CLIENT_ID"
	envAPIKey       = "OKTA_API_PRIVATE_KEY"
	envAPIKeyID     = "OKTA_API_PRIVATE_KEY_ID"
	envAPIScopes    = "OKTA_API_SCOPES"
	envClientOrgURL = "OKTA_CLIENT_ORGURL"
	envClientToken  = "OKTA_CLIENT_TOKEN"
	envClientMode   = "OKTA_CLIENT_AUTHORIZATIONMODE"
	envClientID     = "OKTA_CLIENT_CLIENTID"
	envClientScopes = "OKTA_CLIENT_SCOPES"
	envClientKey    = "OKTA_CLIENT_PRIVATEKEY"
	envClientKeyID  = "OKTA_CLIENT_PRIVATEKEYID"

	envDeprecatedToken = "OKTA_TOKEN"

	defaultBaseURL = "okta.com"

	authModeSSWS       = "SSWS"
	authModePrivateKey = "PrivateKey"
)

var deprecatedTokenWarning sync.Once

// oktaFile is the part of okta.yaml that holds the org and its credentials,
// as the Okta Go SDK and the Okta CLI write it.
type oktaFile struct {
	Okta struct {
		Client oktaClientFile `yaml:"client"`
	} `yaml:"okta"`
}

type oktaClientFile struct {
	OrgURL            string   `yaml:"orgUrl"`
	Token             string   `yaml:"token"`
	AuthorizationMode string   `yaml:"authorizationMode"`
	ClientID          string   `yaml:"clientId"`
	Scopes            []string `yaml:"scopes"`
	PrivateKey        string   `yaml:"privateKey"`
	PrivateKeyID      string   `yaml:"privateKeyId"`
}

// oktaSettings is the organization and the credentials of one connection.
type oktaSettings struct {
	organization      string
	authorizationMode string
	token             string
	clientID          string
	privateKey        string
	privateKeyID      string
	scopes            string
}

// settingsSources is where resolveSettings looks. Tests replace it.
type settingsSources struct {
	getenv     func(string) string
	configPath func() string
}

var defaultSettingsSources = settingsSources{
	getenv:     os.Getenv,
	configPath: oktaConfigPath,
}

// oktaConfigPath is ~/.okta/okta.yaml, the file the Okta Go SDK reads first.
// The SDK also reads a .okta.yaml next to its own source files, which never
// exists for a compiled binary, so that one is not read here.
func oktaConfigPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".okta", "okta.yaml")
}

// resolveSettings reads the organization and credentials from the flags,
// then the environment, then ~/.okta/okta.yaml. For each value the first
// source that has one wins. The file's credentials are used only when the
// flags and the environment supply none, so a token from one place is never
// paired with a key from another.
func (s settingsSources) resolveSettings(flags map[string]*llx.Primitive) (*oktaSettings, error) {
	res := &oktaSettings{
		authorizationMode: s.env(envClientMode),
		clientID:          firstNonEmpty(flag(flags, "client-id"), s.env(envAPIClientID), s.env(envClientID)),
		privateKey:        firstNonEmpty(flag(flags, "private-key"), s.env(envAPIKey), s.env(envClientKey)),
		privateKeyID:      firstNonEmpty(flag(flags, "private-key-id"), s.env(envAPIKeyID), s.env(envClientKeyID)),
		scopes:            firstNonEmpty(flag(flags, "scopes"), s.env(envAPIScopes), s.env(envClientScopes)),
	}

	tokenSource := ""
	for _, src := range []struct{ name, value string }{
		{"--token", flag(flags, "token")},
		{envAPIToken, s.env(envAPIToken)},
		{envClientToken, s.env(envClientToken)},
		{envDeprecatedToken, s.env(envDeprecatedToken)},
	} {
		if src.value != "" {
			res.token, tokenSource = src.value, src.name
			break
		}
	}

	res.organization = flag(flags, "organization")
	if res.organization == "" {
		if orgName := s.env(envOrgName); orgName != "" {
			res.organization = orgName + "." + firstNonEmpty(s.env(envBaseURL), defaultBaseURL)
		}
	}
	if res.organization == "" {
		org, err := organizationFromURL(s.env(envClientOrgURL))
		if err != nil {
			return nil, fmt.Errorf("invalid %s: %w", envClientOrgURL, err)
		}
		res.organization = org
	}

	credentialSource := ""
	if (res.token == "" && res.privateKey == "") || res.organization == "" {
		file, path, err := s.readConfigFile()
		if err != nil {
			return nil, err
		}
		if file != nil {
			if res.organization == "" {
				org, err := organizationFromURL(file.OrgURL)
				if err != nil {
					return nil, fmt.Errorf("invalid okta.client.orgUrl in %s: %w", path, err)
				}
				res.organization = org
			}
			if res.token == "" && res.privateKey == "" && (file.Token != "" || file.PrivateKey != "") {
				// A credential from this file may only go to the org the file
				// names, never to an org passed as a flag or variable.
				fileOrg, err := organizationFromURL(file.OrgURL)
				if err != nil {
					return nil, fmt.Errorf("invalid okta.client.orgUrl in %s: %w", path, err)
				}
				if fileOrg == "" {
					return nil, fmt.Errorf("%s has credentials but no okta.client.orgUrl", path)
				}
				if res.organization != "" && !strings.EqualFold(res.organization, fileOrg) {
					return nil, fmt.Errorf("the credentials in %s belong to %s, not %s: pass a token or service app credentials for %s", path, fileOrg, res.organization, res.organization)
				}
				res.organization = fileOrg
				res.token = strings.TrimSpace(file.Token)
				res.privateKey = strings.TrimSpace(file.PrivateKey)
				res.authorizationMode = firstNonEmpty(res.authorizationMode, strings.TrimSpace(file.AuthorizationMode))
				res.clientID = firstNonEmpty(res.clientID, strings.TrimSpace(file.ClientID))
				res.privateKeyID = firstNonEmpty(res.privateKeyID, strings.TrimSpace(file.PrivateKeyID))
				res.scopes = firstNonEmpty(res.scopes, strings.Join(file.Scopes, ","))
				credentialSource = path
			}
		}
	}

	// A credential passed as a flag is the caller's explicit choice, so it
	// decides the mode over OKTA_CLIENT_AUTHORIZATIONMODE.
	if flag(flags, "private-key") != "" {
		res.authorizationMode = authModePrivateKey
	} else if flag(flags, "token") != "" {
		res.authorizationMode = authModeSSWS
	}

	mode, err := res.mode()
	if err != nil {
		return nil, err
	}
	res.authorizationMode = mode

	switch {
	case credentialSource != "":
		log.Debug().Str("source", credentialSource).Str("mode", mode).Msg("okta> using credentials from okta.yaml")
	case mode == authModeSSWS:
		log.Debug().Str("source", tokenSource).Msg("okta> using API token")
		if tokenSource == envDeprecatedToken {
			deprecatedTokenWarning.Do(func() {
				log.Warn().Msgf("%s is deprecated and will be removed in Mondoo 16, use %s instead", envDeprecatedToken, envAPIToken)
			})
		}
	default:
		log.Debug().Msg("okta> using service app private key from flags or environment")
	}

	if res.organization == "" {
		return nil, errors.New("okta provider requires an organization. Pass --organization like `dev-123456.okta.com`, or set OKTA_ORG_NAME, OKTA_CLIENT_ORGURL or okta.client.orgUrl in ~/.okta/okta.yaml")
	}
	return res, nil
}

// mode decides between the API token and the service app key. An explicit
// authorization mode (OKTA_CLIENT_AUTHORIZATIONMODE or okta.yaml) picks one;
// otherwise a private key wins over a token, as it did before modes existed.
func (o *oktaSettings) mode() (string, error) {
	switch {
	case strings.EqualFold(o.authorizationMode, authModeSSWS):
		if o.token == "" {
			return "", errors.New("okta authorization mode SSWS requires an API token, use --token or OKTA_API_TOKEN")
		}
		return authModeSSWS, nil
	case strings.EqualFold(o.authorizationMode, authModePrivateKey):
		if o.privateKey == "" {
			return "", errors.New("okta authorization mode PrivateKey requires a private key, use --private-key or OKTA_API_PRIVATE_KEY")
		}
		return authModePrivateKey, nil
	case o.authorizationMode != "":
		return "", fmt.Errorf("okta authorization mode %q is not supported, use SSWS with an API token or PrivateKey with a service app", o.authorizationMode)
	case o.privateKey != "":
		return authModePrivateKey, nil
	case o.token != "":
		return authModeSSWS, nil
	default:
		return "", errors.New("no okta credentials provided, use --token (or OKTA_API_TOKEN) for an API token, or --client-id, --private-key, --private-key-id and --scopes (or OKTA_API_CLIENT_ID, OKTA_API_PRIVATE_KEY, OKTA_API_PRIVATE_KEY_ID and OKTA_API_SCOPES) for a service app, or configure ~/.okta/okta.yaml")
	}
}

// readConfigFile returns okta.client from ~/.okta/okta.yaml, or nil when
// the file does not exist.
func (s settingsSources) readConfigFile() (*oktaClientFile, string, error) {
	path := s.configPath()
	if path == "" {
		return nil, "", nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, path, nil
	}
	if err != nil {
		return nil, path, fmt.Errorf("cannot read okta config %s: %w", path, err)
	}
	var file oktaFile
	if err := yaml.Unmarshal(data, &file); err != nil {
		return nil, path, fmt.Errorf("cannot parse okta config %s: %w", path, err)
	}
	return &file.Okta.Client, path, nil
}

// organizationFromURL turns an org URL such as https://dev-123456.okta.com
// into the organization domain the connection takes. A bare domain is
// accepted too.
func organizationFromURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.Host == "" {
		return "", fmt.Errorf("no host in %q", raw)
	}
	return u.Host, nil
}

func (s settingsSources) env(name string) string {
	return strings.TrimSpace(s.getenv(name))
}

func flag(flags map[string]*llx.Primitive, name string) string {
	if x, ok := flags[name]; ok && len(x.Value) != 0 {
		return strings.TrimSpace(string(x.Value))
	}
	return ""
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
