// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/mistral/internal/mistralai"
)

const (
	// EnvAPIKey is the API key variable the Mistral SDKs read.
	EnvAPIKey = "MISTRAL_API_KEY"
	// EnvDeprecatedKey is a name only this provider reads. It is removed in Mondoo 16.
	EnvDeprecatedKey = "MISTRAL_KEY"
)

const (
	OptionToken     = "token"
	OptionBaseURL   = "base-url"
	OptionWorkspace = "workspace"
)

type MistralConnection struct {
	plugin.Connection
	Conf      *inventory.Config
	asset     *inventory.Asset
	client    *mistralai.Client
	token     string
	workspace string
}

func NewMistralConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*MistralConnection, error) {
	token := tokenFromConfig(conf)
	if token == "" {
		return nil, fmt.Errorf("mistral: API key is required (use --token or set MISTRAL_API_KEY)")
	}

	var opts []mistralai.ClientOption
	if conf.Options != nil {
		if raw := strings.TrimSpace(conf.Options[OptionBaseURL]); raw != "" {
			opts = append(opts, mistralai.WithBaseURL(raw))
		}
	}

	client := mistralai.NewClient(token, opts...)

	var workspace string
	if conf.Options != nil {
		workspace = strings.TrimSpace(conf.Options[OptionWorkspace])
	}

	conn := &MistralConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		client:     client,
		token:      token,
		workspace:  workspace,
	}

	return conn, nil
}

func (c *MistralConnection) Name() string {
	return "mistral"
}

func (c *MistralConnection) Asset() *inventory.Asset {
	return c.asset
}

func (c *MistralConnection) Client() *mistralai.Client {
	return c.client
}

func (c *MistralConnection) Workspace() string {
	return c.workspace
}

// tokenFromConfig resolves the API key in the same order as the openai and
// claude providers: an explicit --token option, then an inventory password
// credential, then the environment (see TokenFromEnv).
func tokenFromConfig(conf *inventory.Config) string {
	var option string
	if conf.Options != nil {
		option = strings.TrimSpace(conf.Options[OptionToken])
	}
	return firstNonEmpty(
		option,
		strings.TrimSpace(passwordSecret(conf)),
		TokenFromEnv(),
	)
}

var deprecatedKeyWarning sync.Once

// TokenFromEnv returns the API key from MISTRAL_API_KEY, then from the
// deprecated MISTRAL_KEY, or the empty string. It logs a deprecation warning
// once per process when the key comes from MISTRAL_KEY.
func TokenFromEnv() string {
	token, name := tokenFromEnv(os.Getenv)
	if name == EnvDeprecatedKey {
		deprecatedKeyWarning.Do(func() {
			log.Warn().Msgf("%s is deprecated and will be removed in Mondoo 16, use %s instead", EnvDeprecatedKey, EnvAPIKey)
		})
	}
	if name != "" {
		log.Debug().Str("source", name).Msg("mistral> using API key from environment")
	}
	return token
}

// tokenFromEnv returns the first non-empty API key variable and its name.
func tokenFromEnv(getenv func(string) string) (string, string) {
	for _, name := range []string{EnvAPIKey, EnvDeprecatedKey} {
		if token := strings.TrimSpace(getenv(name)); token != "" {
			return token, name
		}
	}
	return "", ""
}

// passwordSecret returns the secret of the first password credential that
// carries one. The user name is not checked, since a Mistral API key has none.
func passwordSecret(conf *inventory.Config) string {
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() == vault.CredentialType_password && len(cred.GetSecret()) > 0 {
			return string(cred.GetSecret())
		}
	}
	return ""
}

// firstNonEmpty returns the first value that is not empty.
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
