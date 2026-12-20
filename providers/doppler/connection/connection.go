// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// TokenEnvVar is the environment variable the provider reads the Doppler API
// token from when no --token flag is given. It is the same variable the
// Doppler CLI uses.
const TokenEnvVar = "DOPPLER_TOKEN"

// OptionAPIURL overrides the Doppler API base URL (tests and proxies).
const OptionAPIURL = "api-url"

// OptionIdentity is the id of a Doppler service account identity. With
// OptionIdentityTokenFile the provider exchanges the workload's OIDC token
// for a short-lived service account token instead of using a static token.
const OptionIdentity = "identity"

// OptionIdentityTokenFile is the path of the file that holds the workload's
// OIDC token. It is read on every exchange.
const OptionIdentityTokenFile = "identity-token-file"

// DefaultAPIURL is the root of the Doppler REST API.
const DefaultAPIURL = "https://api.doppler.com"

type DopplerConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	token   string
	wif     *identityExchange
	baseURL string
	client  *http.Client

	// retryBackoff is the first wait before retrying a failed request
	// (defaultRetryBackoff when zero); sleepFn replaces the wait in tests.
	retryBackoff time.Duration
	sleepFn      func(ctx context.Context, d time.Duration) error

	meLock sync.Mutex
	me     *Me
}

func NewDopplerConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*DopplerConnection, error) {
	conn := &DopplerConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		baseURL:    DefaultAPIURL,
		client:     &http.Client{Timeout: 60 * time.Second},
	}
	if conf != nil && conf.Options != nil && conf.Options[OptionAPIURL] != "" {
		conn.baseURL = conf.Options[OptionAPIURL]
	}

	token := tokenFromConfig(conf)
	identity, tokenFile := identityFromConfig(conf)
	if identity != "" || tokenFile != "" {
		switch {
		case token != "":
			return nil, errors.New("doppler: use either a token or --identity with --identity-token-file, not both")
		case identity == "":
			return nil, errors.New("doppler: --identity-token-file requires --identity (the service account identity id)")
		case tokenFile == "":
			return nil, errors.New("doppler: --identity requires --identity-token-file (the file with the OIDC token)")
		}
		conn.wif = newIdentityExchange(identity, tokenFile)
		return conn, nil
	}
	if token == "" {
		token = os.Getenv(TokenEnvVar)
	}
	if token == "" {
		return nil, errors.New("a Doppler API token is required (set " + TokenEnvVar + " or use --token)")
	}
	conn.token = token
	return conn, nil
}

// tokenFromConfig returns the last password credential on the connection.
func tokenFromConfig(conf *inventory.Config) string {
	token := ""
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() == vault.CredentialType_password && len(cred.GetSecret()) != 0 {
			token = string(cred.GetSecret())
		}
	}
	return token
}

// identityFromConfig returns the service account identity id and the OIDC
// token file from the connection options.
func identityFromConfig(conf *inventory.Config) (identity, tokenFile string) {
	if conf == nil || conf.Options == nil {
		return "", ""
	}
	return strings.TrimSpace(conf.Options[OptionIdentity]), strings.TrimSpace(conf.Options[OptionIdentityTokenFile])
}

func (c *DopplerConnection) Name() string {
	return "doppler"
}

func (c *DopplerConnection) Asset() *inventory.Asset {
	return c.asset
}
