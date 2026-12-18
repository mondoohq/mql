// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"os"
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

// DefaultAPIURL is the root of the Doppler REST API.
const DefaultAPIURL = "https://api.doppler.com"

type DopplerConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	token   string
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

func (c *DopplerConnection) Name() string {
	return "doppler"
}

func (c *DopplerConnection) Asset() *inventory.Asset {
	return c.asset
}
