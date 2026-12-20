// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// DefaultAPIURL is the WorkOS API.
	DefaultAPIURL = "https://api.workos.com"
	// APIKeyEnv is read when no --api-key flag is given.
	APIKeyEnv = "WORKOS_API_KEY"
	// OptionAPIURL overrides the API URL. It has no CLI flag; tests point it
	// at a local server.
	OptionAPIURL = "api-url"
)

type WorkosConnection struct {
	plugin.Connection
	Conf   *inventory.Config
	asset  *inventory.Asset
	client *Client
	keyID  string
}

func NewWorkosConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*WorkosConnection, error) {
	apiKey := ""
	for _, cred := range conf.Credentials {
		if cred.Type == vault.CredentialType_password && len(cred.Secret) > 0 {
			apiKey = string(cred.Secret)
		}
	}
	if apiKey == "" {
		apiKey = os.Getenv(APIKeyEnv)
	}
	if apiKey == "" {
		return nil, errors.New("a WorkOS API key is required (use --api-key or set " + APIKeyEnv + ")")
	}

	baseURL := conf.Options[OptionAPIURL]
	if baseURL == "" {
		baseURL = DefaultAPIURL
	}

	return &WorkosConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		client:     NewClient(baseURL, apiKey, nil),
		keyID:      KeyFingerprint(apiKey),
	}, nil
}

func (c *WorkosConnection) Name() string {
	return "workos"
}

func (c *WorkosConnection) Asset() *inventory.Asset {
	return c.asset
}

// Client returns the WorkOS API client.
func (c *WorkosConnection) Client() *Client {
	return c.client
}

// KeyID identifies the API key without revealing it. A WorkOS API key is
// scoped to one environment, so it is what identifies the scanned
// environment: the API has no call that names the environment itself.
func (c *WorkosConnection) KeyID() string {
	return c.keyID
}

// KeyFingerprint returns a short, stable, non-reversible fingerprint of an
// API key.
func KeyFingerprint(apiKey string) string {
	sum := sha256.Sum256([]byte(apiKey))
	return hex.EncodeToString(sum[:8])
}
