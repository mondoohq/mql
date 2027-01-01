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

	heroku "github.com/heroku/heroku-go/v6"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// APIKeyEnvVar is the environment variable the API key is read from when no
// credential is passed.
const APIKeyEnvVar = "HEROKU_API_KEY"

// APIURLEnvVar overrides the Platform API endpoint, as it does for the Heroku
// CLI and the Terraform provider.
const APIURLEnvVar = "HEROKU_API_URL"

type HerokuConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	client *heroku.Service

	accountLock sync.Mutex
	account     *heroku.Account
	accountErr  error

	missLock sync.Mutex
	misses   map[string]error
}

func NewHerokuConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*HerokuConnection, error) {
	apiKey := apiKeyFromConfig(conf)
	if apiKey == "" {
		apiKey = os.Getenv(APIKeyEnvVar)
	}
	if apiKey == "" {
		return nil, errors.New("a Heroku API key is required (set " + APIKeyEnvVar + " or use --api-key)")
	}

	apiURL := heroku.DefaultURL
	if u := strings.TrimRight(os.Getenv(APIURLEnvVar), "/"); u != "" {
		apiURL = u
	}
	return NewHerokuConnectionWithClient(id, asset, conf, NewService(apiURL, apiKey, nil)), nil
}

// NewHerokuConnectionWithClient returns a connection that talks to the API
// through client, for example one pointed at a test server.
func NewHerokuConnectionWithClient(id uint32, asset *inventory.Asset, conf *inventory.Config, client *heroku.Service) *HerokuConnection {
	return &HerokuConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		client:     client,
	}
}

// NewService returns a Heroku API client that authenticates with apiKey and
// follows the API's range pagination, so every list call returns all pages.
// base is the transport underneath; nil means http.DefaultTransport.
func NewService(baseURL, apiKey string, base http.RoundTripper) *heroku.Service {
	if base == nil {
		base = http.DefaultTransport
	}
	// No client-wide timeout: retryTransport bounds each attempt, so a list
	// of many pages is not cut off by a deadline meant for one request.
	httpClient := &http.Client{
		Transport: &rangeTransport{next: &heroku.Transport{
			BearerToken: apiKey,
			UserAgent:   "mql-heroku-provider",
			Transport:   newRetryTransport(base),
		}},
	}
	svc := heroku.NewService(httpClient)
	svc.URL = baseURL
	return svc
}

// apiKeyFromConfig returns the secret of the last password credential.
func apiKeyFromConfig(conf *inventory.Config) string {
	key := ""
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() == vault.CredentialType_password && len(cred.GetSecret()) != 0 {
			key = string(cred.GetSecret())
		}
	}
	return key
}

func (c *HerokuConnection) Name() string {
	return "heroku"
}

func (c *HerokuConnection) Asset() *inventory.Asset {
	return c.asset
}

// Client returns the Heroku API client.
func (c *HerokuConnection) Client() *heroku.Service {
	return c.client
}

// Account returns the account that owns the API key. It is read once per
// connection. A refusal is kept; a transient failure (rate limit, 5xx,
// network) is not, so the next call asks again.
func (c *HerokuConnection) Account(ctx context.Context) (*heroku.Account, error) {
	c.accountLock.Lock()
	defer c.accountLock.Unlock()
	if c.account != nil || c.accountErr != nil {
		return c.account, c.accountErr
	}
	acc, err := c.client.AccountInfo(ctx)
	if err != nil {
		err = Classify(err, ScopeIdentity)
		if IsLasting(err) {
			c.accountErr = err
		}
		return nil, err
	}
	c.account = acc
	return acc, nil
}

// IsLasting reports whether a classified error will be the same on the next
// call: a rejected key or a refusal. Rate limits, 5xx and network failures
// are not.
func IsLasting(err error) bool {
	switch llx.KindOf(err) {
	case llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED, llx.ErrorKind_ERROR_KIND_FORBIDDEN:
		return true
	}
	return false
}

// Miss returns the remembered outcome of a lookup that found nothing or was
// refused. err is nil for a lookup the API answered 404.
func (c *HerokuConnection) Miss(key string) (err error, ok bool) {
	c.missLock.Lock()
	defer c.missLock.Unlock()
	err, ok = c.misses[key]
	return err, ok
}

// RememberMiss records that a lookup found nothing (err nil) or was refused
// (a lasting err), so the same lookup is not sent again on this connection.
// Transient failures are not recorded.
func (c *HerokuConnection) RememberMiss(key string, err error) {
	if err != nil && !IsLasting(err) {
		return
	}
	c.missLock.Lock()
	defer c.missLock.Unlock()
	if c.misses == nil {
		c.misses = map[string]error{}
	}
	c.misses[key] = err
}
