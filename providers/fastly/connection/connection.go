// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/fastly/go-fastly/v10/fastly"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// OptionBaseURL overrides the Fastly API endpoint, for a private instance.
	OptionBaseURL = "base-url"

	// EnvAPIKeyVar is the API token variable go-fastly and the Fastly
	// Terraform provider read.
	EnvAPIKeyVar = "FASTLY_API_KEY"
	// EnvAPITokenVar is the API token variable the Fastly CLI reads.
	EnvAPITokenVar = "FASTLY_API_TOKEN"
	// EnvAPIURLVar is the API endpoint variable go-fastly and the Fastly
	// Terraform provider read.
	EnvAPIURLVar = "FASTLY_API_URL"
	// EnvAPIEndpointVar is the API endpoint variable the Fastly CLI reads.
	EnvAPIEndpointVar = "FASTLY_API_ENDPOINT"
)

// TokenFromEnv returns the API token from FASTLY_API_KEY, then
// FASTLY_API_TOKEN, or the empty string. FASTLY_API_KEY comes first because
// it is the name this provider has always read.
func TokenFromEnv() string {
	return tokenFromEnv(os.Getenv)
}

func tokenFromEnv(getenv func(string) string) string {
	return firstEnv(getenv, EnvAPIKeyVar, EnvAPITokenVar)
}

// BaseURLFromEnv returns the API endpoint from FASTLY_API_URL, then
// FASTLY_API_ENDPOINT, or the empty string.
func BaseURLFromEnv() string {
	return baseURLFromEnv(os.Getenv)
}

func baseURLFromEnv(getenv func(string) string) string {
	return firstEnv(getenv, EnvAPIURLVar, EnvAPIEndpointVar)
}

// firstEnv returns the value of the first variable in names that is set to a
// non-blank value.
func firstEnv(getenv func(string) string, names ...string) string {
	for _, name := range names {
		if v := strings.TrimSpace(getenv(name)); v != "" {
			return v
		}
	}
	return ""
}

type FastlyConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	client     *fastly.Client
	customerID string

	// healthCheckCache memoizes a service version's health checks so a backend
	// resolving its health check does not list them once per backend.
	// healthCheckMu guards both maps only; the per-version lock in
	// healthCheckLocks serializes the list call for one version so the API call
	// itself never runs under healthCheckMu, letting different versions fetch
	// concurrently.
	healthCheckMu    sync.Mutex
	healthCheckCache map[string][]*fastly.HealthCheck
	healthCheckLocks map[string]*sync.Mutex
}

func NewFastlyConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*FastlyConnection, error) {
	token := TokenFromEnv()
	for _, cred := range conf.Credentials {
		if cred.Type == vault.CredentialType_password && len(cred.Secret) > 0 {
			token = string(cred.Secret)
		}
	}
	if token == "" {
		return nil, llx.Unauthenticated(errors.New("a Fastly API token is required (set " + EnvAPIKeyVar + " or use --api-token)"))
	}

	baseURL := conf.Options[OptionBaseURL]
	if baseURL == "" {
		baseURL = BaseURLFromEnv()
	}

	var client *fastly.Client
	var err error
	if baseURL != "" {
		client, err = fastly.NewClientForEndpoint(token, baseURL)
	} else {
		client, err = fastly.NewClient(token)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to create Fastly client: %w", err)
	}

	conn := &FastlyConnection{
		Connection:       plugin.NewConnection(id, asset),
		Conf:             conf,
		asset:            asset,
		client:           client,
		healthCheckCache: map[string][]*fastly.HealthCheck{},
		healthCheckLocks: map[string]*sync.Mutex{},
	}

	// The current user identifies the account the token belongs to. It is the
	// stable key for the asset, so a failure here means the token is unusable.
	user, err := client.GetCurrentUser()
	if err != nil {
		return nil, fmt.Errorf("failed to authenticate with Fastly: %w", Classify(err))
	}
	if user.CustomerID != nil {
		conn.customerID = *user.CustomerID
	}

	return conn, nil
}

func (c *FastlyConnection) Name() string {
	return "fastly"
}

func (c *FastlyConnection) Asset() *inventory.Asset {
	return c.asset
}

// Client returns the authenticated Fastly API client.
func (c *FastlyConnection) Client() *fastly.Client {
	return c.client
}

// CustomerID is the ID of the customer the API token belongs to. It keys the
// asset.
func (c *FastlyConnection) CustomerID() string {
	return c.customerID
}

// HealthChecks returns the health checks of a service version, listing them
// once per version and caching the result. It is used to resolve a backend's
// health check without a list call per backend.
func (c *FastlyConnection) HealthChecks(serviceID string, version int) ([]*fastly.HealthCheck, error) {
	key := serviceID + "/" + strconv.Itoa(version)

	// Fast path, and get-or-create the per-version lock. The API call runs
	// outside healthCheckMu so other versions are not blocked by it.
	c.healthCheckMu.Lock()
	if hcs, ok := c.healthCheckCache[key]; ok {
		c.healthCheckMu.Unlock()
		return hcs, nil
	}
	keyLock, ok := c.healthCheckLocks[key]
	if !ok {
		keyLock = &sync.Mutex{}
		c.healthCheckLocks[key] = keyLock
	}
	c.healthCheckMu.Unlock()

	// One caller per version lists; the rest wait here and then read the cache.
	keyLock.Lock()
	defer keyLock.Unlock()

	c.healthCheckMu.Lock()
	if hcs, ok := c.healthCheckCache[key]; ok {
		c.healthCheckMu.Unlock()
		return hcs, nil
	}
	c.healthCheckMu.Unlock()

	hcs, err := c.client.ListHealthChecks(&fastly.ListHealthChecksInput{
		ServiceID:      serviceID,
		ServiceVersion: version,
	})
	if err != nil {
		return nil, err
	}

	c.healthCheckMu.Lock()
	c.healthCheckCache[key] = hcs
	c.healthCheckMu.Unlock()
	return hcs, nil
}
