// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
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

const (
	// machinesBaseURL is the root of the Fly Machines REST API.
	machinesBaseURL = "https://api.machines.dev"
	// graphqlURL is the Fly GraphQL endpoint, which serves the organization,
	// member, token, WireGuard, certificate and IP address data that the
	// Machines API does not.
	graphqlURL = "https://api.fly.io/graphql"

	// OptionOrg is the connection option that holds the organization slug.
	OptionOrg = "org"
	// DefaultOrg is the slug Fly gives every user's personal organization.
	DefaultOrg = "personal"
)

type FlyioConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	token      string
	org        string
	restURL    string
	graphqlURL string
	client     *http.Client

	memoMu sync.Mutex
	memo   map[string]*memoEntry
}

func NewFlyioConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*FlyioConnection, error) {
	conn := &FlyioConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		restURL:    machinesBaseURL,
		graphqlURL: graphqlURL,
		client:     &http.Client{Timeout: 3 * time.Minute, Transport: newRetryTransport(nil)},
	}

	token := tokenFromConfig(conf)
	if token == "" {
		token = os.Getenv("FLY_API_TOKEN")
	}
	if token == "" {
		token = os.Getenv("FLY_ACCESS_TOKEN")
	}
	if token == "" {
		return nil, errors.New("a Fly.io API token is required (set FLY_API_TOKEN or use --token)")
	}
	conn.token = strings.TrimSpace(token)

	org := ""
	if conf != nil && conf.Options != nil {
		org = conf.Options[OptionOrg]
	}
	if org == "" {
		org = os.Getenv("FLY_ORG")
	}
	if org == "" {
		org = DefaultOrg
	}
	conn.org = org

	return conn, nil
}

// tokenFromConfig returns the last password credential on the connection.
func tokenFromConfig(conf *inventory.Config) string {
	token := ""
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() != vault.CredentialType_password || len(cred.GetSecret()) == 0 {
			continue
		}
		token = string(cred.GetSecret())
	}
	return token
}

func (c *FlyioConnection) Name() string {
	return "flyio"
}

func (c *FlyioConnection) Asset() *inventory.Asset {
	return c.asset
}

// Org returns the slug of the organization this connection is scoped to.
func (c *FlyioConnection) Org() string {
	return c.org
}

// NewTestConnection returns a connection that sends its Machines API and
// GraphQL requests to the given base URL, for tests against an httptest server.
func NewTestConnection(id uint32, asset *inventory.Asset, token, org, baseURL string, client *http.Client) *FlyioConnection {
	return &FlyioConnection{
		Connection: plugin.NewConnection(id, asset),
		asset:      asset,
		token:      token,
		org:        org,
		restURL:    baseURL,
		graphqlURL: baseURL + "/graphql",
		client:     client,
	}
}
