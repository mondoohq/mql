// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"
	"sync"
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// apiBaseURL is the root of the Docker Hub API. The AI Governance API is on
// the same host.
const apiBaseURL = "https://hub.docker.com"

// sandboxesBaseURL is the root of the Docker Sandboxes API (Docker Cloud
// Sandboxes). It takes the bearer token issued by the Docker Hub token
// exchange.
// https://docs.docker.com/sandboxes-api/http-api/get-started/
const sandboxesBaseURL = "https://public-api.docker.com"

// OptionOrganization is the inventory option that holds the organization.
const OptionOrganization = "organization"

type DockercloudConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	username string
	// secret is the personal or organization access token. It is sent only to
	// the token exchange, never to the other endpoints.
	secret       string
	organization string

	baseURL          string
	sandboxesBaseURL string
	client           *http.Client

	jwtMu sync.Mutex
	jwt   string
}

func NewDockercloudConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*DockercloudConnection, error) {
	conn := &DockercloudConnection{
		Connection:       plugin.NewConnection(id, asset),
		Conf:             conf,
		asset:            asset,
		baseURL:          apiBaseURL,
		sandboxesBaseURL: sandboxesBaseURL,
		client:           &http.Client{Timeout: 60 * time.Second},
	}
	if conf.Options != nil {
		conn.organization = conf.Options[OptionOrganization]
	}

	// The `docker login` sign-in is read in ParseCLI, on the machine that
	// runs the CLI. An inventory without credentials falls back to the
	// environment only.
	creds := EnvCredentials(credentials(conf))
	conn.username, conn.secret = creds.Username, creds.Secret
	if conn.username == "" || conn.secret == "" {
		return nil, errors.New("a Docker username and access token are required (use --user and --token, set DOCKERHUB_USERNAME and DOCKERHUB_TOKEN, or sign in with `docker login`)")
	}
	return conn, nil
}

// credentials returns the user and secret of the last password credential.
func credentials(conf *inventory.Config) (string, string) {
	user, secret := "", ""
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() != vault.CredentialType_password || len(cred.GetSecret()) == 0 {
			continue
		}
		user, secret = cred.GetUser(), string(cred.GetSecret())
	}
	return user, secret
}

func (c *DockercloudConnection) Name() string {
	return "dockercloud"
}

func (c *DockercloudConnection) Asset() *inventory.Asset {
	return c.asset
}

// Organization returns the organization the scan covers, or the empty string
// when it covers the authenticated account only.
func (c *DockercloudConnection) Organization() string {
	return c.organization
}

// Username returns the identifier the token was issued to: a Docker ID for a
// personal access token, the organization name for an organization access
// token.
func (c *DockercloudConnection) Username() string {
	return c.username
}

// Namespace returns the namespace whose repositories the scan reads: the
// organization when one is set, otherwise the authenticated account.
func (c *DockercloudConnection) Namespace() string {
	if c.organization != "" {
		return c.organization
	}
	return c.username
}

// SetBaseURL points the connection at another API root. Tests use it to talk
// to a local server.
func (c *DockercloudConnection) SetBaseURL(u string) {
	c.baseURL = u
}

// SetSandboxesBaseURL points the Docker Sandboxes API at another root. Tests
// use it to talk to a local server.
func (c *DockercloudConnection) SetSandboxesBaseURL(u string) {
	c.sandboxesBaseURL = u
}
