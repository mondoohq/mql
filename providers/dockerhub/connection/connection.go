// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"
	"os"
	"sync"
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// apiBaseURL is the root of the Docker Hub API.
const apiBaseURL = "https://hub.docker.com"

// OptionOrganization is the inventory option that holds the organization.
const OptionOrganization = "organization"

type DockerhubConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	username string
	// secret is the personal or organization access token. It is sent only to
	// the token exchange, never to the other endpoints.
	secret       string
	organization string

	baseURL string
	client  *http.Client

	jwtMu sync.Mutex
	jwt   string
}

func NewDockerhubConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*DockerhubConnection, error) {
	conn := &DockerhubConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		baseURL:    apiBaseURL,
		client:     &http.Client{Timeout: 60 * time.Second},
	}
	if conf.Options != nil {
		conn.organization = conf.Options[OptionOrganization]
	}

	conn.username, conn.secret = credentials(conf)
	if conn.username == "" {
		conn.username = os.Getenv("DOCKERHUB_USERNAME")
	}
	if conn.secret == "" {
		conn.secret = os.Getenv("DOCKERHUB_TOKEN")
	}
	if conn.username == "" || conn.secret == "" {
		return nil, errors.New("a Docker Hub username and access token are required (use --user and --token, or set DOCKERHUB_USERNAME and DOCKERHUB_TOKEN)")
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

func (c *DockerhubConnection) Name() string {
	return "dockerhub"
}

func (c *DockerhubConnection) Asset() *inventory.Asset {
	return c.asset
}

// Organization returns the organization the scan covers, or the empty string
// when it covers the authenticated account only.
func (c *DockerhubConnection) Organization() string {
	return c.organization
}

// Username returns the identifier the token was issued to: a Docker ID for a
// personal access token, the organization name for an organization access
// token.
func (c *DockerhubConnection) Username() string {
	return c.username
}

// Namespace returns the namespace whose repositories the scan reads: the
// organization when one is set, otherwise the authenticated account.
func (c *DockerhubConnection) Namespace() string {
	if c.organization != "" {
		return c.organization
	}
	return c.username
}

// SetBaseURL points the connection at another API root. Tests use it to talk
// to a local server.
func (c *DockerhubConnection) SetBaseURL(u string) {
	c.baseURL = u
}
