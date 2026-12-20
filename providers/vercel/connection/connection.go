// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// apiBaseURL is the root of the Vercel REST API.
const apiBaseURL = "https://api.vercel.com"

type VercelConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	token string
	// elevatedToken, when set, authenticates the reads that a Vercel
	// integration's permissions do not cover (see elevatedRead). Every other
	// request uses token.
	elevatedToken string
	// integration is true when token is the access token of a Vercel
	// integration installation. Such a token is read-only and cannot read the
	// firewall or every environment variable, so a refusal is reported as a
	// classified error rather than as null.
	integration bool
	baseURL     string
	client      *http.Client
}

// Credential users that select a token's role. A password credential without a
// user is a personal or team access token, as it has always been.
const (
	// IntegrationTokenUser marks the access token of a Vercel integration
	// installation.
	IntegrationTokenUser = "integration-token"
	// ElevatedTokenUser marks an access token used only for the reads an
	// integration token cannot make: the firewall and environment variables.
	ElevatedTokenUser = "elevated-token"
)

func NewVercelConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*VercelConnection, error) {
	conn := &VercelConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		baseURL:    apiBaseURL,
		client:     &http.Client{Timeout: 60 * time.Second},
	}

	conn.elevatedToken = conf.PasswordSecret(ElevatedTokenUser)
	token := ""
	if t := conf.PasswordSecret(IntegrationTokenUser); t != "" {
		token = t
		conn.integration = true
	} else if t := accessToken(conf); t != "" {
		token = t
	} else {
		t, err := ResolveToken("")
		if err != nil {
			return nil, err
		}
		token = t
	}
	if token == "" {
		return nil, errors.New("a valid Vercel token is required (use --token, set VERCEL_TOKEN, or log in with `vercel login`)")
	}
	conn.token = token

	return conn, nil
}

// accessToken returns a personal or team access token: the last password
// credential that is not tagged with a token role. Any other User is accepted,
// as it always has been, so existing inventories keep working.
func accessToken(conf *inventory.Config) string {
	token := ""
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() != vault.CredentialType_password || len(cred.GetSecret()) == 0 {
			continue
		}
		if cred.GetUser() == IntegrationTokenUser || cred.GetUser() == ElevatedTokenUser {
			continue
		}
		token = string(cred.GetSecret())
	}
	return token
}

// StructuredErrors reports whether a refused read is returned as a classified
// error (see Classify) instead of as null. A scan that authenticates as a
// Vercel integration always gets them: its token is read-only by design, and a
// firewall it may not read must not look like a firewall that is off.
func (c *VercelConnection) StructuredErrors() bool {
	return c.integration || plugin.StructuredErrors()
}

func (c *VercelConnection) Name() string {
	return "vercel"
}

func (c *VercelConnection) Asset() *inventory.Asset {
	return c.asset
}

// TeamID returns the team the current asset is scoped to, or the empty string
// when the connection is not scoped to a specific team.
func (c *VercelConnection) TeamID() string {
	if c.Conf == nil || c.Conf.Options == nil {
		return ""
	}
	return c.Conf.Options["teamId"]
}

// ProjectID returns the project the current asset is scoped to, or the empty
// string when the connection is not scoped to a specific project.
func (c *VercelConnection) ProjectID() string {
	if c.Conf == nil || c.Conf.Options == nil {
		return ""
	}
	return c.Conf.Options["projectId"]
}
