// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"github.com/rs/zerolog/log"
	"net/http"
	"os"
	"time"

	"github.com/cockroachdb/errors"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Flag options
const (
	OPTION_WORKSPACE = "workspace"
	OPTION_EMAIL     = "email"
	OPTION_TOKEN     = "token"
	OPTION_API_TOKEN = "api-token"
)

// Bitbucket environment variables
const (
	BITBUCKET_WORKSPACE_VAR = "BITBUCKET_WORKSPACE"
	BITBUCKET_EMAIL_VAR     = "BITBUCKET_EMAIL"
	BITBUCKET_TOKEN_VAR     = "BITBUCKET_TOKEN"
	BITBUCKET_API_TOKEN_VAR = "BITBUCKET_API_TOKEN"
)

type BitbucketConnection struct {
	plugin.Connection
	Conf      *inventory.Config
	asset     *inventory.Asset
	client    *Client
	workspace string

	// verifiedWorkspace caches the workspace record fetched during Verify(),
	// so the bitbucket.workspace root accessor can reuse it instead of
	// issuing a second identical GET.
	verifiedWorkspace *Workspace
}

// NewBitbucketConnection resolves the workspace and credentials for a
// Bitbucket Cloud connection and wires up the API client. Auth uses either a
// workspace, project or repository Access Token (Bearer) or an Atlassian
// account email + API token (HTTP Basic); the Access Token, if present, takes
// precedence. Bitbucket switched App Passwords off in June 2026, and the API
// token replaces them on the same Basic auth path.
func NewBitbucketConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*BitbucketConnection, error) {
	conn := &BitbucketConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}

	workspace := os.Getenv(BITBUCKET_WORKSPACE_VAR)
	if ws := conf.Options[OPTION_WORKSPACE]; ws != "" {
		workspace = ws
	}
	if workspace == "" {
		return nil, errors.New("a Bitbucket workspace is required (set " + BITBUCKET_WORKSPACE_VAR + " or use --workspace)")
	}
	conn.workspace = workspace

	email := os.Getenv(BITBUCKET_EMAIL_VAR)
	if u := conf.Options[OPTION_EMAIL]; u != "" {
		email = u
	}

	token := os.Getenv(BITBUCKET_TOKEN_VAR)
	apiToken := os.Getenv(BITBUCKET_API_TOKEN_VAR)

	// A vault credential (from --token/--api-token, or one injected by the
	// inventory) takes precedence over the environment. An Access Token
	// arrives as a bearer credential, which is what ParseCLI emits for
	// --token and what an inventory naturally carries for a token. An API
	// token is a password credential whose User field carries the account
	// email; a password credential without a user is an Access Token handed
	// over in the older form and is still honoured.
	for _, cred := range conf.Credentials {
		switch cred.Type {
		case vault.CredentialType_bearer:
			token = string(cred.Secret)
		case vault.CredentialType_password:
			if cred.User != "" {
				email = cred.User
				apiToken = string(cred.Secret)
			} else {
				token = string(cred.Secret)
			}
		default:
			log.Warn().Str("credential-type", cred.Type.String()).Msg("bitbucket> unsupported credential type, ignoring")
		}
	}

	transport := &bitbucketAuthTransport{base: http.DefaultTransport}
	switch {
	case token != "":
		// workspace or repository Access Token
		transport.token = token
	case email != "" && apiToken != "":
		// Atlassian account API token, sent with the account email
		transport.email, transport.apiToken = email, apiToken
	default:
		return nil, errors.New(
			"Bitbucket credentials are required: set " + BITBUCKET_TOKEN_VAR +
				", or " + BITBUCKET_EMAIL_VAR + " + " + BITBUCKET_API_TOKEN_VAR +
				" (or the matching --token / --email + --api-token flags)")
	}

	conn.client = NewClient(&http.Client{
		Transport: transport,
		Timeout:   30 * time.Second,
	})

	return conn, nil
}

func (c *BitbucketConnection) Name() string {
	return "bitbucket"
}

func (c *BitbucketConnection) Asset() *inventory.Asset {
	return c.asset
}

// Workspace returns the workspace slug selected by the connection
// (BITBUCKET_WORKSPACE or --workspace).
func (c *BitbucketConnection) Workspace() string {
	return c.workspace
}

// Client returns the Bitbucket Cloud API client.
func (c *BitbucketConnection) Client() *Client {
	return c.client
}

// VerifiedWorkspace returns the workspace record fetched by Verify, or nil
// if Verify has not run yet.
func (c *BitbucketConnection) VerifiedWorkspace() *Workspace {
	return c.verifiedWorkspace
}

// Verify validates the connection's credentials and workspace by issuing the
// cheapest authenticated read: fetching the connected workspace itself. The
// fetched record is cached so the first bitbucket.workspace query doesn't
// repeat the request.
func (c *BitbucketConnection) Verify() error {
	w, err := c.client.GetWorkspace(context.Background(), c.workspace)
	if err != nil {
		return errors.Wrapf(err, "failed to verify Bitbucket credentials for workspace %q", c.workspace)
	}
	c.verifiedWorkspace = w
	return nil
}
