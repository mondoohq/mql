// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/go-resty/resty/v2"
	"github.com/linode/linodego"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// OPTION_TOKEN is the CLI flag that carries the personal access token.
	OPTION_TOKEN = "token"
	// OPTION_API_URL overrides the Linode API base URL. It has no CLI flag;
	// tests and API-compatible endpoints set it on the connection options.
	OPTION_API_URL = "api-url"
)

// requestTimeout bounds a single Linode API request. The plugin runtime hands
// resources no context to carry a deadline, so without a client timeout a
// request that never answers hangs the scan.
var requestTimeout = 60 * time.Second

// Retry bounds. The SDK retries 429, 503 and 408 answers on its own,
// honouring Retry-After, but up to 1000 times: a token that stays rate
// limited would stall the scan for hours. maxRetries retries a request at
// most three times, each wait capped at retryMaxWait, so one request waits
// about a minute at most before the 429 or 5xx surfaces as an error.
var (
	maxRetries   = 3
	retryMinWait = 1 * time.Second
	retryMaxWait = 20 * time.Second
)

// configureRetries bounds the SDK's retries and adds 502 and 504, which the
// SDK does not retry. Every call of this provider is a read, so a retry
// never repeats a change.
func configureRetries(client *linodego.Client) {
	client.SetRetryCount(maxRetries)
	client.SetRetryWaitTime(retryMinWait)
	client.SetRetryMaxWaitTime(retryMaxWait)
	client.AddRetryCondition(func(r *resty.Response, _ error) bool {
		return r != nil && (r.StatusCode() == http.StatusBadGateway || r.StatusCode() == http.StatusGatewayTimeout)
	})
}

var PlatformIdLinodeAccount = "//platformid.api.mondoo.app/runtime/linode/account/"

type LinodeConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	client *linodego.Client
	token  string

	// account is read once at connect time to identify the asset. It stays
	// nil when the token may not read the account (a token without the
	// account:read_only scope).
	account *linodego.Account
}

// GetToken returns the personal access token: the connection credentials,
// then the token option, then LINODE_TOKEN and LINODE_CLI_TOKEN. It never
// reads the linode-cli login of the host: the CLI resolves that in ParseCLI
// and puts it in the credentials, so an inventory from elsewhere cannot send
// this host's linode-cli token to an API URL of its choosing.
func GetToken(conf *inventory.Config) string {
	token := ""
	if conf != nil {
		for _, cred := range conf.Credentials {
			if cred.Type == vault.CredentialType_password && len(cred.Secret) > 0 {
				token = string(cred.Secret)
				break
			}
		}
		if token == "" {
			token = conf.Options[OPTION_TOKEN]
		}
	}
	return ResolveEnvToken(token)
}

func NewLinodeConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*LinodeConnection, error) {
	token := GetToken(conf)
	if token == "" {
		return nil, fmt.Errorf("a Linode personal access token is required. Use the --%s flag, set the %s or %s environment variable, or log in with `linode-cli configure`", OPTION_TOKEN, LINODE_TOKEN_VAR, LINODE_CLI_TOKEN_VAR)
	}

	client := linodego.NewClient(&http.Client{Timeout: requestTimeout})
	client.SetToken(token)
	client.SetUserAgent("mql-linode-provider")
	// Every scan reads fresh data. The SDK caches some GET responses for
	// fifteen minutes by default.
	client.UseCache(false)
	configureRetries(&client)
	if conf != nil {
		if url := conf.Options[OPTION_API_URL]; url != "" {
			client.SetBaseURL(url)
		}
	}

	return &LinodeConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		client:     &client,
		token:      token,
	}, nil
}

// Verify confirms the token is valid and reads the account that identifies
// the asset. A token that is valid but may not read the account is accepted:
// it can still read the API areas its scopes cover.
func (c *LinodeConnection) Verify() error {
	account, err := c.client.GetAccount(context.Background())
	if err == nil {
		c.account = account
		return nil
	}
	if linodego.ErrHasStatus(err, http.StatusForbidden) {
		return nil
	}
	return verifyError(err)
}

// verifyError classifies a failed Verify by the status the API answered with
// (ADR 046). A failure without an answer stays unclassified.
func verifyError(err error) error {
	if linodego.ErrHasStatus(err, http.StatusUnauthorized) {
		return llx.Unauthenticated(fmt.Errorf("invalid Linode personal access token; verify your credentials: %w", err),
			llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	}
	wrapped := fmt.Errorf("failed to verify Linode connection: %w", err)
	var apiErr *linodego.Error
	if !errors.As(err, &apiErr) {
		return wrapped
	}
	var header http.Header
	if apiErr.Response != nil {
		header = apiErr.Response.Header
	}
	return plugin.ClassifyHTTPStatus(wrapped, apiErr.StatusCode(), header)
}

func (c *LinodeConnection) Name() string               { return "linode" }
func (c *LinodeConnection) Asset() *inventory.Asset    { return c.asset }
func (c *LinodeConnection) Client() *linodego.Client   { return c.client }
func (c *LinodeConnection) Account() *linodego.Account { return c.account }

func (c *LinodeConnection) PlatformInfo() *inventory.Platform {
	p := &inventory.Platform{
		TechnologyUrlSegments: []string{"cloud", "linode", "account"},
	}
	PlatformByName("linode-account").Apply(p)
	return p
}

// Identifier returns the platform ID of the account: its EUUID when the token
// may read the account, otherwise a short opaque hash of the token, which is
// stable per token and reveals nothing about it.
func (c *LinodeConnection) Identifier() string {
	if c.account != nil && c.account.EUUID != "" {
		return PlatformIdLinodeAccount + c.account.EUUID
	}
	return PlatformIdLinodeAccount + tokenHash(c.token)
}

// AccountName names the asset: the company on the account, then its EUUID,
// then the token hash.
func (c *LinodeConnection) AccountName() string {
	if c.account != nil {
		if c.account.Company != "" {
			return c.account.Company
		}
		if c.account.EUUID != "" {
			return c.account.EUUID
		}
	}
	return tokenHash(c.token)
}

func tokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:8])
}
