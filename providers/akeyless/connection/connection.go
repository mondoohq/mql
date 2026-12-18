// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Flag options
const (
	OPTION_ACCESS_ID   = "access-id"
	OPTION_ACCESS_KEY  = "access-key"
	OPTION_TOKEN       = "token"
	OPTION_GATEWAY_URL = "gateway-url"
)

// Environment variables used when the matching flag is not set.
const (
	AKEYLESS_ACCESS_ID_VAR   = "AKEYLESS_ACCESS_ID"
	AKEYLESS_ACCESS_KEY_VAR  = "AKEYLESS_ACCESS_KEY"
	AKEYLESS_TOKEN_VAR       = "AKEYLESS_TOKEN"
	AKEYLESS_GATEWAY_URL_VAR = "AKEYLESS_GATEWAY_URL"
)

// DefaultGatewayURL is the public Akeyless SaaS API. A customer gateway
// serves the same API under its own address (port 8081 by default).
const DefaultGatewayURL = "https://api.akeyless.io"

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/akeyless.json so the CLI and policy lint can list
// what the provider supports.
var Platforms = []*plugin.PlatformInfo{
	{Name: "akeyless", Title: "Akeyless Account", Family: []string{"akeyless"}, Kind: []string{"api"}, Runtime: []string{"akeyless"}},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

type AkeylessConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	client *Client

	authMethods cached[[]AuthMethod]
	roles       cached[[]Role]
	items       cached[[]Item]
	targets     cached[[]Target]
	gateways    cached[[]Gateway]
	settings    cached[*AccountSettings]

	idx indexes
}

// cached memoizes one list call for the lifetime of the connection, so that
// typed references (role → auth method, item → target, ...) resolve through
// one list call instead of one lookup per reference. A refusal (a 4xx other
// than 429) is kept, since asking again gets the same answer; a transient
// failure (429, 5xx, no answer at all) is not, so the next read asks again.
type cached[T any] struct {
	mu   sync.Mutex
	done bool
	val  T
	err  error
}

func (c *cached[T]) get(fetch func() (T, error)) (T, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done {
		return c.val, c.err
	}
	val, err := fetch()
	if err != nil && isTransient(err) {
		var zero T
		return zero, err
	}
	c.val, c.err, c.done = val, err, true
	return c.val, c.err
}

// set stores a value as if it had been fetched.
func (c *cached[T]) set(val T) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.val, c.err, c.done = val, nil, true
}

// isTransient reports whether asking again may give another answer: a rate
// limit, a server error, or a request that got no answer.
func isTransient(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusTooManyRequests || apiErr.StatusCode >= 500
	}
	return !errors.Is(err, llx.ErrMalformedData) && !errors.Is(err, ErrResponseTooLarge)
}

// credentials holds what the connection authenticates with. Either token is
// set, or accessID and accessKey are.
type credentials struct {
	accessID  string
	accessKey string
	token     string
}

func resolveCredentials(conf *inventory.Config) (credentials, error) {
	c := credentials{
		accessID:  os.Getenv(AKEYLESS_ACCESS_ID_VAR),
		accessKey: os.Getenv(AKEYLESS_ACCESS_KEY_VAR),
		token:     os.Getenv(AKEYLESS_TOKEN_VAR),
	}
	if v := conf.Options[OPTION_ACCESS_ID]; v != "" {
		c.accessID = v
	}
	for _, cred := range conf.Credentials {
		switch cred.Type {
		case vault.CredentialType_password:
			if len(cred.Secret) > 0 {
				c.accessKey = string(cred.Secret)
			}
		case vault.CredentialType_bearer:
			if len(cred.Secret) > 0 {
				c.token = string(cred.Secret)
			}
		}
	}
	if c.token != "" {
		return c, nil
	}
	if c.accessID == "" || c.accessKey == "" {
		return c, errors.New("an Akeyless token, or an access ID and access key, is required " +
			"(use --token, or --access-id and --access-key, or set " + AKEYLESS_TOKEN_VAR +
			", or " + AKEYLESS_ACCESS_ID_VAR + " and " + AKEYLESS_ACCESS_KEY_VAR + ")")
	}
	return c, nil
}

func resolveGatewayURL(conf *inventory.Config) (string, error) {
	raw := conf.Options[OPTION_GATEWAY_URL]
	if raw == "" {
		raw = os.Getenv(AKEYLESS_GATEWAY_URL_VAR)
	}
	if raw == "" {
		raw = DefaultGatewayURL
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid Akeyless gateway URL " + raw + ": expected a URL like https://api.akeyless.io")
	}
	return strings.TrimRight(raw, "/"), nil
}

func NewAkeylessConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*AkeylessConnection, error) {
	creds, err := resolveCredentials(conf)
	if err != nil {
		return nil, err
	}
	baseURL, err := resolveGatewayURL(conf)
	if err != nil {
		return nil, err
	}

	client := NewClient(baseURL, &http.Client{Timeout: 60 * time.Second})
	if creds.token != "" {
		client.token = creds.token
	} else if err := client.Authenticate(context.Background(), creds.accessID, creds.accessKey); err != nil {
		return nil, err
	}
	client.accessID = creds.accessID

	return &AkeylessConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		client:     client,
	}, nil
}

func (c *AkeylessConnection) Name() string {
	return "akeyless"
}

func (c *AkeylessConnection) Asset() *inventory.Asset {
	return c.asset
}

// Client returns the API client of this connection.
func (c *AkeylessConnection) Client() *Client {
	return c.client
}

// AccessID returns the access ID the connection authenticated with, or an
// empty string when it was given a token.
func (c *AkeylessConnection) AccessID() string {
	return c.client.accessID
}

// GatewayURL returns the API address the connection talks to.
func (c *AkeylessConnection) GatewayURL() string {
	return c.client.baseURL
}

func (c *AkeylessConnection) AuthMethods(ctx context.Context) ([]AuthMethod, error) {
	return c.authMethods.get(func() ([]AuthMethod, error) { return c.client.ListAuthMethods(ctx) })
}

func (c *AkeylessConnection) Roles(ctx context.Context) ([]Role, error) {
	return c.roles.get(func() ([]Role, error) { return c.client.ListRoles(ctx) })
}

func (c *AkeylessConnection) Items(ctx context.Context) ([]Item, error) {
	return c.items.get(func() ([]Item, error) { return c.client.ListItems(ctx) })
}

func (c *AkeylessConnection) Targets(ctx context.Context) ([]Target, error) {
	return c.targets.get(func() ([]Target, error) { return c.client.ListTargets(ctx) })
}

func (c *AkeylessConnection) Gateways(ctx context.Context) ([]Gateway, error) {
	return c.gateways.get(func() ([]Gateway, error) { return c.client.ListGateways(ctx) })
}

func (c *AkeylessConnection) AccountSettings(ctx context.Context) (*AccountSettings, error) {
	return c.settings.get(func() (*AccountSettings, error) { return c.client.GetAccountSettings(ctx) })
}
