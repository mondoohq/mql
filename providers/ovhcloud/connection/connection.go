// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync"

	"github.com/ovh/go-ovh/ovh"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// userAgent identifies the provider in the API's request logs.
const userAgent = "mql-ovhcloud"

type OvhcloudConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	client      *ovh.Client
	httpClient  *http.Client
	requestLock sync.Mutex
	endpoint    string

	meLock sync.Mutex
	meRaw  json.RawMessage
	meErr  error
}

// Account is the subset of /me the connection needs to identify the asset.
type Account struct {
	Nichandle     string `json:"nichandle"`
	Email         string `json:"email"`
	OvhSubsidiary string `json:"ovhSubsidiary"`
}

func NewOvhcloudConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*OvhcloudConnection, error) {
	creds := CredentialsFromConfig(conf)
	client, err := NewClient(creds)
	if err != nil {
		return nil, err
	}

	return &OvhcloudConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		client:     client,
		httpClient: &http.Client{Timeout: ovh.DefaultTimeout},
		endpoint:   creds.Endpoint,
	}, nil
}

// NewClient builds an API client for the given credentials.
//
// Application key and access token authentication build the client
// directly, so OVH_* variables or a ~/.ovh.conf naming another method cannot
// interfere. OAuth2
// goes through the SDK constructor, which sets up the token source. With no
// credentials at all, the SDK reads ~/.ovh.conf for the endpoint.
func NewClient(creds Credentials) (*ovh.Client, error) {
	if err := creds.Validate(); err != nil {
		return nil, err
	}
	endpointURL, err := EndpointURL(creds.Endpoint)
	if err != nil {
		return nil, err
	}

	var client *ovh.Client
	switch creds.Method() {
	case AuthApplicationKey:
		client = &ovh.Client{
			AppKey:      creds.ApplicationKey,
			AppSecret:   creds.ApplicationSecret,
			ConsumerKey: creds.ConsumerKey,
			Client:      &http.Client{},
			Timeout:     ovh.DefaultTimeout,
		}
		if err := client.SetEndpoint(endpointURL); err != nil {
			return nil, err
		}
	case AuthAccessToken:
		client = &ovh.Client{
			AccessToken: creds.AccessToken,
			Client:      &http.Client{},
			Timeout:     ovh.DefaultTimeout,
		}
		if err := client.SetEndpoint(endpointURL); err != nil {
			return nil, err
		}
	case AuthOAuth2:
		client, err = ovh.NewOAuth2Client(creds.Endpoint, creds.ClientID, creds.ClientSecret)
		if err != nil {
			return nil, err
		}
	default:
		client, err = ovh.NewEndpointClient(creds.Endpoint)
		if err != nil {
			return nil, errors.New("no OVHcloud credentials found: pass --application-key, --application-secret and --consumer-key, --client-id and --client-secret, or --access-token (or set the OVH_* environment variables)")
		}
	}
	client.UserAgent = userAgent
	return client, nil
}

func (c *OvhcloudConnection) Name() string {
	return "ovhcloud"
}

func (c *OvhcloudConnection) Asset() *inventory.Asset {
	return c.asset
}

// Endpoint returns the API endpoint name, such as ovh-eu.
func (c *OvhcloudConnection) Endpoint() string {
	return c.endpoint
}

// Me returns the raw /me record of the account behind the credentials. It
// is read once per connection and shared by asset detection and the
// ovhcloud.me resource. A refusal is remembered; a transient failure (a
// dropped connection, 429 or 5xx after the retries in send) is not, so a
// later read tries again.
func (c *OvhcloudConnection) Me() (json.RawMessage, error) {
	c.meLock.Lock()
	defer c.meLock.Unlock()
	if c.meRaw != nil || c.meErr != nil {
		return c.meRaw, c.meErr
	}
	var raw json.RawMessage
	if err := c.Get(context.Background(), "/me", &raw); err != nil {
		err = Classify(err, "account:apiovh:me/get")
		if !IsTransient(err) {
			c.meErr = err
		}
		return nil, err
	}
	c.meRaw = raw
	return c.meRaw, nil
}

// Account returns the account behind the credentials.
func (c *OvhcloudConnection) Account() (*Account, error) {
	raw, err := c.Me()
	if err != nil {
		return nil, err
	}
	var acc Account
	if err := json.Unmarshal(raw, &acc); err != nil {
		return nil, err
	}
	return &acc, nil
}
