// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Connection options and flags.
const (
	OPTION_INTEGRATION_KEY = "integration-key"
	OPTION_SECRET_KEY      = "secret-key"
	OPTION_API_HOSTNAME    = "api-hostname"
)

// Environment variables that provide the connection details.
const (
	DUO_INTEGRATION_KEY_VAR = "DUO_INTEGRATION_KEY"
	DUO_SECRET_KEY_VAR      = "DUO_SECRET_KEY"
	DUO_API_HOSTNAME_VAR    = "DUO_API_HOSTNAME"
)

type DuoConnection struct {
	plugin.Connection
	Conf        *inventory.Config
	asset       *inventory.Asset
	apiHostname string
	client      *Client

	cacheLock sync.Mutex
	cache     map[string]*cacheEntry
}

type cacheEntry struct {
	once  sync.Once
	value any
	err   error
}

// NewDuoConnection builds a connection from the integration key (in Options
// and as the credential's user), the secret key (the credential's secret) and
// the API hostname.
func NewDuoConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*DuoConnection, error) {
	return NewDuoConnectionWithHTTPClient(id, asset, conf, nil)
}

// NewDuoConnectionWithHTTPClient is NewDuoConnection with the HTTP client
// that carries the requests. Tests use it to reach a local TLS server; nil
// keeps the Duo SDK's own client, which pins Duo's certificate authorities.
func NewDuoConnectionWithHTTPClient(id uint32, asset *inventory.Asset, conf *inventory.Config, httpClient *http.Client) (*DuoConnection, error) {
	conn := &DuoConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		cache:      map[string]*cacheEntry{},
	}

	host := os.Getenv(DUO_API_HOSTNAME_VAR)
	if conf.Host != "" {
		host = conf.Host
	}
	ikey := os.Getenv(DUO_INTEGRATION_KEY_VAR)
	skey := os.Getenv(DUO_SECRET_KEY_VAR)
	if conf.Options != nil {
		if v := conf.Options[OPTION_API_HOSTNAME]; v != "" {
			host = v
		}
		if v := conf.Options[OPTION_INTEGRATION_KEY]; v != "" {
			ikey = v
		}
	}
	for _, cred := range conf.Credentials {
		switch cred.Type {
		case vault.CredentialType_password:
			if cred.User != "" {
				ikey = cred.User
			}
			if len(cred.Secret) != 0 {
				skey = string(cred.Secret)
			}
		default:
			log.Warn().Str("credential-type", cred.Type.String()).Msg("unsupported credential type for the Duo provider")
		}
	}

	host, err := NormalizeHostname(host)
	if err != nil {
		return nil, err
	}
	if ikey == "" || skey == "" {
		return nil, errors.New("a Duo Admin API integration key and secret key are required, pass --integration-key/--secret-key or set " +
			DUO_INTEGRATION_KEY_VAR + "/" + DUO_SECRET_KEY_VAR)
	}

	conn.apiHostname = host
	conn.client = NewClient(ikey, skey, host, httpClient)
	return conn, nil
}

// NormalizeHostname accepts the API hostname with or without a scheme and
// returns the bare host, for example "api-xxxxxxxx.duosecurity.com".
func NormalizeHostname(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("a Duo API hostname is required, pass --api-hostname 'api-xxxxxxxx.duosecurity.com' or set " + DUO_API_HOSTNAME_VAR)
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") {
		return "", fmt.Errorf("the Duo API hostname is not valid, pass a hostname such as 'api-xxxxxxxx.duosecurity.com'")
	}
	return strings.ToLower(u.Host), nil
}

func (c *DuoConnection) Name() string {
	return "duo"
}

func (c *DuoConnection) Asset() *inventory.Asset {
	return c.asset
}

// ApiHostname is the Admin API hostname this connection targets.
func (c *DuoConnection) ApiHostname() string {
	return c.apiHostname
}

// Client is the signed Admin API client of this connection.
func (c *DuoConnection) Client() *Client {
	return c.client
}

// Cached runs fetch at most once per connection for key and memoizes its
// value. Collections that other resources resolve references against (users,
// groups, phones, tokens, integrations) and the indexes built over them are
// read through it, so a reference costs a lookup instead of a request.
//
// A failed fetch is not kept: callers waiting on the same fetch get its
// error, and the next call for key fetches again. A transient failure (a
// timeout, a 5xx) so does not stick to the connection for its lifetime.
func (c *DuoConnection) Cached(key string, fetch func() (any, error)) (any, error) {
	c.cacheLock.Lock()
	entry, ok := c.cache[key]
	if !ok {
		entry = &cacheEntry{}
		c.cache[key] = entry
	}
	c.cacheLock.Unlock()

	entry.once.Do(func() {
		entry.value, entry.err = fetch()
		if entry.err != nil {
			c.cacheLock.Lock()
			if c.cache[key] == entry {
				delete(c.cache, key)
			}
			c.cacheLock.Unlock()
		}
	})
	return entry.value, entry.err
}
