// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net"
	"net/http"
	"os"
	"sync"

	aiven "github.com/aiven/go-client-codegen"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// OptionAPIURL overrides the Aiven API base URL.
	OptionAPIURL = "api-url"
	// DefaultAPIURL is the public Aiven API.
	DefaultAPIURL = "https://api.aiven.io"
)

type AivenConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	client aiven.Client
	cache  *sync.Map // key -> *cacheEntry
}

type cacheEntry struct {
	once sync.Once
	val  any
	err  error
}

// NewAivenConnection authenticates with an Aiven API token: the connection's
// password credential, or the AIVEN_TOKEN environment variable.
func NewAivenConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*AivenConnection, error) {
	token := ""
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() == vault.CredentialType_password && len(cred.GetSecret()) > 0 {
			token = string(cred.GetSecret())
		}
	}
	if token == "" {
		token = os.Getenv("AIVEN_TOKEN")
	}
	if token == "" {
		return nil, errors.New("an Aiven API token is required (set AIVEN_TOKEN or use --token)")
	}

	host := DefaultAPIURL
	if conf.Options != nil && conf.Options[OptionAPIURL] != "" {
		host = conf.Options[OptionAPIURL]
	}

	client, err := NewClient(token, host, nil)
	if err != nil {
		return nil, err
	}

	return &AivenConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		client:     client,
		cache:      &sync.Map{},
	}, nil
}

// NewClient builds an Aiven API client. A nil doer uses the SDK's retrying
// HTTP client.
func NewClient(token, host string, doer aiven.Doer) (aiven.Client, error) {
	opts := []aiven.Option{
		aiven.TokenOpt(token),
		aiven.HostOpt(host),
		aiven.UserAgentOpt("mql-aiven-provider"),
	}
	if doer != nil {
		opts = append(opts, aiven.DoerOpt(doer))
	}
	return aiven.NewClient(opts...)
}

// NewTestConnection builds a connection around an existing client.
func NewTestConnection(client aiven.Client) *AivenConnection {
	asset := &inventory.Asset{}
	return &AivenConnection{
		Connection: plugin.NewConnection(1, asset),
		Conf:       &inventory.Config{},
		asset:      asset,
		client:     client,
		cache:      &sync.Map{},
	}
}

func (c *AivenConnection) Name() string {
	return "aiven"
}

func (c *AivenConnection) Asset() *inventory.Asset {
	return c.asset
}

// Project returns the project a discovered project or service asset is scoped
// to, or the empty string for the account asset.
func (c *AivenConnection) Project() string {
	return c.Conf.GetOptions()[OptionProject]
}

// Service returns the service a discovered service asset is scoped to, or the
// empty string.
func (c *AivenConnection) Service() string {
	return c.Conf.GetOptions()[OptionService]
}

// ShareCache makes this connection use the parent's cached API reads. A
// discovered asset authenticates with its parent's token, so every list the
// parent has read is valid for it too; without this each project and service
// asset would list all projects again. Call it before the first query.
func (c *AivenConnection) ShareCache(parent *AivenConnection) {
	c.cache = parent.cache
}

// Client returns the Aiven API client.
func (c *AivenConnection) Client() aiven.Client {
	return c.client
}

// Cached runs fetch once per key for the lifetime of the connection and
// returns its result to every caller. Typed references resolve through these
// cached lists instead of issuing one request per reference.
//
// A refusal is cached too: it does not change within a scan, so refetching per
// caller would only repeat the 403 once for every reference that resolves
// through the list. A transient failure (429, 5xx, a timeout or a dropped
// connection) is handed to the callers waiting on it but not kept. The SDK has
// already retried it with backoff, and keeping it would turn one bad minute
// into a gap for the rest of the scan; the next caller fetches again.
func Cached[T any](c *AivenConnection, key string, fetch func() (T, error)) (T, error) {
	e, _ := c.cache.LoadOrStore(key, &cacheEntry{})
	entry := e.(*cacheEntry)
	entry.once.Do(func() {
		entry.val, entry.err = fetch()
	})
	if entry.err != nil {
		if IsTransient(entry.err) {
			c.cache.CompareAndDelete(key, entry)
		}
		var zero T
		return zero, entry.err
	}
	return entry.val.(T), nil
}

// IsTransient reports whether an error says nothing lasting about the
// account: a rate limit, a 5xx, a timeout or a dropped connection.
func IsTransient(err error) bool {
	if err == nil {
		return false
	}
	switch llx.KindOf(err) {
	case llx.ErrorKind_ERROR_KIND_TOO_MANY_REQUESTS, llx.ErrorKind_ERROR_KIND_UNAVAILABLE:
		return true
	}
	if s := StatusOf(err); s == http.StatusTooManyRequests || (s >= 500 && s <= 599) {
		return true
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

// StatusOf returns the HTTP status of an Aiven API error, or 0.
func StatusOf(err error) int {
	var e aiven.Error
	if errors.As(err, &e) {
		return e.Status
	}
	return 0
}

// IsRefused reports whether the API refused the request: 401 or 403.
func IsRefused(err error) bool {
	s := StatusOf(err)
	return s == http.StatusUnauthorized || s == http.StatusForbidden
}

// Classify wraps an Aiven API error in its ADR 046 kind: 401, 403 (naming
// the Aiven permission the operation requires when it is known), 429 and 5xx.
// The SDK retries 429 and 5xx before giving up, so these are what is left
// after its retries. Any other error, including a 404, is returned unchanged.
func Classify(err error, permissions ...string) error {
	status := StatusOf(err)
	switch {
	case status == http.StatusTooManyRequests:
		return llx.TooManyRequests(err)
	case status >= 500 && status <= 599:
		return llx.Unavailable(err)
	}
	switch status {
	case http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case http.StatusForbidden:
		if len(permissions) > 0 {
			return llx.Forbidden(err, llx.WithPermissions(permissions...))
		}
		return llx.Forbidden(err)
	default:
		return err
	}
}
