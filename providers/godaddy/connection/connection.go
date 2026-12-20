// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// ProductionBaseURL is the GoDaddy production API.
	ProductionBaseURL = "https://api.godaddy.com"
	// OTEBaseURL is GoDaddy's Operational Test Environment, which takes its
	// own API keys.
	OTEBaseURL = "https://api.ote-godaddy.com"

	OptionAPIKey    = "api-key"
	OptionAPISecret = "api-secret"
	// OptionToken carries a GoDaddy Personal Access Token, sent as a Bearer
	// token. It replaces the key and secret when set.
	OptionToken = "token"
	// OptionOTE selects the OTE endpoint instead of production.
	OptionOTE = "ote"
	// OptionShopperID names the shopper (account) the key belongs to. GoDaddy
	// has no endpoint that returns the caller's own shopper, so the account
	// identity and the customer-scoped v2 endpoints need it.
	OptionShopperID = "shopper-id"
	// OptionBaseURL overrides the endpoint entirely. Used by tests.
	OptionBaseURL = "base-url"

	EnvAPIKey    = "GODADDY_API_KEY"
	EnvAPISecret = "GODADDY_API_SECRET"
	EnvToken     = "GODADDY_TOKEN"
	EnvShopperID = "GODADDY_SHOPPER_ID"
	EnvOTE       = "GODADDY_OTE"

	// maxRateLimitRetries bounds how often a rate-limited (429) request is
	// repeated.
	maxRateLimitRetries = 4
	// rateLimitFallbackWait is the wait after a 429 that carries no hint.
	// GoDaddy limits each key to 60 requests per minute and can answer a 429
	// with no body or header, so the next window is at most a minute away.
	rateLimitFallbackWait = 60 * time.Second
	// maxRetryWait caps the total time one request spends waiting on 429s, so
	// a large retryAfterSec cannot stall a scan indefinitely.
	maxRetryWait = 60 * time.Second
	// maxServerErrorRetries bounds how often a 502, 503 or 504 is repeated,
	// with exponential backoff starting at serverErrorBackoff.
	maxServerErrorRetries = 2
	serverErrorBackoff    = time.Second
	// maxResponseBytes caps how much of a response body is read.
	maxResponseBytes = 32 << 20
)

type GodaddyConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	// authHeader is the Authorization header value: "sso-key KEY:SECRET" or
	// "Bearer TOKEN".
	authHeader string
	baseURL    string
	shopperID  string
	client     *http.Client

	// accountID identifies the account asset: the shopper id when one is
	// configured, otherwise a fingerprint of the API key.
	accountID string

	// sleep waits between rate-limited retries. Tests replace it.
	sleep func(time.Duration)
}

// GetToken resolves a Personal Access Token: a credential of type bearer on
// the inventory config wins over GODADDY_TOKEN.
func GetToken(conf *inventory.Config) string {
	token := os.Getenv(EnvToken)
	for _, cred := range conf.Credentials {
		if cred != nil && cred.Type == vault.CredentialType_bearer && len(cred.Secret) != 0 {
			token = string(cred.Secret)
		}
	}
	return token
}

// GetCredentials resolves the API key and secret. A credential on the
// inventory config (user = key, secret = secret) wins over the
// GODADDY_API_KEY / GODADDY_API_SECRET environment variables, so a stale
// environment never shadows an explicit flag.
func GetCredentials(conf *inventory.Config) (string, string) {
	key := os.Getenv(EnvAPIKey)
	secret := os.Getenv(EnvAPISecret)
	for _, cred := range conf.Credentials {
		if cred == nil || cred.Type != vault.CredentialType_password {
			continue
		}
		if cred.User != "" {
			key = cred.User
		}
		if len(cred.Secret) != 0 {
			secret = string(cred.Secret)
		}
	}
	return key, secret
}

// BaseURL returns the endpoint for the connection: an explicit base-url
// option, else OTE when requested, else production.
func BaseURL(conf *inventory.Config) string {
	if v := conf.Options[OptionBaseURL]; v != "" {
		return v
	}
	if isTrue(conf.Options[OptionOTE]) || isTrue(os.Getenv(EnvOTE)) {
		return OTEBaseURL
	}
	return ProductionBaseURL
}

func isTrue(s string) bool {
	b, err := strconv.ParseBool(s)
	return err == nil && b
}

func NewGodaddyConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*GodaddyConnection, error) {
	if conf.Options == nil {
		conf.Options = map[string]string{}
	}
	var authHeader, fingerprintSource string
	if token := GetToken(conf); token != "" {
		authHeader = "Bearer " + token
		fingerprintSource = token
	} else {
		key, secret := GetCredentials(conf)
		if key == "" || secret == "" {
			return nil, errors.New("GoDaddy credentials are required: use --api-key and --api-secret (or GODADDY_API_KEY and GODADDY_API_SECRET), or a personal access token with --token (or GODADDY_TOKEN)")
		}
		authHeader = "sso-key " + key + ":" + secret
		fingerprintSource = key
	}

	shopperID := conf.Options[OptionShopperID]
	if shopperID == "" {
		shopperID = os.Getenv(EnvShopperID)
	}

	accountID := shopperID
	if accountID == "" {
		sum := sha256.Sum256([]byte(fingerprintSource))
		accountID = "key-" + hex.EncodeToString(sum[:])[:16]
	}

	return &GodaddyConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		authHeader: authHeader,
		baseURL:    BaseURL(conf),
		shopperID:  shopperID,
		client:     &http.Client{Timeout: 30 * time.Second},
		accountID:  accountID,
		sleep:      time.Sleep,
	}, nil
}

func (c *GodaddyConnection) Name() string {
	return "godaddy"
}

func (c *GodaddyConnection) Asset() *inventory.Asset {
	return c.asset
}

// AccountID is the stable identity of the account asset.
func (c *GodaddyConnection) AccountID() string {
	return c.accountID
}

// ShopperID is the configured shopper id, or "" when none was given.
func (c *GodaddyConnection) ShopperID() string {
	return c.shopperID
}

// IsOTE reports whether the connection talks to the test environment.
func (c *GodaddyConnection) IsOTE() bool {
	return c.baseURL == OTEBaseURL
}

// SetSleep replaces the wait between rate-limited retries. For tests.
func (c *GodaddyConnection) SetSleep(f func(time.Duration)) {
	c.sleep = f
}

// APIError is a non-2xx answer from the GoDaddy API. Code and Message come
// from the JSON error body ({"code": ..., "message": ...}) when there is one.
type APIError struct {
	Status     int
	Code       string
	Message    string
	RetryAfter time.Duration
	Path       string
}

func (e *APIError) Error() string {
	msg := e.Message
	if e.Code != "" {
		msg = e.Code + ": " + msg
	}
	return fmt.Sprintf("godaddy API request to %s failed with status %d: %s", e.Path, e.Status, msg)
}

type errorBody struct {
	Code          string `json:"code"`
	Message       string `json:"message"`
	RetryAfterSec int    `json:"retryAfterSec"`
}

func parseAPIError(path string, resp *http.Response, body []byte) *APIError {
	e := &APIError{Status: resp.StatusCode, Path: path}
	var eb errorBody
	if json.Unmarshal(body, &eb) == nil {
		e.Code = eb.Code
		e.Message = eb.Message
	}
	if e.Message == "" {
		e.Message = http.StatusText(resp.StatusCode)
	}
	e.RetryAfter = retryAfter(resp.Header, eb.RetryAfterSec)
	return e
}

// retryAfter reads the wait hint of a rate-limited answer: the Retry-After
// header, then RateLimit-Reset (seconds until the window resets), then the
// retryAfterSec of the body. GoDaddy can answer a 429 with no body at all.
func retryAfter(h http.Header, bodySec int) time.Duration {
	for _, name := range []string{"Retry-After", "RateLimit-Reset"} {
		if s, err := strconv.Atoi(h.Get(name)); err == nil && s > 0 {
			return time.Duration(s) * time.Second
		}
	}
	if bodySec > 0 {
		return time.Duration(bodySec) * time.Second
	}
	return 0
}

// Get fetches path with the given query and decodes the JSON body into out.
// A 429 is retried up to maxRateLimitRetries times, waiting the server's hint
// (or rateLimitFallbackWait without one) within a total of maxRetryWait. A
// 502, 503 or 504 is retried maxServerErrorRetries times with exponential
// backoff. Every failure is classified by ClassifyError, so callers return it
// as is.
func (c *GodaddyConnection) Get(ctx context.Context, path string, query url.Values, out any) error {
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}

	var rateLimitRetries, serverErrorRetries int
	var waited time.Duration
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", c.authHeader)
		req.Header.Set("Accept", "application/json")

		resp, err := c.client.Do(req)
		if err != nil {
			return err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		resp.Body.Close()
		if err != nil {
			return err
		}
		if len(body) > maxResponseBytes {
			return llx.MalformedData(fmt.Errorf("godaddy API response from %s exceeds %d bytes", path, maxResponseBytes))
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out == nil {
				return nil
			}
			if err := json.Unmarshal(body, out); err != nil {
				return llx.MalformedData(fmt.Errorf("godaddy API response from %s does not parse: %w", path, err))
			}
			return nil
		}

		apiErr := parseAPIError(path, resp, body)
		switch apiErr.Status {
		case http.StatusTooManyRequests:
			wait := apiErr.RetryAfter
			if wait <= 0 {
				wait = rateLimitFallbackWait
			}
			wait = min(wait, maxRetryWait-waited)
			if rateLimitRetries < maxRateLimitRetries && wait > 0 {
				rateLimitRetries++
				waited += wait
				c.sleep(wait)
				continue
			}
		case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
			if serverErrorRetries < maxServerErrorRetries {
				c.sleep(serverErrorBackoff << serverErrorRetries)
				serverErrorRetries++
				continue
			}
		}
		return ClassifyError(apiErr)
	}
}
