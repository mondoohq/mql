// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// ProductionURL is the Namecheap production API endpoint.
	ProductionURL = "https://api.namecheap.com/xml.response"
	// SandboxURL is the Namecheap sandbox, which takes its own account and
	// API key.
	SandboxURL = "https://api.sandbox.namecheap.com/xml.response"

	OptionAPIUser = "api-user"
	OptionAPIKey  = "api-key"
	// OptionUsername is the account the commands run on. It defaults to the
	// API user, which is the usual case.
	OptionUsername = "username"
	// OptionClientIP is the IPv4 address Namecheap has whitelisted for the
	// API user. Namecheap refuses calls whose ClientIp is not on the list.
	OptionClientIP = "client-ip"
	// OptionSandbox selects the sandbox endpoint instead of production.
	OptionSandbox = "sandbox"
	// OptionBaseURL overrides the endpoint entirely. Used by tests.
	OptionBaseURL = "base-url"

	EnvAPIUser  = "NAMECHEAP_API_USER"
	EnvAPIKey   = "NAMECHEAP_API_KEY"
	EnvUsername = "NAMECHEAP_USERNAME"
	EnvClientIP = "NAMECHEAP_CLIENT_IP"
	EnvSandbox  = "NAMECHEAP_SANDBOX"

	// maxRateLimitRetries bounds how often a rate-limited request (HTTP 405,
	// Namecheap's rate-limit answer, or 429) is repeated.
	maxRateLimitRetries = 3
	// rateLimitFallbackWait is the wait after a rate-limited answer without a
	// Retry-After header. Namecheap counts requests per minute, so three waits
	// of 20 seconds cover one window.
	rateLimitFallbackWait = 20 * time.Second
	// maxRetryWait caps the total time one request spends waiting on rate
	// limits.
	maxRetryWait = 60 * time.Second
	// maxServerErrorRetries bounds how often a 502, 503 or 504 is repeated,
	// with exponential backoff starting at serverErrorBackoff.
	maxServerErrorRetries = 2
	serverErrorBackoff    = time.Second
	// maxResponseBytes caps how much of a response body is read.
	maxResponseBytes = 32 << 20
)

type NamecheapConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	apiUser  string
	apiKey   string
	username string
	clientIP string
	baseURL  string
	client   *http.Client

	// sleep waits between retries. Tests replace it.
	sleep func(time.Duration)
}

// GetCredentials resolves the API user and API key. A password credential on
// the inventory config (user = API user, secret = API key) wins over
// NAMECHEAP_API_USER and NAMECHEAP_API_KEY, so a stale environment never
// shadows an explicit flag.
func GetCredentials(conf *inventory.Config) (string, string) {
	user := os.Getenv(EnvAPIUser)
	key := os.Getenv(EnvAPIKey)
	for _, cred := range conf.Credentials {
		if cred == nil || cred.Type != vault.CredentialType_password {
			continue
		}
		if cred.User != "" {
			user = cred.User
		}
		if len(cred.Secret) != 0 {
			key = string(cred.Secret)
		}
	}
	return user, key
}

// BaseURL returns the endpoint for the connection: an explicit base-url
// option, else the sandbox when requested, else production.
func BaseURL(conf *inventory.Config) string {
	if v := conf.Options[OptionBaseURL]; v != "" {
		return v
	}
	if isTrue(conf.Options[OptionSandbox]) || isTrue(os.Getenv(EnvSandbox)) {
		return SandboxURL
	}
	return ProductionURL
}

func isTrue(s string) bool {
	b, err := strconv.ParseBool(s)
	return err == nil && b
}

// optionOrEnv reads a connection option, falling back to an environment
// variable.
func optionOrEnv(conf *inventory.Config, option, env string) string {
	if v := strings.TrimSpace(conf.Options[option]); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(env))
}

func NewNamecheapConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*NamecheapConnection, error) {
	if conf.Options == nil {
		conf.Options = map[string]string{}
	}
	apiUser, apiKey := GetCredentials(conf)
	if apiUser == "" || apiKey == "" {
		return nil, errors.New("namecheap credentials are required: use --api-user and --api-key (or NAMECHEAP_API_USER and NAMECHEAP_API_KEY); enable API access in the Namecheap account under Profile > Tools > Namecheap API Access")
	}

	clientIP := optionOrEnv(conf, OptionClientIP, EnvClientIP)
	if clientIP == "" {
		return nil, errors.New("namecheap needs the IPv4 address the API calls come from: use --client-ip (or NAMECHEAP_CLIENT_IP) with an address whitelisted under Namecheap API Access")
	}
	if ip := net.ParseIP(clientIP); ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("namecheap: --client-ip %q is not an IPv4 address; Namecheap only accepts IPv4 client addresses", clientIP)
	}

	username := optionOrEnv(conf, OptionUsername, EnvUsername)
	if username == "" {
		username = apiUser
	}

	return &NamecheapConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		apiUser:    apiUser,
		apiKey:     apiKey,
		username:   username,
		clientIP:   clientIP,
		baseURL:    BaseURL(conf),
		client:     &http.Client{Timeout: 60 * time.Second},
		sleep:      time.Sleep,
	}, nil
}

func (c *NamecheapConnection) Name() string {
	return "namecheap"
}

func (c *NamecheapConnection) Asset() *inventory.Asset {
	return c.asset
}

// Username is the account the commands run on.
func (c *NamecheapConnection) Username() string {
	return c.username
}

// IsSandbox reports whether the connection talks to the sandbox.
func (c *NamecheapConnection) IsSandbox() bool {
	return c.baseURL == SandboxURL
}

// AccountID is the stable identity of the account asset. Sandbox accounts are
// separate from production accounts of the same name, so they get a prefix.
func (c *NamecheapConnection) AccountID() string {
	if c.IsSandbox() {
		return "sandbox-" + c.username
	}
	return c.username
}

// SetSleep replaces the wait between retries. For tests.
func (c *NamecheapConnection) SetSleep(f func(time.Duration)) {
	c.sleep = f
}

// APIError is a failed Namecheap command: an ApiResponse with Status="ERROR"
// (Number and Message come from its <Error> elements), or a non-2xx HTTP
// answer (HTTPStatus set, Number 0).
type APIError struct {
	Command    string
	Number     int
	Message    string
	HTTPStatus int
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.HTTPStatus != 0 {
		return fmt.Sprintf("namecheap command %s failed with HTTP status %d: %s", e.Command, e.HTTPStatus, e.Message)
	}
	return fmt.Sprintf("namecheap command %s failed with error %d: %s", e.Command, e.Number, e.Message)
}

// apiErrorElem is one <Error Number="..."> of the response.
type apiErrorElem struct {
	Number  string `xml:"Number,attr"`
	Message string `xml:",chardata"`
}

// envelope is the ApiResponse every command answers with. T is the content
// of <CommandResponse>.
type envelope[T any] struct {
	XMLName         xml.Name       `xml:"ApiResponse"`
	Status          string         `xml:"Status,attr"`
	Errors          []apiErrorElem `xml:"Errors>Error"`
	CommandResponse T              `xml:"CommandResponse"`
}

// errorFromEnvelope builds the APIError of a Status="ERROR" response. The
// number is the first error's, the message joins all of them.
func errorFromEnvelope(command string, errs []apiErrorElem) *APIError {
	e := &APIError{Command: command}
	msgs := make([]string, 0, len(errs))
	for i, el := range errs {
		if i == 0 {
			e.Number, _ = strconv.Atoi(strings.TrimSpace(el.Number))
		}
		if msg := strings.TrimSpace(el.Message); msg != "" {
			msgs = append(msgs, msg)
		}
	}
	e.Message = strings.Join(msgs, "; ")
	if e.Message == "" {
		e.Message = "no error message"
	}
	return e
}

// requestURL builds the GET URL of a command. The global parameters carry the
// API key, so the URL is never logged or put into an error.
func (c *NamecheapConnection) requestURL(command string, params url.Values) string {
	q := url.Values{}
	for k, v := range params {
		q[k] = v
	}
	q.Set("ApiUser", c.apiUser)
	q.Set("ApiKey", c.apiKey)
	q.Set("UserName", c.username)
	q.Set("ClientIp", c.clientIP)
	q.Set("Command", command)
	return c.baseURL + "?" + q.Encode()
}

// redactTransportError drops the request URL, which holds the API key, from
// an HTTP client error and keeps the cause.
func redactTransportError(command string, err error) error {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		return fmt.Errorf("namecheap command %s: %s request failed: %w", command, uerr.Op, uerr.Err)
	}
	return fmt.Errorf("namecheap command %s: %w", command, err)
}

// retryAfter reads the Retry-After header of a rate-limited answer.
func retryAfter(h http.Header) time.Duration {
	if s, err := strconv.Atoi(h.Get("Retry-After")); err == nil && s > 0 {
		return time.Duration(s) * time.Second
	}
	return 0
}

// do sends one command and returns the body of a 2xx answer. A rate-limited
// answer (405, which Namecheap uses for it, or 429) is retried up to
// maxRateLimitRetries times within maxRetryWait, and a 502, 503 or 504
// maxServerErrorRetries times with exponential backoff.
func (c *NamecheapConnection) do(ctx context.Context, command string, params url.Values) ([]byte, error) {
	u := c.requestURL(command, params)
	var rateLimitRetries, serverErrorRetries int
	var waited time.Duration
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, redactTransportError(command, err)
		}
		req.Header.Set("Accept", "application/xml")

		resp, err := c.client.Do(req)
		if err != nil {
			return nil, redactTransportError(command, err)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		resp.Body.Close()
		if err != nil {
			return nil, redactTransportError(command, err)
		}
		if len(body) > maxResponseBytes {
			return nil, llx.MalformedData(fmt.Errorf("namecheap command %s: response exceeds %d bytes", command, maxResponseBytes))
		}
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return body, nil
		}

		apiErr := &APIError{
			Command:    command,
			HTTPStatus: resp.StatusCode,
			Message:    http.StatusText(resp.StatusCode),
			RetryAfter: retryAfter(resp.Header),
		}
		switch resp.StatusCode {
		case http.StatusMethodNotAllowed, http.StatusTooManyRequests:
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
		return nil, ClassifyError(apiErr)
	}
}

// Call runs a Namecheap command and decodes the content of its
// <CommandResponse> into a T. A Status="ERROR" answer becomes an APIError,
// classified by ClassifyError, so callers return it as is.
func Call[T any](ctx context.Context, c *NamecheapConnection, command string, params url.Values) (*T, error) {
	body, err := c.do(ctx, command, params)
	if err != nil {
		return nil, err
	}
	return Decode[T](command, body)
}

// Decode parses an ApiResponse body into the content of its
// <CommandResponse>.
func Decode[T any](command string, body []byte) (*T, error) {
	var env envelope[T]
	if err := xml.Unmarshal(body, &env); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("namecheap command %s: response does not parse: %w", command, err))
	}
	if !strings.EqualFold(env.Status, "OK") {
		return nil, ClassifyError(errorFromEnvelope(command, env.Errors))
	}
	return &env.CommandResponse, nil
}
