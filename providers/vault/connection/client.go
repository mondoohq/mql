// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
)

// maxResponseBytes bounds one API response. The largest answers are lists of
// certificate serial numbers: 100,000 serials are about 6 MiB.
const maxResponseBytes = 64 << 20

// Client reads the Vault HTTP API. It reads with GET requests; the only
// writes are the login of an auth method and the revocation of the token that
// login created (see Login and RevokeSelf).
type Client struct {
	base      *url.URL // address including a path prefix, without /v1
	token     string
	namespace string
	http      *http.Client
}

// ClientOptions configure a Client.
type ClientOptions struct {
	Address   string
	Token     string
	Namespace string
	CACert    string // path of a PEM file with the CA that signed the server certificate
	Insecure  bool
	// Login, when set, logs in with an auth method instead of using Token.
	Login *Login
}

// NewClient builds a client for the Vault server at opts.Address.
func NewClient(opts ClientOptions) (*Client, error) {
	base, err := ParseAddress(opts.Address)
	if err != nil {
		return nil, err
	}

	transport := http.DefaultTransport.(*http.Transport).Clone()
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS12}
	if opts.CACert != "" {
		pem, err := os.ReadFile(opts.CACert)
		if err != nil {
			return nil, fmt.Errorf("cannot read the CA certificate: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificate found in %s", opts.CACert)
		}
		tlsConf.RootCAs = pool
	}
	if opts.Insecure {
		// Only on the user's --insecure flag, for a server behind a
		// certificate the client cannot verify. Off by default.
		tlsConf.InsecureSkipVerify = true
	}
	transport.TLSClientConfig = tlsConf

	return &Client{
		base:      base,
		token:     strings.TrimSpace(opts.Token),
		namespace: strings.Trim(strings.TrimSpace(opts.Namespace), "/"),
		http: &http.Client{
			Transport: transport,
			Timeout:   60 * time.Second,
			// A standby node answers with a redirect to the active node. The
			// token must not travel to an address the user did not configure,
			// so redirects are reported instead of followed.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// ParseAddress turns a user-provided address into the base URL of the API.
// A bare host gets https, a path prefix (a reverse-proxy mount point) is kept,
// and a trailing /v1 is dropped because every request adds it.
func ParseAddress(address string) (*url.URL, error) {
	address = strings.TrimSpace(address)
	if address == "" {
		return nil, errors.New("invalid Vault address: empty address")
	}
	if !strings.Contains(address, "://") {
		address = "https://" + address
	}
	u, err := url.Parse(address)
	if err != nil {
		return nil, fmt.Errorf("invalid Vault address: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("invalid Vault address: unsupported scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, errors.New("invalid Vault address: missing host")
	}
	u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/v1")
	u.RawQuery, u.Fragment, u.User = "", "", nil
	return u, nil
}

// Address is the base URL the client talks to.
func (c *Client) Address() string {
	return c.base.String()
}

// Namespace is the Vault namespace of the connection, empty for the root one.
func (c *Client) Namespace() string {
	return c.namespace
}

// envelope is the wrapper Vault puts around the data of most answers.
type envelope struct {
	Data json.RawMessage `json:"data"`
}

// Read fetches v1/<path> and decodes the "data" object of the answer into out.
func (c *Client) Read(ctx context.Context, path string, out any) error {
	body, err := c.do(ctx, http.MethodGet, path, nil, nil)
	if err != nil {
		return err
	}
	return decodeData(body, path, out)
}

// ReadRaw fetches v1/<path> and decodes the whole answer into out. The
// endpoints under sys/health and sys/seal-status answer without a "data"
// wrapper.
func (c *Client) ReadRaw(ctx context.Context, path string, query url.Values, out any) error {
	body, err := c.do(ctx, http.MethodGet, path, query, nil)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return llx.MalformedData(fmt.Errorf("Vault %s: cannot decode the answer: %w", path, err))
	}
	return nil
}

// List fetches the keys of a list endpoint. Vault answers 404 when the list
// has no entries, so a 404 is an empty list here.
func (c *Client) List(ctx context.Context, path string) ([]string, error) {
	var res struct {
		Keys []string `json:"keys"`
	}
	if err := c.listInto(ctx, path, &res); err != nil {
		return nil, err
	}
	return res.Keys, nil
}

// listInto fetches a list endpoint and decodes its data into out, which stays
// untouched when the list is empty.
func (c *Client) listInto(ctx context.Context, path string, out any) error {
	body, err := c.do(ctx, http.MethodGet, path, url.Values{"list": []string{"true"}}, nil)
	if err != nil {
		if IsNotFound(err) {
			return nil
		}
		return err
	}
	return decodeData(body, path, out)
}

func decodeData(body []byte, path string, out any) error {
	var env envelope
	if err := json.Unmarshal(body, &env); err != nil {
		return llx.MalformedData(fmt.Errorf("Vault %s: cannot decode the answer: %w", path, err))
	}
	if len(env.Data) == 0 || bytes.Equal(env.Data, []byte("null")) {
		return llx.MalformedData(fmt.Errorf("Vault %s: the answer has no data", path))
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return llx.MalformedData(fmt.Errorf("Vault %s: cannot decode the data: %w", path, err))
	}
	return nil
}

// APIError is a non-2xx answer of the Vault API.
type APIError struct {
	Method     string
	StatusCode int
	Path       string
	Messages   []string
	Location   string // target of a redirect, for 3xx answers
}

func (e *APIError) Error() string {
	msg := strings.Join(e.Messages, "; ")
	if msg == "" {
		msg = http.StatusText(e.StatusCode)
	}
	if e.Location != "" {
		msg = "redirected to " + e.Location + ", connect to the active node or to the address of the cluster"
	}
	method := e.Method
	if method == "" {
		method = http.MethodGet
	}
	return fmt.Sprintf("Vault %s %s: %d %s", method, e.Path, e.StatusCode, msg)
}

// IsNotFound reports whether err is a 404 answer of the Vault API.
func IsNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// IsForbidden reports whether err is a 403 answer of the Vault API.
func IsForbidden(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden
}

// do sends one request. payload, when not nil, is sent as the JSON body.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, payload any) ([]byte, error) {
	u := *c.base
	u.Path = strings.TrimRight(u.Path, "/") + "/v1/" + strings.TrimLeft(path, "/")
	u.RawQuery = query.Encode()

	var reqBody io.Reader
	if payload != nil {
		data, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		reqBody = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reqBody)
	if err != nil {
		return nil, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("X-Vault-Token", c.token)
	}
	if c.namespace != "" {
		req.Header.Set("X-Vault-Namespace", c.namespace)
	}
	req.Header.Set("X-Vault-Request", "true")

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, transportError(err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, transportError(err)
	}
	if len(body) > maxResponseBytes {
		return nil, llx.MalformedData(fmt.Errorf("Vault %s: the answer is larger than %d bytes", path, maxResponseBytes))
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return body, nil
	}
	return nil, responseError(resp, body, path)
}

// responseError classifies a non-2xx answer by what Vault said.
func responseError(resp *http.Response, body []byte, path string) error {
	apiErr := &APIError{StatusCode: resp.StatusCode, Path: path}
	if resp.Request != nil {
		apiErr.Method = resp.Request.Method
	}
	var parsed struct {
		Errors []string `json:"errors"`
	}
	if json.Unmarshal(body, &parsed) == nil {
		for _, msg := range parsed.Errors {
			if msg = strings.Join(strings.Fields(msg), " "); msg != "" {
				apiErr.Messages = append(apiErr.Messages, msg)
			}
		}
	}

	switch status := resp.StatusCode; {
	case status >= 300 && status < 400:
		apiErr.Location = resp.Header.Get("Location")
		return llx.Unavailable(apiErr)
	case status == http.StatusUnauthorized, status == http.StatusForbidden && invalidToken(apiErr.Messages):
		// The token is missing, revoked or expired, so every call on the
		// connection fails the same way.
		return llx.Unauthenticated(apiErr, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	case status == http.StatusForbidden:
		return llx.Forbidden(apiErr, llx.WithPermissions(path))
	case status == http.StatusTooManyRequests:
		var opts []llx.ErrorOption
		if secs, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && secs >= 0 {
			opts = append(opts, llx.WithRetryAfter(time.Duration(secs)*time.Second))
		}
		return llx.TooManyRequests(apiErr, opts...)
	case status >= 500:
		// 503 is a sealed server, 5xx otherwise a server that cannot answer.
		return llx.Unavailable(apiErr)
	default:
		return apiErr
	}
}

// invalidToken reports whether a 403 answer says the token itself was not
// accepted, as opposed to a valid token whose policy does not cover the path.
func invalidToken(messages []string) bool {
	for _, msg := range messages {
		if strings.Contains(strings.ToLower(msg), "invalid token") {
			return true
		}
	}
	return false
}

// transportError classifies a request that got no answer. A timeout, a
// refused connection or a failed lookup means the server is not reachable. A
// failed TLS handshake is not that: the server answered and its certificate
// was not accepted, which the caller has to see as it is.
func transportError(err error) error {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return llx.Unavailable(err)
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return llx.Unavailable(err)
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return llx.Unavailable(err)
	}
	return err
}

// Seconds is a duration of the Vault API in seconds. Depending on the
// endpoint and the Vault version a duration arrives as a number of seconds
// (31536000), as a string of digits ("3600") or as a Go duration ("72h").
type Seconds int64

func (s *Seconds) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return nil
	}
	if data[0] != '"' {
		var n json.Number
		if err := json.Unmarshal(data, &n); err != nil {
			return err
		}
		f, err := n.Float64()
		if err != nil {
			return err
		}
		*s = Seconds(f)
		return nil
	}
	var str string
	if err := json.Unmarshal(data, &str); err != nil {
		return err
	}
	str = strings.TrimSpace(str)
	if str == "" {
		return nil
	}
	if n, err := strconv.ParseInt(str, 10, 64); err == nil {
		*s = Seconds(n)
		return nil
	}
	d, err := time.ParseDuration(str)
	if err != nil {
		return fmt.Errorf("cannot read %q as a duration", str)
	}
	*s = Seconds(d / time.Second)
	return nil
}

// sortedKeys returns the keys of m in order, so lists built from the objects
// Vault keys by path are stable between scans.
func sortedKeys[T any](m map[string]T) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
