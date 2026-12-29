// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// ProductionBaseURL is the INWX DomRobot JSON-RPC endpoint.
	ProductionBaseURL = "https://api.domrobot.com/jsonrpc/"
	// OTEBaseURL is the INWX test environment (OTE), which has its own
	// accounts.
	OTEBaseURL = "https://api.ote.domrobot.com/jsonrpc/"

	OptionUser     = "user"
	OptionPassword = "password"
	// OptionSharedSecret carries the base32 shared secret of the account's
	// authenticator app (TOTP). INWX asks for a TAN after the login of an
	// account with two-factor authentication.
	OptionSharedSecret = "shared-secret"
	// OptionOTE selects the OTE endpoint instead of production.
	OptionOTE = "ote"
	// OptionBaseURL overrides the endpoint entirely. Used by tests.
	OptionBaseURL = "base-url"

	EnvUser         = "INWX_USERNAME"
	EnvPassword     = "INWX_PASSWORD"
	EnvSharedSecret = "INWX_SHARED_SECRET"
	EnvOTE          = "INWX_OTE"

	// maxServerErrorRetries bounds how often a 502, 503 or 504 is repeated,
	// with exponential backoff starting at serverErrorBackoff.
	maxServerErrorRetries = 2
	serverErrorBackoff    = time.Second
	// maxResponseBytes caps how much of a response body is read.
	maxResponseBytes = 32 << 20
	// logoutTimeout bounds the account.logout call when the connection closes.
	logoutTimeout = 10 * time.Second
)

// Credentials is what the connection logs in with. The password and the
// shared secret are never logged.
type Credentials struct {
	User         string
	Password     string
	SharedSecret string
}

// CredentialSharedSecret is the User of the vault password credential that
// carries the shared secret. A hosted scan sends:
//
//	login:          password{User: <username>,       Secret: <password>}
//	two-factor key: password{User: "shared-secret",  Secret: <base32 shared secret>}  (omit without 2FA)
const CredentialSharedSecret = OptionSharedSecret

// GetCredentials resolves the credentials. A password credential on the
// inventory config (user = username, secret = password) wins over
// INWX_USERNAME / INWX_PASSWORD, so a stale environment never shadows an
// explicit flag. The shared secret comes from the password credential whose
// User is "shared-secret", else the shared-secret option that inventories of
// older versions carry, else INWX_SHARED_SECRET.
func GetCredentials(conf *inventory.Config) Credentials {
	c := Credentials{
		User:         os.Getenv(EnvUser),
		Password:     os.Getenv(EnvPassword),
		SharedSecret: os.Getenv(EnvSharedSecret),
	}
	if v := conf.GetOptions()[OptionSharedSecret]; v != "" {
		c.SharedSecret = v
	}
	var sharedSecret string
	for _, cred := range conf.GetCredentials() {
		if cred == nil || cred.Type != vault.CredentialType_password {
			continue
		}
		if cred.User == CredentialSharedSecret {
			if len(cred.Secret) != 0 {
				sharedSecret = string(cred.Secret)
			}
			continue
		}
		if cred.User != "" {
			c.User = cred.User
		}
		if len(cred.Secret) != 0 {
			c.Password = string(cred.Secret)
		}
	}
	if sharedSecret != "" {
		c.SharedSecret = sharedSecret
	}
	return c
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

type InwxConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	baseURL string
	client  *http.Client
	login   *LoginResult

	// now and sleep are replaced by tests.
	now   func() time.Time
	sleep func(time.Duration)
}

// LoginResult is the resData of account.login.
type LoginResult struct {
	CustomerID Int    `json:"customerId"`
	CustomerNo Int    `json:"customerNo"`
	AccountID  Int    `json:"accountId"`
	TFA        String `json:"tfa"`
}

// TwoFactorEnabled reports whether the login asks for a TAN. INWX returns
// the method (GOOGLE-AUTH) or the string "0" when the account has none.
func (l *LoginResult) TwoFactorEnabled() bool {
	m := strings.TrimSpace(string(l.TFA))
	return m != "" && m != "0"
}

// NewInwxConnection logs in to the DomRobot API. An account with two-factor
// authentication is unlocked with a TAN computed from the shared secret.
func NewInwxConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*InwxConnection, error) {
	return newConnection(id, asset, conf, time.Now, time.Sleep)
}

func newConnection(id uint32, asset *inventory.Asset, conf *inventory.Config, now func() time.Time, sleep func(time.Duration)) (*InwxConnection, error) {
	if conf.Options == nil {
		conf.Options = map[string]string{}
	}
	creds := GetCredentials(conf)
	if creds.User == "" || creds.Password == "" {
		return nil, llx.Unauthenticated(errors.New("INWX credentials are required: use --user and --password (or INWX_USERNAME and INWX_PASSWORD), and --shared-secret (or INWX_SHARED_SECRET) for an account with two-factor authentication"))
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	c := &InwxConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		baseURL:    BaseURL(conf),
		// The session lives in the cookie that account.login sets.
		client: &http.Client{Timeout: 30 * time.Second, Jar: jar},
		now:    now,
		sleep:  sleep,
	}
	if err := c.doLogin(context.Background(), creds); err != nil {
		return nil, ClassifyError(err)
	}
	return c, nil
}

func (c *InwxConnection) doLogin(ctx context.Context, creds Credentials) error {
	var res LoginResult
	err := c.call(ctx, "account.login", map[string]any{"user": creds.User, "pass": creds.Password}, &res)
	if err != nil {
		var rpcErr *RPCError
		if errors.As(err, &rpcErr) && rpcErr.Code == CodeAuthenticationError {
			return fmt.Errorf("INWX login failed, check the username and password: %w", err)
		}
		return fmt.Errorf("INWX login failed: %w", err)
	}
	if res.TwoFactorEnabled() {
		if creds.SharedSecret == "" {
			c.logout()
			return llx.Unauthenticated(fmt.Errorf("INWX account uses two-factor authentication (%s): use --shared-secret (or INWX_SHARED_SECRET) with the shared secret of the authenticator app", string(res.TFA)))
		}
		tan, err := TOTP(creds.SharedSecret, c.now())
		if err != nil {
			c.logout()
			return llx.Unauthenticated(fmt.Errorf("INWX shared secret is not usable: %w", err))
		}
		if err := c.call(ctx, "account.unlock", map[string]any{"tan": tan}, nil); err != nil {
			c.logout()
			return fmt.Errorf("INWX two-factor unlock failed, check the shared secret and the clock of this machine: %w", err)
		}
	}
	c.login = &res
	return nil
}

func (c *InwxConnection) Name() string {
	return "inwx"
}

func (c *InwxConnection) Asset() *inventory.Asset {
	return c.asset
}

// Login is the result of account.login for this session.
func (c *InwxConnection) Login() *LoginResult {
	return c.login
}

// AccountID is the stable identity of the account asset: the INWX account id
// that account.login returns.
func (c *InwxConnection) AccountID() string {
	if c.login == nil {
		return ""
	}
	return strconv.FormatInt(int64(c.login.AccountID), 10)
}

// IsOTE reports whether the connection talks to the test environment.
func (c *InwxConnection) IsOTE() bool {
	return c.baseURL == OTEBaseURL
}

// Close ends the API session. The plugin service calls it when the
// connection is disconnected.
func (c *InwxConnection) Close() {
	c.logout()
}

func (c *InwxConnection) logout() {
	ctx, cancel := context.WithTimeout(context.Background(), logoutTimeout)
	defer cancel()
	if err := c.call(ctx, "account.logout", nil, nil); err != nil {
		log.Debug().Err(err).Msg("inwx> logout failed")
	}
}

type rpcRequest struct {
	Method string         `json:"method"`
	Params map[string]any `json:"params,omitempty"`
}

type rpcResponse struct {
	Code       int             `json:"code"`
	Msg        string          `json:"msg"`
	ReasonCode string          `json:"reasonCode"`
	Reason     string          `json:"reason"`
	ResData    json.RawMessage `json:"resData"`
}

// Call runs a DomRobot method and decodes resData into out. Every failure is
// classified by ClassifyError, so callers return it as is.
func (c *InwxConnection) Call(ctx context.Context, method string, params map[string]any, out any) error {
	return ClassifyError(c.call(ctx, method, params, out))
}

func (c *InwxConnection) call(ctx context.Context, method string, params map[string]any, out any) error {
	body, err := json.Marshal(rpcRequest{Method: method, Params: params})
	if err != nil {
		return err
	}

	var serverErrorRetries int
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")

		resp, err := c.client.Do(req)
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		// Drain what an oversized answer left, so the connection can be reused.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		resp.Body.Close()
		if err != nil {
			return err
		}
		if len(raw) > maxResponseBytes {
			return llx.MalformedData(fmt.Errorf("inwx %s response exceeds %d bytes", method, maxResponseBytes))
		}

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			switch resp.StatusCode {
			case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
				if serverErrorRetries < maxServerErrorRetries {
					c.sleep(serverErrorBackoff << serverErrorRetries)
					serverErrorRetries++
					continue
				}
			}
			return &HTTPError{Status: resp.StatusCode, Method: method}
		}

		var rr rpcResponse
		if err := json.Unmarshal(raw, &rr); err != nil {
			return llx.MalformedData(fmt.Errorf("inwx %s response does not parse: %w", method, err))
		}
		if !isSuccess(rr.Code) {
			return &RPCError{Method: method, Code: rr.Code, Msg: rr.Msg, ReasonCode: rr.ReasonCode, Reason: rr.Reason}
		}
		if out == nil || len(rr.ResData) == 0 || string(rr.ResData) == "null" {
			return nil
		}
		if err := json.Unmarshal(rr.ResData, out); err != nil {
			return llx.MalformedData(fmt.Errorf("inwx %s response does not parse: %w", method, err))
		}
		return nil
	}
}

// isSuccess reports whether a DomRobot result code is a success: the 1xxx
// codes (1000 completed, 1001 action pending, 1500 ending session). The 2xxx
// codes are errors.
func isSuccess(code int) bool {
	return code >= 1000 && code < 2000
}
