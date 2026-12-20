// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
)

// Flag options. The secret-bearing flags are stored as password credentials
// whose user names the secret (see the *Cred constants), never as options.
const (
	OPTION_CONNECT_HOST  = "connect-host"
	OPTION_CONNECT_TOKEN = "connect-token"
	OPTION_CLIENT_ID     = "client-id"
	OPTION_CLIENT_SECRET = "client-secret"
	OPTION_ACCOUNT       = "account"
	OPTION_API_URL       = "api-url"
	OPTION_SCIM_URL      = "scim-url"
	OPTION_SCIM_TOKEN    = "scim-token"
	OPTION_EVENTS_DAYS   = "events-days"
)

// Password credential users that select which secret a credential carries.
const (
	ConnectTokenCred = "connect-token"
	ClientSecretCred = "client-secret"
	ScimTokenCred    = "scim-token"
)

// Environment variables. OP_CONNECT_HOST and OP_CONNECT_TOKEN are the names
// the 1Password Connect SDKs and the 1Password Terraform provider read.
const (
	ENV_CONNECT_HOST  = "OP_CONNECT_HOST"
	ENV_CONNECT_TOKEN = "OP_CONNECT_TOKEN"
	ENV_CLIENT_ID     = "OP_CLIENT_ID"
	ENV_CLIENT_SECRET = "OP_CLIENT_SECRET"
	ENV_ACCOUNT       = "OP_ACCOUNT_ID"
	ENV_API_URL       = "OP_API_URL"
	ENV_SCIM_URL      = "OP_SCIM_URL"
	ENV_SCIM_TOKEN    = "OP_SCIM_TOKEN"
)

const (
	// DefaultAPIURL is the 1Password.com (United States) server for the
	// Users API and the Events API. Accounts on 1Password.ca, 1Password.eu or
	// ent.1password.com use https://api.1password.ca, https://api.1password.eu
	// or https://api.ent.1password.com.
	DefaultAPIURL = "https://api.1password.com"

	// DefaultEventsDays is the default lookback window for audit events.
	DefaultEventsDays = 30
	// MaxEventsDays is the Events API retention: audit events go back 120 days.
	MaxEventsDays = 120

	// httpTimeout bounds one request, including reading its body.
	httpTimeout = 60 * time.Second
)

type OnepasswordConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	connect *APIClient // Connect server, nil when not configured
	api     *APIClient // Users API and Events API (OAuth), nil when not configured
	scim    *APIClient // SCIM bridge or hosted provisioning, nil when not configured

	accountID  string
	eventsDays int
	now        func() time.Time

	vaults lazy[vaultSet]

	itemsMu sync.Mutex
	items   map[string][]Item // keyed by vault ID

	itemIndex lazy[map[string]*Item]

	users     lazy[[]User]
	userIndex lazy[*UserIndex]

	scimUsers lazy[[]ScimUser]
	scimIndex lazy[*ScimUserIndex]

	groups       lazy[[]ScimGroup]
	groupsByUser lazy[map[string][]ScimGroup]

	windowOnce  sync.Once
	windowStart time.Time
	windowEnd   time.Time

	events lazy[*EventLog]
}

// Options carries everything NewOnepasswordConnection reads, resolved from
// flags, credentials and environment variables.
type Options struct {
	ConnectHost  string
	ConnectToken string
	ClientID     string
	ClientSecret string
	AccountID    string
	APIURL       string
	ScimURL      string
	ScimToken    string
	EventsDays   int
}

// OptionsFromConfig resolves the connection options. Flags win over
// environment variables.
func OptionsFromConfig(conf *inventory.Config) Options {
	o := Options{
		ConnectHost:  firstNonEmpty(conf.Options[OPTION_CONNECT_HOST], os.Getenv(ENV_CONNECT_HOST)),
		ConnectToken: firstNonEmpty(conf.PasswordSecret(ConnectTokenCred), os.Getenv(ENV_CONNECT_TOKEN)),
		ClientID:     firstNonEmpty(conf.Options[OPTION_CLIENT_ID], os.Getenv(ENV_CLIENT_ID)),
		ClientSecret: firstNonEmpty(conf.PasswordSecret(ClientSecretCred), os.Getenv(ENV_CLIENT_SECRET)),
		AccountID:    firstNonEmpty(conf.Options[OPTION_ACCOUNT], os.Getenv(ENV_ACCOUNT)),
		APIURL:       firstNonEmpty(conf.Options[OPTION_API_URL], os.Getenv(ENV_API_URL), DefaultAPIURL),
		ScimURL:      firstNonEmpty(conf.Options[OPTION_SCIM_URL], os.Getenv(ENV_SCIM_URL)),
		ScimToken:    firstNonEmpty(conf.PasswordSecret(ScimTokenCred), os.Getenv(ENV_SCIM_TOKEN)),
		EventsDays:   DefaultEventsDays,
	}
	if v, err := strconv.Atoi(conf.Options[OPTION_EVENTS_DAYS]); err == nil {
		o.EventsDays = v
	}
	return o
}

// ClampEventsDays keeps the events window between one day and the Events API
// retention.
func ClampEventsDays(days int) int {
	if days < 1 {
		return 1
	}
	if days > MaxEventsDays {
		return MaxEventsDays
	}
	return days
}

func NewOnepasswordConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*OnepasswordConnection, error) {
	return newConnection(id, asset, conf, OptionsFromConfig(conf), &http.Client{Timeout: httpTimeout})
}

func newConnection(id uint32, asset *inventory.Asset, conf *inventory.Config, o Options, base *http.Client) (*OnepasswordConnection, error) {
	conn := &OnepasswordConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		accountID:  o.AccountID,
		eventsDays: ClampEventsDays(o.EventsDays),
		now:        time.Now,
		items:      map[string][]Item{},
	}

	if (o.ConnectHost == "") != (o.ConnectToken == "") {
		return nil, errors.New("1Password Connect needs both a host and a token (--connect-host and --connect-token, or OP_CONNECT_HOST and OP_CONNECT_TOKEN)")
	}
	if o.ConnectHost != "" {
		conn.connect = NewAPIClient("connect", o.ConnectHost, staticTokenClient(base, o.ConnectToken))
	}

	if (o.ClientID == "") != (o.ClientSecret == "") {
		return nil, errors.New("the 1Password Users and Events APIs need both an OAuth client ID and secret (--client-id and --client-secret, or OP_CLIENT_ID and OP_CLIENT_SECRET)")
	}
	if o.ClientID != "" {
		apiURL := strings.TrimSuffix(o.APIURL, "/")
		cc := &clientcredentials.Config{
			ClientID:     o.ClientID,
			ClientSecret: o.ClientSecret,
			TokenURL:     apiURL + "/v1/oauth/token",
			AuthStyle:    oauth2.AuthStyleInHeader,
		}
		ctx := context.WithValue(context.Background(), oauth2.HTTPClient, base)
		conn.api = NewAPIClient("api", apiURL, cc.Client(ctx))
	}

	if (o.ScimURL == "") != (o.ScimToken == "") {
		return nil, errors.New("1Password provisioning needs both a SCIM URL and a bearer token (--scim-url and --scim-token, or OP_SCIM_URL and OP_SCIM_TOKEN)")
	}
	if o.ScimURL != "" {
		conn.scim = NewAPIClient("scim", o.ScimURL, staticTokenClient(base, o.ScimToken))
	}

	if conn.connect == nil && conn.api == nil && conn.scim == nil {
		return nil, errors.New("no 1Password credentials given: configure at least one of 1Password Connect " +
			"(--connect-host, --connect-token), an OAuth application for the Users and Events APIs " +
			"(--client-id, --client-secret) or provisioning (--scim-url, --scim-token)")
	}
	return conn, nil
}

func (c *OnepasswordConnection) Name() string {
	return "onepassword"
}

func (c *OnepasswordConnection) Asset() *inventory.Asset {
	return c.asset
}

// AccountID returns the configured 1Password account ID, or "".
func (c *OnepasswordConnection) AccountID() string {
	return c.accountID
}

// EventsDays returns the audit event lookback window in days.
func (c *OnepasswordConnection) EventsDays() int {
	return c.eventsDays
}

// Identity returns a stable identifier for the scanned account: the account
// ID when given, otherwise the provisioning or Connect endpoint.
func (c *OnepasswordConnection) Identity() string {
	switch {
	case c.accountID != "":
		return c.accountID
	case c.scim != nil:
		return endpointIdentity(c.scim.baseURL)
	case c.connect != nil:
		return endpointIdentity(c.connect.baseURL)
	}
	return ""
}

func endpointIdentity(u string) string {
	u = strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	return strings.TrimSuffix(u, "/")
}

// staticTokenClient returns an HTTP client that sends a fixed bearer token.
func staticTokenClient(base *http.Client, token string) *http.Client {
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, base)
	return oauth2.NewClient(ctx, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token, TokenType: "Bearer"}))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// lazy holds a value read once per scan. A failure is kept only when asking
// again cannot change the answer (a refusal, a missing configuration, a
// malformed answer); a transient failure such as a rate limit, a gateway
// error or a timeout is not kept, so the next caller asks again.
type lazy[T any] struct {
	mu   sync.Mutex
	done bool
	val  T
	err  error
}

func (l *lazy[T]) get(fn func() (T, error)) (T, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.done {
		return l.val, l.err
	}
	v, err := fn()
	if err != nil && !isPermanent(err) {
		var zero T
		return zero, err
	}
	l.val, l.err, l.done = v, err, true
	return v, err
}

// isPermanent reports whether asking again would get the same error.
func isPermanent(err error) bool {
	var notConfigured *ErrNotConfigured
	if errors.As(err, &notConfigured) {
		return true
	}
	for _, kind := range []error{llx.ErrUnauthenticated, llx.ErrForbidden, llx.ErrNotFound, llx.ErrNotApplicable, llx.ErrGone, llx.ErrMalformedData} {
		if errors.Is(err, kind) {
			return true
		}
	}
	return false
}
