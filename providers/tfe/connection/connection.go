// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/go-tfe"
	svchost "github.com/hashicorp/terraform-svchost"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// DefaultHostname is the HCP Terraform API host. Terraform Enterprise
// installations pass their own hostname.
const DefaultHostname = "app.terraform.io"

// Connection options carried on the inventory config.
const (
	OptionHostname     = "hostname"
	OptionOrganization = "organization"
)

type TfeConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	client       *tfe.Client
	hostname     string
	organization string

	memoLock sync.Mutex
	memo     map[string]*memoEntry
}

type memoEntry struct {
	once  sync.Mutex
	done  bool
	value any
}

// Environment variables, named as the hashicorp/tfe Terraform provider names
// them.
const (
	EnvToken        = "TFE_TOKEN"
	EnvHostname     = "TFE_HOSTNAME"
	EnvOrganization = "TFE_ORGANIZATION"
)

func NewTfeConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*TfeConnection, error) {
	hostname := conf.Options[OptionHostname]
	if hostname == "" {
		hostname = os.Getenv(EnvHostname)
	}
	if hostname == "" {
		hostname = DefaultHostname
	}

	address, err := url.Parse(Address(hostname))
	if err != nil || address.Host == "" {
		return nil, fmt.Errorf("invalid hostname %q", hostname)
	}

	token, source := resolveToken(apiToken(conf), address, os.Environ())
	if token == "" {
		return nil, errors.New("an HCP Terraform API token is required (use --token, or set TFE_TOKEN or the Terraform CLI's TF_TOKEN_<hostname>)")
	}
	log.Debug().Str("source", source).Msg("tfe> using API token")

	organization := conf.Options[OptionOrganization]
	if organization == "" {
		organization = os.Getenv(EnvOrganization)
	}

	client, err := NewClient(address.String(), token, nil)
	if err != nil {
		return nil, err
	}

	return &TfeConnection{
		Connection:   plugin.NewConnection(id, asset),
		Conf:         conf,
		asset:        asset,
		client:       client,
		hostname:     Hostname(hostname),
		organization: organization,
		memo:         map[string]*memoEntry{},
	}, nil
}

// resolveToken picks the API token: the --token flag, then TFE_TOKEN, then the
// Terraform CLI's TF_TOKEN_<hostname> variable for the instance. It returns
// the token and the name of its source. Like the Terraform CLI, it uses a
// TF_TOKEN_ variable only for an https address, so the token is never sent in
// cleartext.
func resolveToken(flagToken string, address *url.URL, environ []string) (string, string) {
	if flagToken != "" {
		return flagToken, "--token"
	}
	useCLIToken := address.Scheme == "https"
	if !useCLIToken {
		log.Debug().Str("scheme", address.Scheme).Msg("tfe> not using TF_TOKEN_ variables for a non-https address")
	}
	var cliName, cliToken string
	for _, kv := range environ {
		name, value, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if name == EnvToken && value != "" {
			return value, EnvToken
		}
		if useCLIToken && cliName == "" && value != "" && terraformTokenEnvMatches(name, address.Host) {
			cliName, cliToken = name, value
		}
	}
	return cliToken, cliName
}

const terraformTokenEnvPrefix = "TF_TOKEN_"

// terraformTokenEnvMatches reports whether the environment variable name is a
// Terraform CLI token variable for the hostname. It decodes the name the way
// Terraform does (internal/command/cliconfig/credentials.go): a double
// underscore is a hyphen, a single underscore is a dot, and the host may be
// given as UTF-8 or as Punycode. Both sides are compared in Terraform's
// normalized form, so app.terraform.io matches TF_TOKEN_app_terraform_io.
func terraformTokenEnvMatches(name, host string) bool {
	rawHost, ok := strings.CutPrefix(name, terraformTokenEnvPrefix)
	if !ok || rawHost == "" {
		return false
	}
	rawHost = strings.ReplaceAll(rawHost, "__", "-")
	rawHost = strings.ReplaceAll(rawHost, "_", ".")
	envHost, err := svchost.ForComparison(svchost.ForDisplay(rawHost))
	if err != nil {
		return false
	}
	wantHost, err := svchost.ForComparison(svchost.ForDisplay(host))
	if err != nil {
		return false
	}
	return envHost == wantHost
}

// NewClient builds a go-tfe client for the given API address. The client pings
// the API once to read its version headers, so a wrong hostname or a refused
// token fails the connection instead of every field.
//
// go-tfe retries a 429 on its own, waiting for the X-RateLimit-Reset the API
// sends. RetryServerErrors adds the same bounded retry (go-tfe stops after 30
// attempts, under a second apart) for 5xx answers and transport errors. Every
// call this provider makes is a read, so a retry never repeats a change.
func NewClient(address, token string, httpClient *http.Client) (*tfe.Client, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 60 * time.Second}
	}
	// The transport is wrapped on a copy, so a caller's client stays as it was.
	wrapped := *httpClient
	base := wrapped.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	wrapped.Transport = &rateLimitResetTransport{base: base}
	return tfe.NewClient(&tfe.Config{
		Address:           address,
		Token:             token,
		HTTPClient:        &wrapped,
		RetryServerErrors: true,
	})
}

// maxRateLimitReset caps the wait that one 429 answer can ask for. go-tfe
// retries a 429 up to 30 times, so this bounds the wait for one request to
// about a minute.
const maxRateLimitReset = 2 * time.Second

const headerRateLimitReset = "X-RateLimit-Reset"

// rateLimitResetTransport keeps go-tfe's rate-limit backoff bounded and safe.
// go-tfe waits for the number of seconds in X-RateLimit-Reset before it
// retries a 429, and exits the process when the header does not parse. This
// transport drops a header that is not a non-negative number and caps the
// rest at maxRateLimitReset.
type rateLimitResetTransport struct {
	base http.RoundTripper
}

func (t *rateLimitResetTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.base.RoundTrip(req)
	if resp != nil {
		sanitizeRateLimitReset(resp.Header)
	}
	return resp, err
}

func sanitizeRateLimitReset(h http.Header) {
	v := h.Get(headerRateLimitReset)
	if v == "" {
		return
	}
	reset, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
	if err != nil || reset < 0 || math.IsNaN(reset) {
		h.Del(headerRateLimitReset)
		return
	}
	if reset > maxRateLimitReset.Seconds() {
		h.Set(headerRateLimitReset, strconv.FormatFloat(maxRateLimitReset.Seconds(), 'f', -1, 64))
	}
}

// NewTestConnection returns a connection around an existing client. Tests use
// it to point the resources at an httptest server.
func NewTestConnection(client *tfe.Client, hostname, organization string, asset *inventory.Asset) *TfeConnection {
	if asset == nil || len(asset.Connections) == 0 {
		asset = &inventory.Asset{Connections: []*inventory.Config{{Options: map[string]string{}}}}
	}
	conf := asset.Connections[0]
	return &TfeConnection{
		Connection:   plugin.NewConnection(0, asset),
		Conf:         conf,
		asset:        asset,
		client:       client,
		hostname:     hostname,
		organization: organization,
		memo:         map[string]*memoEntry{},
	}
}

// Address turns a hostname flag into the API address. A bare hostname, which is
// what the Terraform provider's `hostname` setting takes, means HTTPS; a value
// that already carries a scheme is used as given.
func Address(hostname string) string {
	hostname = strings.TrimRight(strings.TrimSpace(hostname), "/")
	if strings.HasPrefix(hostname, "https://") || strings.HasPrefix(hostname, "http://") {
		return hostname
	}
	return "https://" + hostname
}

// Hostname returns the host part of a hostname flag, without scheme or
// trailing slash.
func Hostname(hostname string) string {
	hostname = strings.TrimRight(strings.TrimSpace(hostname), "/")
	hostname = strings.TrimPrefix(hostname, "https://")
	return strings.TrimPrefix(hostname, "http://")
}

// apiToken returns the last password credential on the config. The token value
// itself never leaves the connection.
func apiToken(conf *inventory.Config) string {
	token := ""
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() != vault.CredentialType_password || len(cred.GetSecret()) == 0 {
			continue
		}
		token = string(cred.GetSecret())
	}
	return token
}

func (c *TfeConnection) Name() string {
	return "tfe"
}

func (c *TfeConnection) Asset() *inventory.Asset {
	return c.asset
}

// Client returns the API client.
func (c *TfeConnection) Client() *tfe.Client {
	return c.client
}

// Hostname returns the instance hostname, for example app.terraform.io.
func (c *TfeConnection) Hostname() string {
	return c.hostname
}

// Organization returns the organization this connection is scoped to, or the
// empty string for an unscoped connection that discovers organizations.
func (c *TfeConnection) Organization() string {
	return c.organization
}

// Memo runs fn once per key for the lifetime of the connection and returns its
// value on every later call. Organization-wide lists go through it, so a
// reference resolved from many children (a workspace's project, a team access
// entry's team) costs one list call instead of one call per child. A failed
// call is not remembered: the next caller tries again.
func (c *TfeConnection) Memo(key string, fn func() (any, error)) (any, error) {
	c.memoLock.Lock()
	entry, ok := c.memo[key]
	if !ok {
		entry = &memoEntry{}
		c.memo[key] = entry
	}
	c.memoLock.Unlock()

	entry.once.Lock()
	defer entry.once.Unlock()
	if entry.done {
		return entry.value, nil
	}
	value, err := fn()
	if err != nil {
		return nil, err
	}
	entry.value = value
	entry.done = true
	return value, nil
}
