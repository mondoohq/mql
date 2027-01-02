// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// DefaultAPIEndpoint is the root of the env0 REST API.
const DefaultAPIEndpoint = "https://api.env0.com"

// Option keys stored on the inventory connection config.
const (
	OptionOrganizationID = "organization-id"
	OptionAPIEndpoint    = "api-endpoint"
)

// Environment variables read when no flag is given. They are the same ones the
// env0 Terraform provider reads, so a pipeline that already deploys with it
// can scan without new configuration.
const (
	EnvAPIKey         = "ENV0_API_KEY"
	EnvAPISecret      = "ENV0_API_SECRET"
	EnvOrganizationID = "ENV0_ORGANIZATION_ID"
	EnvAPIEndpoint    = "ENV0_API_ENDPOINT"
)

type Env0Connection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	baseURL   string
	apiKey    string
	apiSecret string
	client    *http.Client

	orgMu sync.Mutex
	orgID string

	// retryBase and retryBudget tune the retry backoff; zero means the
	// defaults. Tests shorten them.
	retryBase   time.Duration
	retryBudget time.Duration

	// memo holds the decoded organization lists the resources share, and
	// values derived from them such as an index by ID, so each is read and
	// built once per connection.
	memoMu sync.Mutex
	memo   map[string]*memoEntry
}

type memoEntry struct {
	once sync.Once
	val  any
	err  error
}

// Memo returns the value build computes for key, computing it once per
// connection. A failed build is not kept: the next caller tries again.
func (c *Env0Connection) Memo(key string, build func() (any, error)) (any, error) {
	c.memoMu.Lock()
	if c.memo == nil {
		c.memo = map[string]*memoEntry{}
	}
	entry, ok := c.memo[key]
	if !ok {
		entry = &memoEntry{}
		c.memo[key] = entry
	}
	c.memoMu.Unlock()

	entry.once.Do(func() {
		entry.val, entry.err = build()
	})
	if entry.err != nil {
		c.memoMu.Lock()
		if c.memo[key] == entry {
			delete(c.memo, key)
		}
		c.memoMu.Unlock()
	}
	return entry.val, entry.err
}

func NewEnv0Connection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*Env0Connection, error) {
	conn := &Env0Connection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		baseURL:    DefaultAPIEndpoint,
		client:     &http.Client{Timeout: 60 * time.Second},
	}

	if conf != nil && conf.Options != nil {
		conn.orgID = conf.Options[OptionOrganizationID]
		if ep := conf.Options[OptionAPIEndpoint]; ep != "" {
			conn.baseURL = ep
		}
	}
	if conn.orgID == "" {
		conn.orgID = os.Getenv(EnvOrganizationID)
	}
	if ep := os.Getenv(EnvAPIEndpoint); ep != "" && (conf == nil || conf.Options == nil || conf.Options[OptionAPIEndpoint] == "") {
		conn.baseURL = ep
	}
	conn.baseURL = strings.TrimRight(conn.baseURL, "/")

	conn.apiKey, conn.apiSecret = credentials(conf)
	if conn.apiKey == "" {
		conn.apiKey = os.Getenv(EnvAPIKey)
	}
	if conn.apiSecret == "" {
		conn.apiSecret = os.Getenv(EnvAPISecret)
	}
	if conn.apiKey == "" || conn.apiSecret == "" {
		return nil, errors.New("an env0 API key and secret are required (set ENV0_API_KEY and ENV0_API_SECRET, or use --api-key and --api-secret)")
	}

	return conn, nil
}

// credentials returns the API key ID and secret from the last password
// credential on the config: the user is the key ID, the secret its secret.
func credentials(conf *inventory.Config) (string, string) {
	key, secret := "", ""
	for _, cred := range conf.GetCredentials() {
		if cred.GetType() != vault.CredentialType_password || len(cred.GetSecret()) == 0 {
			continue
		}
		key = cred.GetUser()
		secret = string(cred.GetSecret())
	}
	return key, secret
}

func (c *Env0Connection) Name() string {
	return "env0"
}

func (c *Env0Connection) Asset() *inventory.Asset {
	return c.asset
}

// organization is the subset of an organization record the connection needs
// to pick the organization to scan.
type organization struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	IPBlocked bool   `json:"ipBlocked"`
}

// OrganizationID returns the organization the scan covers. An API key that
// belongs to exactly one organization needs no configuration; a personal API
// key of a user in several organizations needs --organization-id.
func (c *Env0Connection) OrganizationID(ctx context.Context) (string, error) {
	c.orgMu.Lock()
	defer c.orgMu.Unlock()
	if c.orgID != "" {
		return c.orgID, nil
	}

	orgs, err := c.organizations(ctx)
	if err != nil {
		return "", err
	}
	id, err := pickOrganization(orgs)
	if err != nil {
		return "", err
	}
	c.orgID = id
	return id, nil
}

// organizations reads the organizations the API key belongs to, once per
// connection. A failure is classified, since Connect returns it as is.
func (c *Env0Connection) organizations(ctx context.Context) ([]organization, error) {
	v, err := c.Memo("connection/organizations", func() (any, error) {
		var orgs []organization
		err := c.Get(ctx, "/organizations", nil, &orgs)
		return orgs, Classify(err)
	})
	if err != nil {
		return nil, err
	}
	return v.([]organization), nil
}

func pickOrganization(orgs []organization) (string, error) {
	switch len(orgs) {
	case 0:
		return "", errors.New("the env0 API key does not belong to any organization")
	case 1:
		if orgs[0].IPBlocked {
			return "", llx.Forbidden(fmt.Errorf("env0 organization %q blocks requests from this IP address", orgs[0].Name))
		}
		return orgs[0].ID, nil
	}
	names := make([]string, 0, len(orgs))
	for _, o := range orgs {
		names = append(names, fmt.Sprintf("%s (%s)", o.Name, o.ID))
	}
	return "", fmt.Errorf("the env0 API key can access %d organizations, select one with --organization-id or ENV0_ORGANIZATION_ID: %s",
		len(orgs), strings.Join(names, ", "))
}

// OrganizationName returns the name of the organization with the given ID, or
// the empty string when it cannot be read.
func (c *Env0Connection) OrganizationName(ctx context.Context, orgID string) string {
	orgs, err := c.organizations(ctx)
	if err != nil {
		return ""
	}
	for _, o := range orgs {
		if o.ID == orgID {
			return o.Name
		}
	}
	return ""
}
