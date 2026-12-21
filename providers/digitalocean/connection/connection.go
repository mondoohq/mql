// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	awsv2 "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"golang.org/x/oauth2"
)

// FunctionsAccessKeysEnv holds the Functions namespace access keys, as
// <key-id>:<secret>, comma-separated.
const FunctionsAccessKeysEnv = "DIGITALOCEAN_FUNCTIONS_ACCESS_KEYS"

type DigitaloceanConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset
	// Filters narrows which objects the listers return, and therefore which
	// objects discovery turns into assets.
	Filters         DiscoveryFilters
	client          *godo.Client
	spacesKey       string
	spacesSecret    string
	spacesRegion    string // optional — when set, restricts bucket listing to one region
	spacesClients   map[string]*s3.Client
	spacesClientsMu sync.Mutex

	// functionsAccessKeys maps a Functions namespace access key ID to its
	// secret, from DIGITALOCEAN_FUNCTIONS_ACCESS_KEYS.
	functionsAccessKeys map[string]string

	accountUUID     string
	accountName     string
	accountUUIDOnce sync.Once

	databaseOptions     DatabaseOptions
	databaseOptionsErr  error
	databaseOptionsOnce sync.Once

	projectScope     *ProjectScope
	projectScopeErr  error
	projectScopeOnce sync.Once
}

// AccountUUID returns the owning account's UUID, fetching it once and
// caching the result. It anchors both the account platform id and the
// discovered child platform ids, so detect() and Discover() share a
// single Account.Get round-trip. Returns "" when the token can't read
// the account.
func (c *DigitaloceanConnection) AccountUUID() string {
	c.loadAccount()
	return c.accountUUID
}

// AccountName names the account asset, from the same Account.Get round-trip
// as AccountUUID. Returns "" when the token can't read the account.
func (c *DigitaloceanConnection) AccountName() string {
	c.loadAccount()
	return c.accountName
}

func (c *DigitaloceanConnection) loadAccount() {
	c.accountUUIDOnce.Do(func() {
		acct, _, err := c.client.Account.Get(context.Background())
		if err == nil && acct != nil {
			c.accountUUID = acct.UUID
			c.accountName = accountName(acct)
		}
	})
}

// accountName is the name of the team the token belongs to, which is what
// the DigitalOcean control panel shows as the account context, followed by
// the start of the team UUID. Every personal account's team is called
// "My Team", so the name alone tells no two accounts apart. It falls back to
// the account UUID. The account's own name and email are a person's details,
// so they are not used.
func accountName(acct *godo.Account) string {
	if acct.Team == nil || acct.Team.Name == "" {
		return acct.UUID
	}
	if acct.Team.UUID == "" {
		return acct.Team.Name
	}
	short := acct.Team.UUID
	if len(short) > 8 {
		short = short[:8]
	}
	return acct.Team.Name + " (" + short + ")"
}

func NewDigitaloceanConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*DigitaloceanConnection, error) {
	conn := &DigitaloceanConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}

	token := ""
	for _, cred := range conf.Credentials {
		if cred.Type == vault.CredentialType_password {
			token = string(cred.Secret)
		}
	}
	token, err := ResolveToken(token, conf.Options[OptionContext])
	if err != nil {
		return nil, err
	}
	if token == "" {
		return nil, errors.New("a valid DigitalOcean token is required (use --token, set DIGITALOCEAN_TOKEN, or log in with `doctl auth init`)")
	}

	tokenSource := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token})
	oauthClient := oauth2.NewClient(context.Background(), tokenSource)
	conn.client = godo.NewClient(oauthClient)

	conn.Filters = DiscoveryFiltersFromOpts(conf.Options)

	conn.spacesKey = os.Getenv("DIGITALOCEAN_SPACES_KEY")
	conn.spacesSecret = os.Getenv("DIGITALOCEAN_SPACES_SECRET")
	conn.spacesRegion = os.Getenv("DIGITALOCEAN_SPACES_REGION")
	conn.spacesClients = map[string]*s3.Client{}
	conn.functionsAccessKeys = ParseFunctionsAccessKeys(os.Getenv(FunctionsAccessKeysEnv))

	return conn, nil
}

// SpacesCredentials reports whether the optional Spaces access key /
// secret were provided through environment variables. Resources that
// need S3-compatible API access (e.g., bucket auditing) should bail
// out early with an empty list when this returns false.
func (c *DigitaloceanConnection) SpacesCredentials() (key, secret string, ok bool) {
	if c.spacesKey == "" || c.spacesSecret == "" {
		return "", "", false
	}
	return c.spacesKey, c.spacesSecret, true
}

// ParseFunctionsAccessKeys reads a comma-separated list of Functions
// namespace access keys, each written as `<key-id>:<secret>` the way
// `doctl serverless connect --access-key` takes them. The secret is split
// off at the first colon. Malformed entries are skipped. With no usable
// entry it returns nil: no keys are configured.
func ParseFunctionsAccessKeys(v string) map[string]string {
	keys := map[string]string{}
	for _, entry := range strings.Split(v, ",") {
		id, secret, ok := strings.Cut(strings.TrimSpace(entry), ":")
		id, secret = strings.TrimSpace(id), strings.TrimSpace(secret)
		if !ok || id == "" || secret == "" {
			continue
		}
		keys[id] = secret
	}
	if len(keys) == 0 {
		return nil
	}
	return keys
}

// FunctionsAccessKeys returns the configured Functions namespace access
// keys, by key ID. DigitalOcean shows a key's secret only when the key is
// created, so the provider cannot read it from the API.
func (c *DigitaloceanConnection) FunctionsAccessKeys() map[string]string {
	return c.functionsAccessKeys
}

// SpacesRegion returns the region the user pinned auditing to via
// DIGITALOCEAN_SPACES_REGION, or "" when the caller should iterate
// the known Spaces regions.
func (c *DigitaloceanConnection) SpacesRegion() string {
	return c.spacesRegion
}

// SpacesClient returns (and caches) an S3 client pointed at the
// requested Spaces region. Returns an error when no Spaces
// credentials were supplied.
func (c *DigitaloceanConnection) SpacesClient(region string) (*s3.Client, error) {
	key, secret, ok := c.SpacesCredentials()
	if !ok {
		return nil, errors.New("DIGITALOCEAN_SPACES_KEY and DIGITALOCEAN_SPACES_SECRET must be set to audit Spaces buckets")
	}
	if region == "" {
		return nil, errors.New("region is required to build a Spaces S3 client")
	}

	c.spacesClientsMu.Lock()
	defer c.spacesClientsMu.Unlock()
	if client, ok := c.spacesClients[region]; ok {
		return client, nil
	}

	endpoint := fmt.Sprintf("https://%s.digitaloceanspaces.com", region)
	client := s3.New(s3.Options{
		Region:       region,
		BaseEndpoint: awsv2.String(endpoint),
		Credentials:  credentials.NewStaticCredentialsProvider(key, secret, ""),
		UsePathStyle: false,
	})
	c.spacesClients[region] = client
	return client, nil
}

func (c *DigitaloceanConnection) Name() string {
	return "digitalocean"
}

func (c *DigitaloceanConnection) Asset() *inventory.Asset {
	return c.asset
}

func (c *DigitaloceanConnection) Client() *godo.Client {
	return c.client
}
