// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// DefaultRegion is the region used for global services (CAM) and for
	// enumerating regions when the caller does not pin one.
	DefaultRegion = "ap-guangzhou"

	OptionSecretID = "secret-id"
	OptionRegion   = "region"
	OptionRegions  = "regions"

	// optionEndpoint points every client at a single API host. It exists for
	// private endpoints and for tests; it is not exposed as a CLI flag.
	optionEndpoint = "endpoint"
	// optionInsecureHTTP makes the clients speak plain HTTP to the endpoint
	// override. Tests use it with an httptest server.
	optionInsecureHTTP = "insecure-http"

	EnvSecretID      = "TENCENTCLOUD_SECRET_ID"
	EnvSecretKey     = "TENCENTCLOUD_SECRET_KEY"
	EnvSecurityToken = "TENCENTCLOUD_SECURITY_TOKEN"
	EnvRegion        = "TENCENTCLOUD_REGION"
)

// TencentcloudConnection holds the resolved credential and the per-service,
// per-region API clients built from it. Clients are cached so repeated field
// access across a scan reuses one client per service and region.
type TencentcloudConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	cred common.CredentialIface

	// region is the default region for global services. regionFilter, when
	// non-empty, restricts the regions that regional listers fan out to.
	region       string
	regionFilter []string

	endpoint     string
	insecureHTTP bool

	identityLock sync.Mutex
	identity     *Identity

	regionsLock sync.Mutex
	regions     []string

	clientLock sync.Mutex
	clients    map[string]any

	// transport retries transient failures for every API client.
	transport http.RoundTripper
	// cosHTTPClient is shared by every COS client.
	cosHTTPClient *http.Client
}

// NewTencentcloudConnection resolves credentials from the connection options
// and credential vault, falling back to the TENCENTCLOUD_* environment
// variables, then to the shared credentials file (~/.tencentcloud/credentials),
// and last to the TKE workload identity environment variables. The workload
// identity federation options replace all of these.
func NewTencentcloudConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*TencentcloudConnection, error) {
	opts := conf.Options
	if opts == nil {
		opts = map[string]string{}
	}

	conn := &TencentcloudConnection{
		Connection:   plugin.NewConnection(id, asset),
		Conf:         conf,
		asset:        asset,
		region:       firstNonEmpty(opts[OptionRegion], os.Getenv(EnvRegion), DefaultRegion),
		regionFilter: splitList(opts[OptionRegions]),
		endpoint:     opts[optionEndpoint],
		insecureHTTP: opts[optionInsecureHTTP] == "true",
		clients:      map[string]any{},
		transport:    newRetryTransport(),
	}

	var cred common.CredentialIface
	if oidcFlagsSet(opts) {
		// Workload identity federation: a static key given alongside is an
		// error, and the TENCENTCLOUD_* key in the environment is not read.
		if key, token := vaultSecrets(conf.Credentials, "", ""); opts[OptionSecretID] != "" || key != "" || token != "" {
			return nil, errors.New("tencentcloud: a SecretId, SecretKey or security token cannot be combined with --" +
				OptionOIDCProviderID + ", --" + OptionRoleArn + " or --" + OptionIdentityTokenFile)
		}
		cfg, _, err := oidcConfigFrom(opts)
		if err != nil {
			return nil, err
		}
		cred, err = newOIDCCredential(cfg, conn.region, conn.endpoint, conn.insecureHTTP, conn.transport)
		if err != nil {
			return nil, err
		}
	} else {
		secretID := firstNonEmpty(opts[OptionSecretID], os.Getenv(EnvSecretID))
		secretKey, token := vaultSecrets(conf.Credentials, os.Getenv(EnvSecretKey), os.Getenv(EnvSecurityToken))

		var err error
		cred, err = resolveCredential(secretID, secretKey, token)
		if errors.Is(err, errNoCredentials) {
			// Last, the TKE workload identity environment variables.
			cfg, ok, cfgErr := oidcConfigFrom(nil)
			switch {
			case cfgErr != nil:
				return nil, cfgErr
			case ok:
				cred, err = newOIDCCredential(cfg, conn.region, conn.endpoint, conn.insecureHTTP, conn.transport)
			}
		}
		if err != nil {
			return nil, err
		}
	}
	conn.cred = cred
	conn.cosHTTPClient = newCosHTTPClient(cred, conn.transport)
	return conn, nil
}

// vaultSecrets returns the SecretKey and security token, preferring the values
// carried in the credential vault: the SecretKey as a password credential and
// the security token as a bearer credential.
func vaultSecrets(creds []*vault.Credential, secretKey, token string) (string, string) {
	for _, c := range creds {
		if c == nil || len(c.Secret) == 0 {
			continue
		}
		switch c.Type {
		case vault.CredentialType_password:
			secretKey = string(c.Secret)
		case vault.CredentialType_bearer:
			token = string(c.Secret)
		}
	}
	return secretKey, token
}

// resolveCredential builds a credential from a static SecretId/SecretKey pair
// (with an optional security token for temporary credentials). Without a pair
// it falls back to the shared credentials file, and returns errNoCredentials
// when there is none.
func resolveCredential(secretID, secretKey, token string) (common.CredentialIface, error) {
	switch {
	case secretID != "" && secretKey != "" && token != "":
		return common.NewTokenCredential(secretID, secretKey, token), nil
	case secretID != "" && secretKey != "":
		return common.NewCredential(secretID, secretKey), nil
	case secretID != "" || secretKey != "":
		return nil, errors.New("tencentcloud: both a SecretId and a SecretKey are required")
	}
	cred, err := common.DefaultProfileProvider().GetCredential()
	if err != nil {
		return nil, errNoCredentials
	}
	return cred, nil
}

// errNoCredentials means neither a key pair nor a credentials file was found.
var errNoCredentials = errors.New("tencentcloud: no credentials found; pass --secret-id and --secret-key, set " +
	EnvSecretID + " and " + EnvSecretKey + ", or configure workload identity federation with --" +
	OptionOIDCProviderID + ", --" + OptionRoleArn + " and --" + OptionIdentityTokenFile)

func (c *TencentcloudConnection) Name() string {
	return "tencentcloud"
}

func (c *TencentcloudConnection) Asset() *inventory.Asset {
	return c.asset
}

// Region returns the default region, used for global services.
func (c *TencentcloudConnection) Region() string {
	return c.region
}

// RegionFilter returns the regions the caller restricted the scan to. Empty
// means every available region.
func (c *TencentcloudConnection) RegionFilter() []string {
	return c.regionFilter
}

// ClientProfile returns the SDK profile every service client is built with.
func (c *TencentcloudConnection) ClientProfile() *profile.ClientProfile {
	return newClientProfile(c.endpoint, c.insecureHTTP)
}

// Credential returns the resolved credential.
func (c *TencentcloudConnection) Credential() common.CredentialIface {
	return c.cred
}

func newClientProfile(endpoint string, insecureHTTP bool) *profile.ClientProfile {
	prof := profile.NewClientProfile()
	// English error messages, so logged refusals are readable everywhere.
	prof.Language = "en-US"
	// The SDK's region breaker silently reroutes failing calls to another
	// region's endpoint. A scan must report what the target region said.
	prof.DisableRegionBreaker = true
	prof.RateLimitExceededMaxRetries = 3
	prof.RateLimitExceededRetryDuration = profile.ExponentialBackoff
	// The retry transport repeats an attempt for up to about a minute, so the
	// request timeout covers the retries, not one attempt.
	prof.HttpProfile.ReqTimeout = 180
	if endpoint != "" {
		prof.HttpProfile.Endpoint = endpoint
	}
	if insecureHTTP {
		prof.HttpProfile.Scheme = "HTTP"
	}
	return prof
}

// Transport returns the retrying transport the API clients send through.
func (c *TencentcloudConnection) Transport() http.RoundTripper {
	return c.transport
}

// cachedClient returns the client stored under key, building it on first use.
func cachedClient[T any](c *TencentcloudConnection, key string, build func() (T, error)) (T, error) {
	c.clientLock.Lock()
	defer c.clientLock.Unlock()
	if v, ok := c.clients[key]; ok {
		return v.(T), nil
	}
	client, err := build()
	if err != nil {
		var zero T
		return zero, err
	}
	c.clients[key] = client
	return client, nil
}

// FilterRegions applies the region filter to the available regions, keeping
// the order of available. Filter entries that name no available region are
// dropped rather than queried.
func FilterRegions(available, filter []string) []string {
	if len(filter) == 0 {
		return available
	}
	res := []string{}
	for _, r := range available {
		if slices.Contains(filter, r) {
			res = append(res, r)
		}
	}
	return res
}

func splitList(s string) []string {
	var res []string
	for part := range strings.SplitSeq(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			res = append(res, part)
		}
	}
	return res
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
