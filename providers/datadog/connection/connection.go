// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"net/http"
	"os"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadog"
	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV1"
	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// CredentialAccessToken tags the password credential that carries a
	// Datadog personal access token (ddpat_) or service access token (ddsat_).
	CredentialAccessToken = "access-token"
	// EnvAccessToken holds a personal or service access token. The name is the
	// one Datadog's Go client uses in its examples; Datadog documents no other.
	EnvAccessToken = "DD_BEARER_TOKEN"
	// CredentialAppKey tags the password credential that carries the
	// application key. An untagged password credential is the API key.
	CredentialAppKey = "app-key"

	OptionAppKey = "app-key"
	OptionSite   = "site"
)

// authConfig is what a connection authenticates with: either an access token
// on its own, or an API key paired with an application key.
type authConfig struct {
	accessToken string
	apiKey      string
	appKey      string
	site        string
}

// resolveAuth reads the credentials of a connection. An access token wins:
// with one present the API key and application key are ignored, so a request
// never carries both. Without one, the key pair is read as before: the
// DD_API_KEY and DD_APP_KEY environment variables, then the password
// credentials (untagged is the API key, tagged app-key is the application
// key), then the app-key option kept for older inventories.
func resolveAuth(conf *inventory.Config, getenv func(string) string) (authConfig, error) {
	auth := authConfig{site: getenv("DD_SITE")}

	// Explicit configuration (flags, which ParseCLI turns into credentials,
	// and inventory credentials) wins over the environment, whichever way it
	// authenticates: an API key passed on the command line is never replaced
	// by a DD_BEARER_TOKEN left in the shell, nor the reverse.
	var apiKeyCred, appKeyCred string
	for _, cred := range conf.GetCredentials() {
		if cred == nil || cred.Type != vault.CredentialType_password || len(cred.Secret) == 0 {
			continue
		}
		switch cred.User {
		case CredentialAccessToken:
			auth.accessToken = string(cred.Secret)
		case CredentialAppKey:
			appKeyCred = string(cred.Secret)
		default:
			// An untagged password credential is the API key (backward-compatible).
			apiKeyCred = string(cred.Secret)
		}
	}
	if v := conf.GetOptions()[OptionSite]; v != "" {
		auth.site = v
	}
	if auth.accessToken != "" {
		return auth, nil
	}

	appKey := appKeyCred
	if v := conf.GetOptions()[OptionAppKey]; v != "" {
		appKey = v
	}
	if apiKeyCred == "" && appKey == "" {
		if tok := getenv(EnvAccessToken); tok != "" {
			auth.accessToken = tok
			return auth, nil
		}
	}

	auth.apiKey = apiKeyCred
	if auth.apiKey == "" {
		auth.apiKey = getenv("DD_API_KEY")
	}
	auth.appKey = appKey
	if auth.appKey == "" {
		auth.appKey = getenv("DD_APP_KEY")
	}

	if auth.apiKey == "" {
		return auth, errors.New("a valid Datadog access token, or API key and application key, is required (use --access-token or set " + EnvAccessToken + ", or set DD_API_KEY or use --api-key)")
	}
	if auth.appKey == "" {
		return auth, errors.New("a valid Datadog application key is required (set DD_APP_KEY or use --app-key)")
	}
	return auth, nil
}

// newAPIClient builds the API client and the context its calls authenticate
// with. An access token goes out as `Authorization: Bearer`; the key pair as
// the DD-API-KEY and DD-APPLICATION-KEY headers. httpClient is nil outside
// tests.
func newAPIClient(auth authConfig, httpClient *http.Client) (*datadog.APIClient, context.Context) {
	ctx := context.Background()
	if auth.accessToken != "" {
		ctx = context.WithValue(ctx, datadog.ContextAccessToken, auth.accessToken)
	} else {
		ctx = context.WithValue(ctx, datadog.ContextAPIKeys, map[string]datadog.APIKey{
			"apiKeyAuth": {Key: auth.apiKey},
			"appKeyAuth": {Key: auth.appKey},
		})
	}

	if auth.site != "" {
		ctx = context.WithValue(ctx, datadog.ContextServerVariables, map[string]string{
			"site": auth.site,
		})
	}

	configuration := datadog.NewConfiguration()
	for _, op := range unstableOperations {
		configuration.SetUnstableOperationEnabled(op, true)
	}
	if httpClient != nil {
		configuration.HTTPClient = httpClient
	}
	return datadog.NewAPIClient(configuration), ctx
}

// unstableOperations names the API operations the client refuses to call until
// they are turned on explicitly. Datadog marks an operation unstable while its
// shape may still change; the read paths listed here are ones this provider
// depends on, so leaving them off would make the resource return an error
// instead of data on every organization.
var unstableOperations = []string{
	"v2.ListSecurityFindingsAutomationInboxRules",
	"v2.ListSecurityFindingsAutomationDefaultInboxRules",
	"v2.ListSnowflakeIntegrationAccounts",
	"v2.ListDatabricksIntegrationAccounts",
}

type DatadogConnection struct {
	plugin.Connection
	Conf        *inventory.Config
	asset       *inventory.Asset
	apiClient   *datadog.APIClient
	authCtx     context.Context
	orgPublicId string
	accessToken bool
}

func NewDatadogConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*DatadogConnection, error) {
	conn := &DatadogConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}

	auth, err := resolveAuth(conf, os.Getenv)
	if err != nil {
		return nil, err
	}
	conn.apiClient, conn.authCtx = newAPIClient(auth, nil)
	conn.accessToken = auth.accessToken != ""
	ctx := conn.authCtx

	orgPublicId, err := resolveOrgPublicId(ctx, conn.apiClient)
	if err != nil {
		return nil, err
	}
	conn.orgPublicId = orgPublicId

	return conn, nil
}

// resolveOrgPublicId determines the public ID of the organization the supplied
// credentials belong to. It is what separates one Datadog org from another in
// the asset's platform ID, so a connection without it is refused rather than
// left to collide with every other org scanned from this installation.
//
// ListOrgs is tried first because it is the authoritative source, but it needs
// the org_management permission that scoped application keys routinely lack.
// GetCurrentUser carries the org in its included resources and needs no
// permission beyond the keys already in use.
func resolveOrgPublicId(ctx context.Context, client *datadog.APIClient) (string, error) {
	orgResp, _, err := datadogV1.NewOrganizationsApi(client).ListOrgs(ctx)
	if err == nil {
		if orgs := orgResp.GetOrgs(); len(orgs) > 0 {
			if publicId := orgs[0].GetPublicId(); publicId != "" {
				return publicId, nil
			}
		}
	} else {
		log.Debug().Err(err).Msg("datadog> could not list organizations, falling back to the current user")
	}

	userResp, _, err := datadogV2.NewUsersApi(client).GetCurrentUser(ctx)
	if err != nil {
		return "", errors.New("could not determine the Datadog organization: " + err.Error())
	}
	if publicId := orgPublicIdFromUser(userResp); publicId != "" {
		return publicId, nil
	}

	return "", errors.New("could not determine the Datadog organization from the supplied credentials")
}

// orgPublicIdFromUser picks the organization out of the current user's included
// resources. Included is a union of organizations, permissions and roles, so
// every entry has to be checked for which arm is populated.
func orgPublicIdFromUser(resp datadogV2.UserResponse) string {
	for _, included := range resp.GetIncluded() {
		if included.Organization == nil {
			continue
		}
		if publicId := included.Organization.Attributes.GetPublicId(); publicId != "" {
			return publicId
		}
	}
	return ""
}

func (c *DatadogConnection) Name() string {
	return "datadog"
}

func (c *DatadogConnection) Asset() *inventory.Asset {
	return c.asset
}

func (c *DatadogConnection) ApiClient() *datadog.APIClient {
	return c.apiClient
}

func (c *DatadogConnection) AuthCtx() context.Context {
	return c.authCtx
}

// UsesAccessToken reports whether the connection authenticates with a
// personal or service access token instead of an API key and application key.
func (c *DatadogConnection) UsesAccessToken() bool {
	return c.accessToken
}

func (c *DatadogConnection) OrgPublicId() string {
	return c.orgPublicId
}
