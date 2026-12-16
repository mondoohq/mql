// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"os"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/anthropics/anthropic-sdk-go/v2/config"
	"github.com/anthropics/anthropic-sdk-go/v2/option"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const (
	TokenOption      = "token"
	AdminTokenOption = "admin-token"
	// AdminAuthTokenOption is an OAuth access token for the Admin API, such as
	// an org:admin token minted by workload identity federation. It is sent
	// as Authorization: Bearer instead of x-api-key.
	AdminAuthTokenOption = "admin-auth-token"
	// AuthTokenOption is an OAuth access token for the Claude API, such as a
	// workspace:developer token minted by workload identity federation.
	AuthTokenOption         = "auth-token"
	IdentityTokenFileOption = "identity-token-file"
	FederationRuleIDOption  = "federation-rule-id"
	OrganizationIDOption    = "organization-id"
	ServiceAccountIDOption  = "service-account-id"
	WorkspaceIDOption       = "workspace-id"
)

type ClaudeConnection struct {
	plugin.Connection
	Conf       *inventory.Config
	asset      *inventory.Asset
	client     *anthropic.Client
	adminToken string
	// adminAuthToken is an OAuth bearer for the Admin API. When set it is
	// used instead of adminToken: it reaches every endpoint an admin key
	// does, and the federation and service account endpoints, which refuse
	// admin keys.
	adminAuthToken string
	host           string
	orgID          string
	orgName        string
}

// firstNonEmpty returns the first value that is not empty.
func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func NewClaudeConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*ClaudeConnection, error) {
	return newClaudeConnection(id, asset, conf, "https://api.anthropic.com")
}

// newClaudeConnection is NewClaudeConnection with the Admin API host as a
// parameter, so tests can keep the organization lookup off the real API.
func newClaudeConnection(id uint32, asset *inventory.Asset, conf *inventory.Config, host string) (*ClaudeConnection, error) {
	token := conf.Options[TokenOption]
	if token == "" {
		token = conf.PasswordSecret("")
	}
	if token == "" {
		token = os.Getenv("ANTHROPIC_API_KEY")
	}

	adminToken := conf.Options[AdminTokenOption]
	if adminToken == "" {
		adminToken = conf.PasswordSecret(AdminTokenOption)
	}
	if adminToken == "" {
		adminToken = os.Getenv("ANTHROPIC_ADMIN_API_KEY")
	}

	// OAuth access tokens arrive as an option or as a password credential
	// tagged with the option's name. The credential keeps a token handed
	// over by a scheduler out of the options.
	adminAuthToken := firstNonEmpty(conf.Options[AdminAuthTokenOption], conf.PasswordSecret(AdminAuthTokenOption))
	authToken := firstNonEmpty(conf.Options[AuthTokenOption], conf.PasswordSecret(AuthTokenOption))

	var opts []option.RequestOption
	// The SDK client holds exactly one credential, and two passed in code fail
	// every request. An API key wins over an auth token, and both win over
	// workload identity federation, the same order the SDK applies to
	// credentials it reads from the environment.
	switch {
	case token != "":
		opts = append(opts, option.WithAPIKey(token))
		if authToken != "" {
			log.Warn().Msg("claude: both an API key and an auth token are set; using the API key")
		}
	case authToken != "":
		opts = append(opts, option.WithAuthToken(authToken))
	}

	if identityTokenFile := conf.Options[IdentityTokenFileOption]; identityTokenFile != "" && (token != "" || authToken != "") {
		log.Warn().Msg("claude: both a token and an identity token file are set; using the token")
	} else if identityTokenFile != "" {
		fedOpts := option.FederationOptions{
			FederationRuleID: conf.Options[FederationRuleIDOption],
			OrganizationID:   conf.Options[OrganizationIDOption],
			ServiceAccountID: conf.Options[ServiceAccountIDOption],
			WorkspaceID:      conf.Options[WorkspaceIDOption],
		}
		opts = append(opts, option.WithFederationTokenProvider(
			option.IdentityTokenFile(identityTokenFile), fedOpts,
		))
	}

	hasSDKCreds := token != "" || authToken != "" ||
		os.Getenv("ANTHROPIC_AUTH_TOKEN") != "" ||
		os.Getenv("ANTHROPIC_PROFILE") != "" ||
		conf.Options[IdentityTokenFileOption] != "" ||
		os.Getenv("ANTHROPIC_FEDERATION_RULE_ID") != ""
	// Without any of those, use the profile that `ant auth login` saved: the
	// one that the active_config file names, else "default". This is the last
	// step of the SDK's own credential chain, so the order stays the same.
	// LoadConfig reads only the profile's config file. The client reads the
	// profile's credentials, and refreshes them, on the first request.
	if !hasSDKCreds {
		if profile, err := config.LoadConfig(); err == nil {
			log.Debug().Msg("claude: no token is set; using the profile from 'ant auth login'")
			opts = append(opts, option.WithConfig(profile))
			hasSDKCreds = true
		}
	}
	if !hasSDKCreds && adminToken == "" && adminAuthToken == "" {
		return nil, errors.New("no credentials provided: set --token, --auth-token, --admin-token, --admin-auth-token, ANTHROPIC_API_KEY, configure WIF, or run 'ant auth login'")
	}

	client := anthropic.NewClient(opts...)

	conn := &ClaudeConnection{
		Connection:     plugin.NewConnection(id, asset),
		Conf:           conf,
		asset:          asset,
		client:         &client,
		adminToken:     adminToken,
		adminAuthToken: adminAuthToken,
		host:           host,
	}

	if adminClient := conn.AdminClient(); adminClient != nil {
		org, err := adminClient.GetOrganization(context.Background())
		if err == nil {
			conn.orgID = org.ID
			conn.orgName = org.Name
		} else {
			// Without an org identity, asset detection falls back to the
			// generic host platform and discovery finds no workspaces. Surface
			// the reason instead of silently coming up empty.
			log.Warn().Err(err).Msg("claude: could not resolve organization from the admin credential; workspace discovery will be skipped")
		}
	}

	return conn, nil
}

func (c *ClaudeConnection) Name() string {
	return "claude"
}

func (c *ClaudeConnection) Asset() *inventory.Asset {
	return c.asset
}

func (c *ClaudeConnection) Client() *anthropic.Client {
	return c.client
}

func (c *ClaudeConnection) AdminToken() string {
	return c.adminToken
}

// AdminAuthToken is the OAuth access token for the Admin API, if one is set.
func (c *ClaudeConnection) AdminAuthToken() string {
	return c.adminAuthToken
}

// HasAdminCredential reports whether the connection can call the Admin API.
func (c *ClaudeConnection) HasAdminCredential() bool {
	return c.adminAuthToken != "" || c.adminToken != ""
}

// AdminClient returns a client for the Admin API, or nil without an admin
// credential. An OAuth access token is preferred over an admin key: it
// reaches the endpoints an admin key does and the federation endpoints,
// which refuse admin keys.
func (c *ClaudeConnection) AdminClient() *AdminClient {
	switch {
	case c.adminAuthToken != "":
		return NewAdminClientWithAuthToken(c.adminAuthToken, c.host)
	case c.adminToken != "":
		return NewAdminClient(c.adminToken, c.host)
	}
	return nil
}

// AdminRequestOption returns the SDK option that authenticates Admin API
// calls: the OAuth access token as a bearer, else the admin key. Nil without
// an admin credential.
func (c *ClaudeConnection) AdminRequestOption() option.RequestOption {
	switch {
	case c.adminAuthToken != "":
		return option.WithAuthToken(c.adminAuthToken)
	case c.adminToken != "":
		return option.WithAPIKey(c.adminToken)
	}
	return nil
}

func (c *ClaudeConnection) Host() string {
	return c.host
}

func (c *ClaudeConnection) OrgID() string {
	return c.orgID
}

func (c *ClaudeConnection) OrgName() string {
	return c.orgName
}
