// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"net/url"
	"strings"

	databricks "github.com/databricks/databricks-sdk-go"
	"github.com/databricks/databricks-sdk-go/common/environment"
	"github.com/databricks/databricks-sdk-go/config"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

const (
	// PlaneAccount marks an asset connected to the Databricks account console API.
	PlaneAccount = "account"
	// PlaneWorkspace marks an asset connected to a single Databricks workspace API.
	PlaneWorkspace = "workspace"

	OptionPlane       = "plane"
	OptionAccountID   = "account-id"
	OptionHost        = "host"
	OptionClientID    = "client-id"
	OptionWorkspaceID = "workspace-id"
	// OptionProfile names a profile of the Databricks config file
	// (~/.databrickscfg), as written by `databricks auth login` or
	// `databricks configure`.
	OptionProfile = "profile"
	// OptionAuthType forces one Databricks unified auth method, such as pat,
	// oauth-m2m or databricks-cli.
	OptionAuthType = "auth-type"
	// OptionConfigFile points at a Databricks config file other than
	// ~/.databrickscfg.
	OptionConfigFile = "config-file"
	// OptionWarehouseID names the SQL warehouse that runs metadata statements,
	// such as the governed-tag reads. A warehouse belongs to one workspace.
	OptionWarehouseID = "warehouse-id"

	// CredentialClientSecret tags the OAuth M2M client secret credential.
	CredentialClientSecret = "client-secret"
	// CredentialToken tags a personal access token credential.
	CredentialToken = "token"

	// defaultAccountHost is the account console host for AWS-hosted Databricks.
	// Azure (accounts.azuredatabricks.net) and GCP (accounts.gcp.databricks.com)
	// callers override this with --host.
	defaultAccountHost = "https://accounts.cloud.databricks.com"
)

type DatabricksConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	plane       string
	accountID   string
	workspaceID string
	host        string

	account   *databricks.AccountClient
	workspace *databricks.WorkspaceClient
}

func NewDatabricksConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*DatabricksConnection, error) {
	conn := &DatabricksConnection{
		Connection:  plugin.NewConnection(id, asset),
		Conf:        conf,
		asset:       asset,
		workspaceID: conf.Options[OptionWorkspaceID],
	}

	clientSecret, token := credentials(conf)
	cfg := &config.Config{
		Host:         conf.Options[OptionHost],
		AccountID:    conf.Options[OptionAccountID],
		ClientID:     conf.Options[OptionClientID],
		ClientSecret: clientSecret,
		Token:        token,
		Profile:      conf.Options[OptionProfile],
		AuthType:     conf.Options[OptionAuthType],
		ConfigFile:   conf.Options[OptionConfigFile],
	}

	// Let the SDK fill the config from the DATABRICKS_* environment and the
	// Databricks config file before deciding the plane or defaulting the host,
	// so a profile can supply host and account_id. A profile that is named but
	// missing from the file is an error here.
	// Workspaces discovered from an account connection get their host from the
	// account API, not from the caller.
	discovered := conf.ParentConnectionId != 0 && conf.Options[OptionPlane] == PlaneWorkspace
	if err := loadConfig(cfg, discovered); err != nil {
		return nil, errors.Join(errors.New("failed to load the Databricks configuration"), err)
	}
	if cfg.Profile != "" {
		log.Debug().Str("profile", cfg.Profile).Str("auth-type", cfg.AuthType).Msg("databricks> using profile from the Databricks config file")
	}

	conn.plane = resolvePlane(conf.Options[OptionPlane], cfg)
	switch conn.plane {
	case PlaneAccount:
		if cfg.Host == "" {
			cfg.Host = defaultAccountHost
		}
		if cfg.AccountID == "" {
			return nil, errors.New("an account id is required to connect to the Databricks account console (set --account-id, DATABRICKS_ACCOUNT_ID, or account_id in the profile)")
		}
		conn.host = cfg.Host
		conn.accountID = cfg.AccountID
		acc, err := databricks.NewAccountClient((*databricks.Config)(cfg))
		if err != nil {
			return nil, errors.Join(errors.New("failed to create Databricks account client"), err)
		}
		conn.account = acc
	case PlaneWorkspace:
		if cfg.Host == "" {
			return nil, errors.New("a workspace host is required to connect to a Databricks workspace (set --host, DATABRICKS_HOST, or host in the profile)")
		}
		conn.host = cfg.Host
		ws, err := databricks.NewWorkspaceClient((*databricks.Config)(cfg))
		if err != nil {
			return nil, errors.Join(errors.New("failed to create Databricks workspace client"), err)
		}
		conn.workspace = ws
	default:
		return nil, errors.New("unknown Databricks connection plane: " + conn.plane)
	}

	return conn, nil
}

// loadConfig fills the unset fields of cfg from the DATABRICKS_* environment
// and then from the Databricks config file, the same loaders the SDK runs when
// it resolves a client config. It does no network calls.
//
// The SDK keeps a host set by a flag, the environment or an inventory and adds
// the named profile's credentials to it. Those credentials belong to the
// profile's host, so a different host is an error. A discovered workspace may
// use any host in the Databricks cloud of the profile's host.
func loadConfig(cfg *config.Config, discovered bool) error {
	if err := config.ConfigAttributes.Configure(cfg); err != nil {
		return err
	}
	// Without a profile name the SDK reads the config file only when no host
	// and no credentials are set, so the file's own host is used.
	if cfg.Profile != "" && cfg.Host != "" {
		profile := &config.Config{Profile: cfg.Profile, ConfigFile: cfg.ConfigFile}
		if err := config.ConfigFile.Configure(profile); err != nil {
			return err
		}
		if profile.Host != "" && !profileHostAllows(profile, cfg.Host, discovered) {
			return fmt.Errorf("the Databricks profile %q is for host %s, not %s; drop --host (or DATABRICKS_HOST) or pick the profile for that host",
				cfg.Profile, profile.Host, cfg.Host)
		}
	}
	return config.ConfigFile.Configure(cfg)
}

// profileHostAllows reports whether the credentials of a profile may be sent
// to host.
func profileHostAllows(profile *config.Config, host string, discovered bool) bool {
	want := hostname(profile.Host)
	got := hostname(host)
	if want == "" || got == "" {
		return false
	}
	if want == got {
		return true
	}
	if !discovered {
		return false
	}
	// Only a profile host inside a known Databricks DNS zone vouches for other
	// hosts in that zone; GetEnvironmentForHostname falls back to AWS otherwise.
	zone := strings.ToLower(environment.GetEnvironmentForHostname(want).DnsZone)
	return zone != "" && strings.HasSuffix(want, zone) && strings.HasSuffix(got, zone)
}

// hostname returns the lower-cased host[:port] of a Databricks host setting,
// which may omit the scheme.
func hostname(host string) string {
	if !strings.Contains(host, "://") {
		host = "https://" + host
	}
	u, err := url.Parse(host)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Host)
}

// resolvePlane picks the API plane of a connection. An explicit plane wins: the
// CLI sets it when an account id is given, and discovery sets it on workspace
// assets. Otherwise an account console host, or an account id without a host,
// selects the account plane, and anything else is a single workspace.
func resolvePlane(explicit string, cfg *config.Config) string {
	if explicit != "" {
		return explicit
	}
	if cfg.Host == "" {
		if cfg.AccountID != "" {
			return PlaneAccount
		}
		return PlaneWorkspace
	}
	host := cfg.Host
	if !strings.Contains(host, "://") {
		host = "https://" + host
	}
	// Account console hosts, the same prefixes the SDK checks.
	if strings.HasPrefix(host, "https://accounts.") || strings.HasPrefix(host, "https://accounts-dod.") {
		return PlaneAccount
	}
	return PlaneWorkspace
}

// credentials extracts the OAuth client secret and personal access token from
// the connection config, distinguished by the credential's user tag.
func credentials(conf *inventory.Config) (clientSecret string, token string) {
	for _, cred := range conf.Credentials {
		if cred.Type != vault.CredentialType_password {
			continue
		}
		switch cred.User {
		case CredentialClientSecret:
			clientSecret = string(cred.Secret)
		case CredentialToken:
			token = string(cred.Secret)
		}
	}
	return
}

func (c *DatabricksConnection) Name() string {
	return "databricks"
}

func (c *DatabricksConnection) Asset() *inventory.Asset {
	return c.asset
}

// Plane reports whether this connection targets the account or a workspace.
func (c *DatabricksConnection) Plane() string {
	return c.plane
}

// AccountID returns the Databricks account id for account-plane connections.
func (c *DatabricksConnection) AccountID() string {
	return c.accountID
}

// WorkspaceID returns the Databricks workspace id for workspace-plane connections.
func (c *DatabricksConnection) WorkspaceID() string {
	return c.workspaceID
}

// Host returns the API host this connection was built against.
func (c *DatabricksConnection) Host() string {
	return c.host
}

// Account returns the account console client, or nil on a workspace connection.
func (c *DatabricksConnection) Account() *databricks.AccountClient {
	return c.account
}

// Workspace returns the workspace client, or nil on an account connection.
func (c *DatabricksConnection) Workspace() *databricks.WorkspaceClient {
	return c.workspace
}

// WarehouseID returns the SQL warehouse configured for metadata statements,
// empty when none is configured.
func (c *DatabricksConnection) WarehouseID() string {
	if c == nil || c.Conf == nil {
		return ""
	}
	return c.Conf.Options[OptionWarehouseID]
}
