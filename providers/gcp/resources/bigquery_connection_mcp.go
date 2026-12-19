// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"sync"

	"go.mondoo.com/mql/providers/gcp/connection"
	bqconnrest "google.golang.org/api/bigqueryconnection/v1"
	"google.golang.org/api/option"
)

// bigqueryMcpConfig is the typed view of an MCP connection. The OAuth client
// secret is write-only in the API and is never read; only whether one is set
// and which Secret Manager version holds it.
type bigqueryMcpConfig struct {
	serverUrlHost       string
	serverUrlScheme     string
	allowedTools        string
	grantType           string
	scopes              []any
	clientId            string
	clientSecretSet     bool
	clientSecretVersion string
}

// bigqueryMcpConfigOf reads the MCP properties of a connection read through
// the REST API. A connection that is not an MCP connection yields the zero
// value with an empty scope list.
func bigqueryMcpConfigOf(c *bqconnrest.Connection) bigqueryMcpConfig {
	cfg := bigqueryMcpConfig{scopes: []any{}}
	if c == nil || c.Mcp == nil {
		return cfg
	}
	cfg.serverUrlHost, cfg.serverUrlScheme = urlHostScheme(c.Mcp.ServerUrl)
	cfg.allowedTools = c.Mcp.AllowedTools
	if o := c.Mcp.OauthConfig; o != nil {
		cfg.grantType = o.GrantType
		for _, s := range o.Scopes {
			cfg.scopes = append(cfg.scopes, s)
		}
		cfg.clientId = o.ClientId
		cfg.clientSecretSet = o.ClientSecretSet
		cfg.clientSecretVersion = o.ClientSecretVersion
	}
	return cfg
}

type bigqueryMcpState struct {
	once sync.Once
	cfg  bigqueryMcpConfig
	err  error
}

// mcpConfig reads the connection through the BigQuery Connection REST API
// once. The gRPC API the connection list is built from has no MCP properties
// yet, so it reports MCP connections as UNKNOWN; only those are read again.
func (g *mqlGcpProjectBigqueryServiceConnection) mcpConfig() (bigqueryMcpConfig, error) {
	g.mcp.once.Do(func() {
		g.mcp.cfg, g.mcp.err = g.readMcpConfig()
	})
	return g.mcp.cfg, g.mcp.err
}

func (g *mqlGcpProjectBigqueryServiceConnection) readMcpConfig() (bigqueryMcpConfig, error) {
	if g.Type.Error != nil {
		return bigqueryMcpConfig{}, g.Type.Error
	}
	if g.Type.Data != "UNKNOWN" {
		return bigqueryMcpConfigOf(nil), nil
	}
	if g.Name.Error != nil {
		return bigqueryMcpConfig{}, g.Name.Error
	}
	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	client, err := conn.Client(bqconnrest.CloudPlatformScope)
	if err != nil {
		return bigqueryMcpConfig{}, err
	}
	ctx := context.Background()
	svc, err := bqconnrest.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return bigqueryMcpConfig{}, err
	}
	c, err := svc.Projects.Locations.Connections.Get(g.Name.Data).Context(ctx).Do()
	if err != nil {
		if rerr := classifyRefusal(err, "bigquery.connections.get"); rerr != nil {
			return bigqueryMcpConfig{}, rerr
		}
		return bigqueryMcpConfig{}, err
	}
	return bigqueryMcpConfigOf(c), nil
}

func (g *mqlGcpProjectBigqueryServiceConnection) mcpServerUrlHost() (string, error) {
	cfg, err := g.mcpConfig()
	return cfg.serverUrlHost, err
}

func (g *mqlGcpProjectBigqueryServiceConnection) mcpServerUrlScheme() (string, error) {
	cfg, err := g.mcpConfig()
	return cfg.serverUrlScheme, err
}

func (g *mqlGcpProjectBigqueryServiceConnection) mcpAllowedTools() (string, error) {
	cfg, err := g.mcpConfig()
	return cfg.allowedTools, err
}

func (g *mqlGcpProjectBigqueryServiceConnection) mcpOauthGrantType() (string, error) {
	cfg, err := g.mcpConfig()
	return cfg.grantType, err
}

func (g *mqlGcpProjectBigqueryServiceConnection) mcpOauthScopes() ([]any, error) {
	cfg, err := g.mcpConfig()
	if err != nil {
		return nil, err
	}
	return cfg.scopes, nil
}

func (g *mqlGcpProjectBigqueryServiceConnection) mcpOauthClientId() (string, error) {
	cfg, err := g.mcpConfig()
	return cfg.clientId, err
}

func (g *mqlGcpProjectBigqueryServiceConnection) mcpOauthClientSecretSet() (bool, error) {
	cfg, err := g.mcpConfig()
	return cfg.clientSecretSet, err
}

func (g *mqlGcpProjectBigqueryServiceConnection) mcpOauthClientSecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	cfg, err := g.mcpConfig()
	if err != nil {
		return nil, err
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	return cesSecret(g.MqlRuntime, &g.McpOauthClientSecret, cfg.clientSecretVersion, g.ProjectId.Data)
}
