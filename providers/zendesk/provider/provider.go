// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"os"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/zendesk/connection"
	"go.mondoo.com/mql/providers/zendesk/resources"
)

const (
	DefaultConnectionType = "zendesk"
)

type Service struct {
	*plugin.Service
}

func Init() *Service {
	return &Service{
		Service: plugin.NewService(),
	}
}

func (s *Service) ParseCLI(req *plugin.ParseCLIReq) (*plugin.ParseCLIRes, error) {
	flags := req.Flags
	if flags == nil {
		flags = map[string]*llx.Primitive{}
	}

	conf := &inventory.Config{
		Type:    req.Connector,
		Options: map[string]string{},
	}

	flagOrEnv := func(flag, env string) string {
		if x, ok := flags[flag]; ok && len(x.Value) != 0 {
			return string(x.Value)
		}
		return os.Getenv(env)
	}

	if subdomain := flagOrEnv("subdomain", connection.EnvSubdomain); subdomain != "" {
		normalized, err := connection.NormalizeSubdomain(subdomain)
		if err != nil {
			return nil, err
		}
		conf.Options[connection.OptionSubdomain] = normalized
	}
	if email := flagOrEnv("email", connection.EnvEmail); email != "" {
		conf.Options[connection.OptionEmail] = email
	}
	if token := flagOrEnv("token", connection.EnvAPIToken); token != "" {
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential("", token))
	}
	if token := flagOrEnv("oauth-token", connection.EnvOAuthToken); token != "" {
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(connection.OAuthTokenUser, token))
	}

	asset := inventory.Asset{
		Connections: []*inventory.Config{conf},
	}

	return &plugin.ParseCLIRes{Asset: &asset}, nil
}

func (s *Service) Connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	if req == nil || req.Asset == nil {
		return nil, errors.New("no connection data provided")
	}

	conn, err := s.connect(req, callback)
	if err != nil {
		return nil, err
	}

	// We only need to run the detection step when we don't have any asset information yet.
	if req.Asset.Platform == nil {
		if err := s.detect(req.Asset, conn); err != nil {
			return nil, err
		}
	}

	return &plugin.ConnectRes{
		Id:        conn.ID(),
		Name:      conn.Name(),
		Asset:     req.Asset,
		Inventory: nil,
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.ZendeskConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		var conn *connection.ZendeskConnection
		var err error

		switch conf.Type {
		default:
			conn, err = connection.NewZendeskConnection(connId, asset, conf)
		}
		if err != nil {
			return nil, err
		}

		var upstream *upstream.UpstreamClient
		if req.Upstream != nil && !req.Upstream.Incognito {
			upstream, err = req.Upstream.InitClient(context.Background())
			if err != nil {
				return nil, err
			}
		}

		asset.Connections[0].Id = conn.ID()
		return plugin.NewRuntime(
			conn,
			callback,
			req.HasRecording,
			resources.CreateResource,
			resources.NewResource,
			resources.GetData,
			resources.SetData,
			upstream), nil
	})
	if err != nil {
		return nil, err
	}

	return runtime.Connection.(*connection.ZendeskConnection), nil
}

func (s *Service) detect(asset *inventory.Asset, conn *connection.ZendeskConnection) error {
	subdomain := conn.Subdomain()
	asset.Name = "Zendesk " + subdomain
	asset.Platform = connection.NewZendeskAccountPlatform(subdomain)
	asset.PlatformIds = []string{connection.NewZendeskAccountIdentifier(subdomain)}
	return nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
