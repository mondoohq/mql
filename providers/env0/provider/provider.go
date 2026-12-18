// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/env0/connection"
	"go.mondoo.com/mql/providers/env0/resources"
)

const (
	DefaultConnectionType = "env0"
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

	if x, ok := flags["organization-id"]; ok && len(x.Value) != 0 {
		conf.Options[connection.OptionOrganizationID] = string(x.Value)
	}
	if x, ok := flags["api-endpoint"]; ok && len(x.Value) != 0 {
		conf.Options[connection.OptionAPIEndpoint] = string(x.Value)
	}

	apiKey := ""
	if x, ok := flags["api-key"]; ok && len(x.Value) != 0 {
		apiKey = string(x.Value)
	}
	apiSecret := ""
	if x, ok := flags["api-secret"]; ok && len(x.Value) != 0 {
		apiSecret = string(x.Value)
	}
	// The key ID and secret travel together as one password credential. When
	// either is missing here, the connection falls back to ENV0_API_KEY and
	// ENV0_API_SECRET.
	if apiKey != "" && apiSecret != "" {
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(apiKey, apiSecret))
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
		Root:      "env0",
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.Env0Connection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewEnv0Connection(connId, asset, conf)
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

	return runtime.Connection.(*connection.Env0Connection), nil
}

// detect resolves the organization the API key scans and stamps the asset
// with it.
func (s *Service) detect(asset *inventory.Asset, conn *connection.Env0Connection) error {
	ctx := context.Background()
	orgID, err := conn.OrganizationID(ctx)
	if err != nil {
		return err
	}

	asset.Platform = connection.NewOrganizationPlatform(orgID)
	asset.PlatformIds = []string{connection.NewOrganizationIdentifier(orgID)}
	if asset.Name == "" {
		asset.Name = "env0 organization " + orgID
		if name := conn.OrganizationName(ctx, orgID); name != "" {
			asset.Name = "env0 organization " + name
		}
	}
	return nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
