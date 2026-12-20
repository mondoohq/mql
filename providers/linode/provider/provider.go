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
	"go.mondoo.com/mql/providers/linode/connection"
	"go.mondoo.com/mql/providers/linode/resources"
)

const DefaultConnectionType = "linode"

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

	token := ""
	if v, ok := flags[connection.OPTION_TOKEN]; ok && len(v.Value) != 0 {
		token = string(v.Value)
	}
	asUser := ""
	if v, ok := flags[connection.OPTION_AS_USER]; ok && len(v.Value) != 0 {
		asUser = string(v.Value)
		conf.Options[connection.OPTION_AS_USER] = asUser
	}
	// Resolve here, on the machine that runs the CLI and holds linode-cli's
	// config, so the token travels with the inventory. The connection
	// resolves again only for inventories that carry no credential.
	tok, err := connection.ResolveToken(token, asUser)
	if err != nil {
		return nil, err
	}
	if err := applyCLIToken(conf, tok); err != nil {
		return nil, err
	}

	asset := &inventory.Asset{
		Connections: []*inventory.Config{conf},
	}

	return &plugin.ParseCLIRes{Asset: asset}, nil
}

// applyCLIToken puts the resolved token into the connection credentials. A
// token read from linode-cli's config only goes to the API that linode-cli
// uses it with, so it also sets that API URL, and refuses any other one.
func applyCLIToken(conf *inventory.Config, tok connection.Token) error {
	if tok.Value == "" {
		return nil
	}
	if err := tok.CheckAPIURL(conf.Options[connection.OPTION_API_URL]); err != nil {
		return err
	}
	if tok.FromCLI {
		conf.Options[connection.OPTION_API_URL] = tok.APIURL
	}
	conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential("", tok.Value))
	return nil
}

func (s *Service) Connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	if req == nil || req.Asset == nil {
		return nil, errors.New("no connection data provided")
	}

	conn, err := s.connect(req, callback)
	if err != nil {
		return nil, err
	}

	if req.Asset.Platform == nil {
		s.detect(req.Asset, conn)
	}

	return &plugin.ConnectRes{
		Id:        conn.ID(),
		Name:      conn.Name(),
		Asset:     req.Asset,
		Inventory: nil,
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.LinodeConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewLinodeConnection(connId, asset, conf)
		if err != nil {
			return nil, err
		}
		if err := conn.Verify(); err != nil {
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

	return runtime.Connection.(*connection.LinodeConnection), nil
}

func (s *Service) detect(asset *inventory.Asset, conn *connection.LinodeConnection) {
	asset.Id = conn.Conf.Type
	asset.Platform = conn.PlatformInfo()
	asset.PlatformIds = []string{conn.Identifier()}
	if asset.Name == "" {
		asset.Name = conn.AccountName()
	}
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
