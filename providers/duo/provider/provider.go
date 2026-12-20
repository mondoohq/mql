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
	"go.mondoo.com/mql/providers/duo/connection"
	"go.mondoo.com/mql/providers/duo/resources"
)

const (
	DefaultConnectionType = "duo"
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

	if v, ok := flags[connection.OPTION_API_HOSTNAME]; ok && len(v.Value) != 0 {
		conf.Options[connection.OPTION_API_HOSTNAME] = string(v.Value)
	}
	if v, ok := flags[connection.OPTION_INTEGRATION_KEY]; ok && len(v.Value) != 0 {
		conf.Options[connection.OPTION_INTEGRATION_KEY] = string(v.Value)
	}
	if v, ok := flags[connection.OPTION_SECRET_KEY]; ok && len(v.Value) != 0 {
		// The integration key rides on the credential as well as in Options,
		// so the pair survives a round trip through a vault or an inventory
		// file.
		ikey := conf.Options[connection.OPTION_INTEGRATION_KEY]
		if ikey == "" {
			ikey = os.Getenv(connection.DUO_INTEGRATION_KEY_VAR)
		}
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(ikey, string(v.Value)))
	}

	asset := inventory.Asset{
		Name:        "Cisco Duo",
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

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.DuoConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewDuoConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.DuoConnection), nil
}

func (s *Service) detect(asset *inventory.Asset, conn *connection.DuoConnection) error {
	asset.Id = conn.ApiHostname()
	asset.Name = "Duo " + conn.ApiHostname()
	asset.Platform = connection.NewDuoPlatform()
	asset.PlatformIds = []string{connection.PlatformID(conn.ApiHostname())}
	return nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
