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
	"go.mondoo.com/mql/providers/inwx/connection"
	"go.mondoo.com/mql/providers/inwx/resources"
)

const (
	DefaultConnectionType = "inwx"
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

	var user, password string
	if v, ok := flags[connection.OptionUser]; ok && len(v.Value) != 0 {
		user = string(v.Value)
	}
	if v, ok := flags[connection.OptionPassword]; ok && len(v.Value) != 0 {
		password = string(v.Value)
	}
	if user != "" || password != "" {
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(user, password))
	}

	if v, ok := flags[connection.OptionSharedSecret]; ok && len(v.Value) != 0 {
		// A credential, not an option: options are part of the asset's
		// connection config and travel in clear wherever it goes.
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(connection.CredentialSharedSecret, string(v.Value)))
	}
	// A bool flag arrives as a single byte: \x01 for true, \x00 for false.
	if v, ok := flags[connection.OptionOTE]; ok && len(v.Value) > 0 && v.Value[0] != 0 {
		conf.Options[connection.OptionOTE] = "true"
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

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.InwxConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewInwxConnection(connId, asset, conf)
		if err != nil {
			return nil, err
		}

		var upstream *upstream.UpstreamClient
		if req.Upstream != nil && !req.Upstream.Incognito {
			upstream, err = req.Upstream.InitClient(context.Background())
			if err != nil {
				conn.Close()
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

	return runtime.Connection.(*connection.InwxConnection), nil
}

// detect describes the account asset. Its identity is the INWX account id
// that account.login returns.
func (s *Service) detect(asset *inventory.Asset, conn *connection.InwxConnection) {
	asset.Platform = conn.PlatformInfo()
	asset.Id = conn.AssetID()
	asset.PlatformIds = []string{conn.PlatformID()}
	if asset.Name == "" {
		asset.Name = "INWX Account " + conn.AccountID()
		if user := connection.GetCredentials(asset.Connections[0]).User; user != "" {
			asset.Name = "INWX Account " + user
		}
		if conn.IsOTE() {
			asset.Name += " (OTE)"
		}
	}
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
