// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/onepassword/connection"
	"go.mondoo.com/mql/providers/onepassword/resources"
)

const (
	DefaultConnectionType = "onepassword"

	// PlatformIDAccount is the platform ID prefix of a 1Password account.
	PlatformIDAccount = "//platformid.api.mondoo.app/runtime/onepassword/account/"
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

	for _, name := range []string{
		connection.OPTION_CONNECT_HOST,
		connection.OPTION_CLIENT_ID,
		connection.OPTION_ACCOUNT,
		connection.OPTION_API_URL,
		connection.OPTION_SCIM_URL,
	} {
		if v, ok := flags[name]; ok && len(v.Value) != 0 {
			conf.Options[name] = string(v.Value)
		}
	}
	if v, ok := flags[connection.OPTION_EVENTS_DAYS]; ok {
		if days, ok := v.RawData().Value.(int64); ok && days != 0 {
			conf.Options[connection.OPTION_EVENTS_DAYS] = strconv.FormatInt(days, 10)
		}
	}
	// Secrets travel as password credentials, never as options.
	for flag, user := range map[string]string{
		connection.OPTION_CONNECT_TOKEN: connection.ConnectTokenCred,
		connection.OPTION_CLIENT_SECRET: connection.ClientSecretCred,
		connection.OPTION_SCIM_TOKEN:    connection.ScimTokenCred,
	} {
		if v, ok := flags[flag]; ok && len(v.Value) != 0 {
			conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(user, string(v.Value)))
		}
	}

	asset := inventory.Asset{
		Name:        "1Password",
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

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.OnepasswordConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		var conn *connection.OnepasswordConnection
		var err error

		switch conf.Type {
		default:
			conn, err = connection.NewOnepasswordConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.OnepasswordConnection), nil
}

func (s *Service) detect(asset *inventory.Asset, conn *connection.OnepasswordConnection) error {
	identity := conn.Identity()
	asset.Id = conn.Conf.Type
	asset.Name = "1Password account " + identity

	asset.Platform = &inventory.Platform{}
	connection.PlatformByName("onepassword-account").Apply(asset.Platform)

	asset.PlatformIds = []string{PlatformIDAccount + identity}
	return nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
