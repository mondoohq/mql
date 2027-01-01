// Copyright Mondoo, Inc. 2024, 2027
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
	"go.mondoo.com/mql/providers/ovhcloud/connection"
	"go.mondoo.com/mql/providers/ovhcloud/resources"
)

const (
	DefaultConnectionType = "ovhcloud"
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
	conf := ParseFlags(req.Connector, req.Flags)
	asset := inventory.Asset{
		Connections: []*inventory.Config{conf},
	}
	return &plugin.ParseCLIRes{Asset: &asset}, nil
}

// ParseFlags turns the command-line flags into a connection config. Secrets
// go into password credentials, never into the options.
func ParseFlags(connector string, flags map[string]*llx.Primitive) *inventory.Config {
	if flags == nil {
		flags = map[string]*llx.Primitive{}
	}
	conf := &inventory.Config{
		Type:    connector,
		Options: map[string]string{},
	}
	if conf.Type == "ovh" {
		conf.Type = DefaultConnectionType
	}

	str := func(name string) string {
		if x, ok := flags[name]; ok && len(x.Value) != 0 {
			return string(x.Value)
		}
		return ""
	}

	for _, opt := range []string{connection.OptionEndpoint, connection.OptionApplicationKey, connection.OptionClientID} {
		if v := str(opt); v != "" {
			conf.Options[opt] = v
		}
	}
	for _, cred := range []string{connection.CredApplicationSecret, connection.CredConsumerKey, connection.CredClientSecret, connection.CredAccessToken} {
		if v := str(cred); v != "" {
			conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(cred, v))
		}
	}
	return conf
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

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.OvhcloudConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewOvhcloudConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.OvhcloudConnection), nil
}

// detect identifies the account behind the credentials. Reading /me also
// proves the credentials work before any query runs.
func (s *Service) detect(asset *inventory.Asset, conn *connection.OvhcloudConnection) error {
	account, err := conn.Account()
	if err != nil {
		return err
	}
	asset.Name = "OVHcloud account " + account.Nichandle
	asset.Platform = connection.NewAccountPlatform(account.Nichandle)
	asset.PlatformIds = []string{connection.NewAccountIdentifier(account.Nichandle)}
	return nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
