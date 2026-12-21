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
	"go.mondoo.com/mql/providers/netlify/connection"
	"go.mondoo.com/mql/providers/netlify/resources"
)

const (
	DefaultConnectionType = "netlify"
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

	// discovery flags
	discoverTargets := []string{}
	if x, ok := flags["discover"]; ok && len(x.Array) != 0 {
		for i := range x.Array {
			discoverTargets = append(discoverTargets, string(x.Array[i].Value))
		}
	} else {
		discoverTargets = []string{connection.DiscoveryAuto}
	}
	conf.Discover = &inventory.Discovery{Targets: discoverTargets}

	// optional account scoping
	if x, ok := flags["account"]; ok && len(x.Value) != 0 {
		conf.Options["account"] = string(x.Value)
	}

	token := ""
	if x, ok := flags["token"]; ok && len(x.Value) != 0 {
		token = string(x.Value)
	}
	if token == "" {
		token = connection.TokenFromEnv()
	}
	// The CLI login file lives on the machine that runs the CLI, so it is
	// read here and the token travels with the inventory. Connections built
	// from an inventory never read it.
	if token == "" {
		var err error
		token, err = connection.TokenFromCLILogin()
		if err != nil {
			return nil, err
		}
	}
	if token != "" {
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential("", token))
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

	inv, err := s.discover(conn)
	if err != nil {
		return nil, err
	}

	return &plugin.ConnectRes{
		Id:        conn.ID(),
		Name:      conn.Name(),
		Asset:     req.Asset,
		Inventory: inv,
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.NetlifyConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		var conn *connection.NetlifyConnection
		var err error

		switch conf.Type {
		default:
			conn, err = connection.NewNetlifyConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.NetlifyConnection), nil
}

// detect stamps the platform of a discovered child asset. The unscoped root
// connection stays without a platform: it is a discovery root that emits
// netlify-account and netlify-site child assets.
func (s *Service) detect(asset *inventory.Asset, conn *connection.NetlifyConnection) error {
	conf := conn.Asset().Connections[0]
	if siteID := conf.Options["siteId"]; siteID != "" {
		asset.Platform = connection.NewNetlifySitePlatform(conf.Options["accountId"], siteID)
		asset.PlatformIds = []string{connection.NewNetlifySiteIdentifier(siteID)}
		return nil
	}
	if accountID := conf.Options["accountId"]; accountID != "" {
		asset.Platform = connection.NewNetlifyAccountPlatform(accountID)
		asset.PlatformIds = []string{connection.NewNetlifyAccountIdentifier(accountID)}
		return nil
	}

	// Give the discovery root a stable name so it does not surface as an empty
	// label in scan output.
	if asset.Name == "" {
		asset.Name = "Netlify"
	}
	return nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
