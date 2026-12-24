// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers/wordpress/connection"
	"go.mondoo.com/mql/providers/wordpress/resources"
)

const (
	DefaultConnectionType = "wordpress"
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
	conf := &inventory.Config{
		Type:    req.Connector,
		Options: map[string]string{},
	}

	asset := inventory.Asset{
		Connections: []*inventory.Config{conf},
	}

	return &plugin.ParseCLIRes{Asset: &asset}, nil
}

// Connect sets up a connection. The provider has no live data source: without
// a recording, every resource fails with an error that says so.
func (s *Service) Connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	if req == nil || req.Asset == nil {
		return nil, errors.New("no connection data provided")
	}
	conn, err := s.connect(req, callback)
	if err != nil {
		return nil, err
	}

	if req.Asset.Platform == nil {
		detect(req.Asset, conn.Conf.Host)
	}

	return &plugin.ConnectRes{
		Id:    conn.ID(),
		Name:  conn.Name(),
		Asset: req.Asset,
	}, nil
}

// MockConnect connects the provider to a recorded asset. Every field value is
// read from the recording.
func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	if req == nil || req.Asset == nil {
		return nil, errors.New("no connection data provided")
	}

	asset := &inventory.Asset{
		Mrn:         req.Asset.Mrn,
		Name:        req.Asset.Name,
		PlatformIds: req.Asset.PlatformIds,
		Platform:    req.Asset.Platform,
		Connections: []*inventory.Config{{
			Type: "mock",
		}},
	}
	if asset.Platform == nil {
		detect(asset, "")
	}

	conn, err := s.connect(&plugin.ConnectReq{
		Features:     req.Features,
		Upstream:     req.Upstream,
		Asset:        asset,
		HasRecording: true,
	}, callback)
	if err != nil {
		return nil, err
	}

	return &plugin.ConnectRes{
		Id:    conn.ID(),
		Name:  conn.Name(),
		Asset: asset,
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.WordpressConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewWordpressConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.WordpressConnection), nil
}

// detect sets the platform and platform id of an asset that arrives without
// them. A site without a host is the local site.
func detect(asset *inventory.Asset, host string) {
	if host == "" {
		host = "local"
	}
	asset.Name = "WordPress " + host
	if len(asset.PlatformIds) == 0 {
		asset.PlatformIds = []string{"//platformid.api.mondoo.app/runtime/wordpress/" + strings.ToLower(host)}
	}
	asset.Platform = &inventory.Platform{
		Name:    "wordpress",
		Family:  []string{"wordpress"},
		Kind:    "api",
		Runtime: "wordpress",
		Title:   "WordPress",
	}
}
