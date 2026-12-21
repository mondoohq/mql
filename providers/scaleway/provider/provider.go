// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/scaleway/connection"
	"go.mondoo.com/mql/providers/scaleway/resources"
)

const DefaultConnectionType = "scaleway"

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

	var accessKey, secretKey string
	if v, ok := flags[connection.OPTION_ACCESS_KEY]; ok && len(v.Value) != 0 {
		accessKey = string(v.Value)
	}
	if v, ok := flags[connection.OPTION_SECRET_KEY]; ok && len(v.Value) != 0 {
		secretKey = string(v.Value)
	}
	if accessKey != "" || secretKey != "" {
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(accessKey, secretKey))
	}

	for _, opt := range []string{connection.OPTION_ORGANIZATION_ID, connection.OPTION_PROJECT_ID} {
		if v, ok := flags[opt]; ok && len(v.Value) != 0 {
			conf.Options[opt] = string(v.Value)
		}
	}

	for _, opt := range []string{connection.OPTION_ZONES, connection.OPTION_REGIONS} {
		if v, ok := flags[opt]; ok && len(v.Array) != 0 {
			vals := make([]string, 0, len(v.Array))
			for i := range v.Array {
				vals = append(vals, string(v.Array[i].Value))
			}
			conf.Options[opt] = strings.Join(vals, ",")
		}
	}

	profile := ""
	if v, ok := flags[connection.OPTION_PROFILE]; ok && len(v.Value) != 0 {
		profile = string(v.Value)
	}
	// Read the Scaleway CLI config here, on the machine that runs the CLI,
	// so the API key and its endpoints travel with the inventory.
	if err := connection.ApplyCLIProfile(conf, profile); err != nil {
		return nil, err
	}

	asset := &inventory.Asset{
		Name:        "Scaleway",
		Connections: []*inventory.Config{conf},
	}

	return &plugin.ParseCLIRes{Asset: asset}, nil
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
		Id:    conn.ID(),
		Name:  conn.Name(),
		Asset: req.Asset,
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.ScalewayConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewScalewayConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.ScalewayConnection), nil
}

func (s *Service) detect(asset *inventory.Asset, conn *connection.ScalewayConnection) {
	asset.Id = conn.Conf.Type
	asset.Platform = conn.PlatformInfo()
	asset.PlatformIds = []string{conn.Identifier()}
	// Replace only the generic CLI default; an inventory-supplied name wins.
	if asset.Name == "" || asset.Name == "Scaleway" {
		asset.Name = "Scaleway organization " + conn.OrganizationID()
	}
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
