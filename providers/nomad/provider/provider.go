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
	"go.mondoo.com/mql/providers/nomad/connection"
	"go.mondoo.com/mql/providers/nomad/resources"
)

const (
	DefaultConnectionType = "nomad"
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

	flagString := func(name string) string {
		if x, ok := flags[name]; ok && len(x.Value) != 0 {
			return string(x.Value)
		}
		return ""
	}

	// The address is positional. The connection falls back to NOMAD_ADDR.
	if len(req.Args) > 0 && req.Args[0] != "" {
		conf.Options[connection.OptionAddress] = req.Args[0]
	}
	for opt, flag := range map[string]string{
		connection.OptionRegion:     "region",
		connection.OptionNamespace:  "namespace",
		connection.OptionCACert:     "ca-cert",
		connection.OptionClientCert: "client-cert",
		connection.OptionClientKey:  "client-key",
		connection.OptionTLSServer:  "tls-server-name",
	} {
		if v := flagString(flag); v != "" {
			conf.Options[opt] = v
		}
	}
	if x, ok := flags["insecure"]; ok {
		if v, isBool := x.RawData().Value.(bool); isBool && v {
			conf.Options[connection.OptionInsecure] = "true"
		}
	}
	// The token travels as a credential, never as an option.
	if token := flagString("token"); token != "" {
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
		detect(req.Asset, conn)
	}

	return &plugin.ConnectRes{
		Id:    conn.ID(),
		Name:  conn.Name(),
		Asset: req.Asset,
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.NomadConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewNomadConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.NomadConnection), nil
}

// detect describes the asset. The version and region come from the agent
// when the token may read it (agent:read); without that the asset still
// connects, named by its address.
func detect(asset *inventory.Asset, conn *connection.NomadConnection) {
	version, region := "", conn.Region()
	if info, err := conn.AgentInfo(); err == nil {
		version = info.Version
		if region == "" {
			region = info.Region
		}
	}
	if asset.Name == "" {
		asset.Name = "Nomad " + conn.Host()
		if region != "" {
			asset.Name += " (" + region + ")"
		}
	}
	asset.Platform = connection.NewNomadPlatform(conn.Host(), version)
	asset.PlatformIds = conn.PlatformIDs()
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
