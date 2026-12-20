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
	"go.mondoo.com/mql/providers/doppler/connection"
	"go.mondoo.com/mql/providers/doppler/resources"
)

const (
	DefaultConnectionType = "doppler"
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

	token := ""
	if x, ok := flags["token"]; ok && len(x.Value) != 0 {
		token = string(x.Value)
	}
	identity, tokenFile := "", ""
	if x, ok := flags[connection.OptionIdentity]; ok && len(x.Value) != 0 {
		identity = string(x.Value)
	}
	if x, ok := flags[connection.OptionIdentityTokenFile]; ok && len(x.Value) != 0 {
		tokenFile = string(x.Value)
	}
	if identity != "" || tokenFile != "" {
		// Workload identity federation: the token comes from the exchange.
		// DOPPLER_TOKEN in the environment is ignored, a --token flag is an
		// error.
		if token != "" {
			return nil, errors.New("doppler: use either --token or --identity with --identity-token-file, not both")
		}
		if identity == "" || tokenFile == "" {
			return nil, errors.New("doppler: --identity and --identity-token-file must be given together")
		}
		conf.Options[connection.OptionIdentity] = identity
		conf.Options[connection.OptionIdentityTokenFile] = tokenFile
	} else if token == "" {
		token = os.Getenv(connection.TokenEnvVar)
	}
	if token != "" {
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential("", token))
	}

	asset := inventory.Asset{
		Name:        "Doppler",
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

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.DopplerConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewDopplerConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.DopplerConnection), nil
}

// detect identifies the workplace behind the token. GET /v3/me answers for
// every token type, so it also verifies the token.
func (s *Service) detect(asset *inventory.Asset, conn *connection.DopplerConnection) error {
	me, err := conn.Me(context.Background())
	if err != nil {
		return err
	}
	if me.Workplace.Slug == "" {
		return errors.New("doppler: the API token is not associated with a workplace")
	}

	asset.Name = "Doppler Workplace " + me.Workplace.Name
	if me.Workplace.Name == "" {
		asset.Name = "Doppler Workplace " + me.Workplace.Slug
	}
	asset.Platform = connection.NewWorkplacePlatform(me.Workplace.Slug)
	asset.PlatformIds = []string{connection.PlatformIdDopplerWorkplace + me.Workplace.Slug}
	return nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
