// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/twilio/connection"
	"go.mondoo.com/mql/providers/twilio/resources"
)

const (
	DefaultConnectionType = "twilio"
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

	if x, ok := flags[connection.OptionAccountSid]; ok && len(x.Value) != 0 {
		conf.Options[connection.OptionAccountSid] = string(x.Value)
	}
	if x, ok := flags[connection.OptionAPIKey]; ok && len(x.Value) != 0 {
		conf.Options[connection.OptionAPIKey] = string(x.Value)
	}

	// The secret goes into a password credential, never into the options: the
	// API key's secret when an API key is set, the auth token otherwise.
	secretFlag := "auth-token"
	if conf.Options[connection.OptionAPIKey] != "" {
		secretFlag = "api-secret"
	}
	if x, ok := flags[secretFlag]; ok && len(x.Value) != 0 {
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential("", string(x.Value)))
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
		s.detect(req.Asset, conn)
	}

	return &plugin.ConnectRes{
		Id:        conn.ID(),
		Name:      conn.Name(),
		Asset:     req.Asset,
		Inventory: nil,
		Root:      "twilio",
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.TwilioConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewTwilioConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.TwilioConnection), nil
}

// detect names the asset after the account. A Standard API key may not read
// the account record, so the account SID stands in for the name when the
// lookup is refused.
func (s *Service) detect(asset *inventory.Asset, conn *connection.TwilioConnection) {
	sid := conn.AccountSid()
	asset.Name = "Twilio account " + sid
	var account struct {
		FriendlyName string `json:"friendly_name"`
	}
	if err := conn.Get(context.Background(), connection.HostAPI, conn.AccountPath(".json"), &account); err != nil {
		log.Debug().Err(err).Msg("twilio> could not read the account name")
	} else if account.FriendlyName != "" {
		asset.Name = account.FriendlyName
	}

	asset.Platform = connection.NewTwilioAccountPlatform(sid)
	asset.PlatformIds = []string{connection.NewTwilioAccountIdentifier(sid)}
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
