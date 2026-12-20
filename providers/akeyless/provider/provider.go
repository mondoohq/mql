// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"net/url"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/akeyless/connection"
	"go.mondoo.com/mql/providers/akeyless/resources"
)

const (
	DefaultConnectionType = "akeyless"

	// PlatformIDAkeylessAccount is the platform ID prefix of an Akeyless account.
	PlatformIDAkeylessAccount = "//platformid.api.mondoo.app/runtime/akeyless/account/"
	// PlatformIDAkeylessAccessID is the platform ID prefix used when the
	// account ID cannot be read, keyed by the access ID instead.
	PlatformIDAkeylessAccessID = "//platformid.api.mondoo.app/runtime/akeyless/accessid/"
	// PlatformIDAkeylessGateway is the platform ID prefix used when neither
	// the account ID nor an access ID is known, keyed by the API address.
	PlatformIDAkeylessGateway = "//platformid.api.mondoo.app/runtime/akeyless/gateway/"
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

	if v, ok := flags[connection.OPTION_ACCESS_ID]; ok && len(v.Value) != 0 {
		conf.Options[connection.OPTION_ACCESS_ID] = string(v.Value)
	}
	if v, ok := flags[connection.OPTION_GATEWAY_URL]; ok && len(v.Value) != 0 {
		conf.Options[connection.OPTION_GATEWAY_URL] = string(v.Value)
	}
	for _, opt := range []string{connection.OPTION_ACCESS_TYPE, connection.OPTION_IDENTITY_TOKEN_FILE, connection.OPTION_K8S_AUTH_CONFIG_NAME} {
		if v, ok := flags[opt]; ok && len(v.Value) != 0 {
			conf.Options[opt] = string(v.Value)
		}
	}
	if v, ok := flags[connection.OPTION_ACCESS_KEY]; ok && len(v.Value) != 0 {
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential("", string(v.Value)))
	}
	if v, ok := flags[connection.OPTION_TOKEN]; ok && len(v.Value) != 0 {
		conf.Credentials = append(conf.Credentials, &vault.Credential{
			Type:   vault.CredentialType_bearer,
			Secret: v.Value,
		})
	}

	return &plugin.ParseCLIRes{
		Asset: &inventory.Asset{
			Name:        "Akeyless",
			Connections: []*inventory.Config{conf},
		},
	}, nil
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
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.AkeylessConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewAkeylessConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.AkeylessConnection), nil
}

// detect names the asset after the account. Reading the account ID needs
// permission to read the account settings; without it the asset is keyed by
// the access ID, or by the API address for a token-only connection.
func (s *Service) detect(asset *inventory.Asset, conn *connection.AkeylessConnection) {
	asset.Platform = &inventory.Platform{}
	connection.PlatformByName("akeyless").Apply(asset.Platform)

	var accountID string
	if settings, err := conn.AccountSettings(context.Background()); err == nil {
		accountID = settings.AccountID
	}

	switch {
	case accountID != "":
		asset.Name = "Akeyless account " + accountID
		asset.PlatformIds = []string{PlatformIDAkeylessAccount + accountID}
	case conn.AccessID() != "":
		asset.Name = "Akeyless access " + conn.AccessID()
		asset.PlatformIds = []string{PlatformIDAkeylessAccessID + conn.AccessID()}
	default:
		host := conn.GatewayURL()
		if u, err := url.Parse(host); err == nil && u.Host != "" {
			host = u.Host
		}
		asset.Name = "Akeyless " + host
		asset.PlatformIds = []string{PlatformIDAkeylessGateway + host}
	}
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
