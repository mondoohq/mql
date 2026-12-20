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
	"go.mondoo.com/mql/providers/tencentcloud/connection"
	"go.mondoo.com/mql/providers/tencentcloud/resources"
)

const (
	DefaultConnectionType = "tencentcloud"
)

type Service struct {
	*plugin.Service
}

func Init() *Service {
	return &Service{
		Service: plugin.NewService(),
	}
}

// stringFlag reads a string CLI flag, falling back to the given environment
// variables in order.
func stringFlag(flags map[string]*llx.Primitive, name string, envs ...string) string {
	if x, ok := flags[name]; ok && len(x.Value) != 0 {
		return string(x.Value)
	}
	for _, e := range envs {
		if v := os.Getenv(e); v != "" {
			return v
		}
	}
	return ""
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

	// Workload identity federation replaces the static key. Its flags and a
	// static key on the command line are an error; a static key in the
	// environment is not read.
	federated := false
	for _, name := range []string{connection.OptionOIDCProviderID, connection.OptionRoleArn, connection.OptionIdentityTokenFile} {
		if v := stringFlag(flags, name); v != "" {
			conf.Options[name] = v
			federated = true
		}
	}
	if federated {
		for _, name := range []string{"secret-id", "secret-key", "security-token"} {
			if stringFlag(flags, name) != "" {
				return nil, errors.New("tencentcloud: --" + name + " cannot be combined with --" +
					connection.OptionOIDCProviderID + ", --" + connection.OptionRoleArn + " or --" + connection.OptionIdentityTokenFile)
			}
		}
	}

	if v := stringFlag(flags, "secret-id", connection.EnvSecretID); v != "" && !federated {
		conf.Options[connection.OptionSecretID] = v
	}
	if v := stringFlag(flags, "region", connection.EnvRegion); v != "" {
		conf.Options[connection.OptionRegion] = v
	}
	if v := stringFlag(flags, "regions"); v != "" {
		conf.Options[connection.OptionRegions] = v
	}

	// The SecretKey and security token are secrets: carry them through the
	// credential vault rather than the plaintext options map.
	if v := stringFlag(flags, "secret-key", connection.EnvSecretKey); v != "" && !federated {
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential("", v))
	}
	if v := stringFlag(flags, "security-token", connection.EnvSecurityToken); v != "" && !federated {
		conf.Credentials = append(conf.Credentials, &vault.Credential{
			Type:   vault.CredentialType_bearer,
			Secret: []byte(v),
		})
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

	// Detection only runs when the asset carries no platform yet.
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

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.TencentcloudConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewTencentcloudConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.TencentcloudConnection), nil
}

func (s *Service) detect(asset *inventory.Asset, conn *connection.TencentcloudConnection) error {
	id, err := conn.Identify()
	if err != nil {
		return err
	}

	asset.Id = "tencentcloud/" + id.OwnerUin
	asset.Name = "Tencent Cloud account " + id.OwnerUin
	asset.Platform = connection.NewAccountPlatform(id.OwnerUin)
	asset.PlatformIds = []string{connection.AccountIdentifier(id.OwnerUin)}
	return nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
