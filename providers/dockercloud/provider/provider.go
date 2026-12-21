// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"os"

	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/dockercloud/connection"
	"go.mondoo.com/mql/providers/dockercloud/resources"
)

const (
	DefaultConnectionType = "dockercloud"
)

type Service struct {
	*plugin.Service
}

func Init() *Service {
	return &Service{
		Service: plugin.NewService(),
	}
}

func flagValue(flags map[string]*llx.Primitive, name string) string {
	if x, ok := flags[name]; ok && len(x.Value) != 0 {
		return string(x.Value)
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

	org := flagValue(flags, "organization")
	if org == "" {
		org = os.Getenv(connection.EnvOrganization)
	}
	if org != "" {
		conf.Options[connection.OptionOrganization] = org
	}

	// Resolve here, on the machine that runs the CLI and holds the
	// `docker login` sign-in, so the credentials travel with the inventory.
	creds, err := connection.ResolveCredentials(flagValue(flags, "user"), flagValue(flags, "token"))
	if err != nil {
		return nil, err
	}
	if creds.Secret != "" {
		log.Debug().Str("source", creds.Source).Msg("dockercloud> using Docker Hub credentials")
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(creds.Username, creds.Secret))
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

	if req.Asset.Platform == nil {
		s.detect(req.Asset, conn)
	}

	return &plugin.ConnectRes{
		Id:    conn.ID(),
		Name:  conn.Name(),
		Asset: req.Asset,
		Root:  "dockercloud",
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.DockercloudConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewDockercloudConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.DockercloudConnection), nil
}

// detect names the asset after the namespace it covers: the organization when
// one is set, otherwise the authenticated account.
func (s *Service) detect(asset *inventory.Asset, conn *connection.DockercloudConnection) {
	if org := conn.Organization(); org != "" {
		asset.Platform = connection.NewOrganizationPlatform(org)
		asset.PlatformIds = []string{connection.OrganizationPlatformID(org)}
		if asset.Name == "" {
			asset.Name = "Docker organization " + org
		}
		return
	}
	asset.Platform = connection.NewAccountPlatform(conn.Username())
	asset.PlatformIds = []string{connection.AccountPlatformID(conn.Username())}
	if asset.Name == "" {
		asset.Name = "Docker account " + conn.Username()
	}
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
