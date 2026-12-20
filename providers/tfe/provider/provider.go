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
	"go.mondoo.com/mql/providers/tfe/connection"
	"go.mondoo.com/mql/providers/tfe/resources"
)

const (
	DefaultConnectionType = "tfe"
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

	flag := func(name string) string {
		if x, ok := flags[name]; ok && len(x.Value) != 0 {
			return string(x.Value)
		}
		return ""
	}

	// The environment variables are the ones the Terraform provider reads.
	// The token's environment fallback is resolved when connecting, so it is
	// not copied into the inventory.
	if token := flag("token"); token != "" {
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential("", token))
	}
	if hostname := flag("hostname"); hostname != "" {
		conf.Options[connection.OptionHostname] = hostname
	}
	if org := flag("organization"); org != "" {
		conf.Options[connection.OptionOrganization] = org
	}

	discoverTargets := []string{}
	if x, ok := flags["discover"]; ok && len(x.Array) != 0 {
		for i := range x.Array {
			discoverTargets = append(discoverTargets, string(x.Array[i].Value))
		}
	} else {
		discoverTargets = []string{connection.DiscoveryAuto}
	}
	conf.Discover = &inventory.Discovery{Targets: discoverTargets}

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

	runtime, err := s.GetRuntime(conn.ID())
	if err != nil {
		return nil, err
	}

	// Discovered organization assets arrive with their platform set.
	if req.Asset.Platform == nil {
		if err := s.detect(req.Asset, conn, runtime); err != nil {
			return nil, err
		}
	}

	var inv *inventory.Inventory
	if conn.Asset().Connections[0].Discover != nil {
		inv, err = resources.Discover(runtime)
		if err != nil {
			return nil, err
		}
	}

	return &plugin.ConnectRes{
		Id:        conn.ID(),
		Name:      conn.Name(),
		Asset:     req.Asset,
		Inventory: inv,
		Root:      assetRoot(req.Asset.GetPlatform()),
	}, nil
}

// assetRoot returns the resource that roots this asset's tree (ADR 031): an
// organization asset is rooted at its organization, the unscoped connection
// at the instance.
func assetRoot(platform *inventory.Platform) string {
	if platform != nil && platform.Name == connection.PlatformOrganization {
		return "tfe.organization"
	}
	return "tfe"
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.TfeConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewTfeConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.TfeConnection), nil
}

// detect names the asset. A connection scoped with --organization is an
// organization asset. The unscoped connection is a discovery root that emits
// one asset per organization.
func (s *Service) detect(asset *inventory.Asset, conn *connection.TfeConnection, runtime *plugin.Runtime) error {
	if conn.Organization() != "" {
		return resources.DetectOrganization(runtime, asset)
	}
	if asset.Name == "" {
		asset.Name = "HCP Terraform " + conn.Hostname()
	}
	return nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
