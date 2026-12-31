// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/digicert/connection"
	"go.mondoo.com/mql/providers/digicert/resources"
)

const (
	DefaultConnectionType = "digicert"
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

	region := ""
	if x, ok := flags["region"]; ok && len(x.Value) != 0 {
		region = string(x.Value)
	}
	if region == "" {
		region = connection.EnvironmentRegion()
	}
	// Resolve here, on the machine that runs the CLI, so that the inventory
	// names the instance and a typo fails before anything connects.
	region, err := connection.NormalizeRegion(region)
	if err != nil {
		return nil, err
	}
	conf.Options[connection.OptionRegion] = region

	apiKey := ""
	if x, ok := flags["api-key"]; ok && len(x.Value) != 0 {
		apiKey = string(x.Value)
	}
	if apiKey == "" {
		apiKey = connection.EnvironmentAPIKey()
	}
	if apiKey != "" {
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential("", apiKey))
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

	return &plugin.ConnectRes{
		Id:        conn.ID(),
		Name:      conn.Name(),
		Asset:     req.Asset,
		Inventory: nil,
		Root:      "digicert",
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.DigicertConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		var conn *connection.DigicertConnection
		var err error

		switch conf.Type {
		default:
			conn, err = connection.NewDigicertConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.DigicertConnection), nil
}

func (s *Service) detect(asset *inventory.Asset, conn *connection.DigicertConnection) error {
	// The account behind the key names the asset. An unknown key fails here,
	// so a scan with a wrong key or the wrong region reports it once.
	var account struct {
		ID                      int64  `json:"id"`
		PrimaryOrganizationName string `json:"primary_organization_name"`
	}
	if err := conn.Get(context.Background(), "/account", nil, &account); err != nil {
		if connection.IsInvalidKey(err) {
			err = fmt.Errorf("the API key is not valid on the %q CertCentral instance (an account exists on one of: %s): %w",
				conn.Region(), strings.Join(connection.Regions(), ", "), err)
		}
		return connection.Classify(err)
	}
	if account.ID == 0 {
		return llx.MalformedData(errors.New("digicert API /account: the response has no account id"))
	}

	if asset.Name == "" {
		asset.Name = "DigiCert account " + strconv.FormatInt(account.ID, 10)
		if account.PrimaryOrganizationName != "" {
			asset.Name = "DigiCert account " + account.PrimaryOrganizationName
		}
	}
	asset.Platform = connection.NewAccountPlatform(conn.Region(), account.ID)
	asset.PlatformIds = []string{connection.NewAccountIdentifier(conn.Region(), account.ID)}
	return nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
