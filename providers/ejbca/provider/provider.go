// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"fmt"
	"os"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/ejbca/connection"
	"go.mondoo.com/mql/providers/ejbca/resources"
)

const (
	DefaultConnectionType = "ejbca"
)

type Service struct {
	*plugin.Service
}

func Init() *Service {
	return &Service{
		Service: plugin.NewService(),
	}
}

// flagOrEnv returns the value of a string flag, or fallback when the flag is
// not set.
func flagOrEnv(flags map[string]*llx.Primitive, name string, fallback string) string {
	if x, ok := flags[name]; ok && len(x.Value) != 0 {
		return string(x.Value)
	}
	return fallback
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

	if len(req.Args) != 0 {
		// Resolve here, so that a malformed address fails before anything
		// connects.
		if _, _, err := connection.APIRoot(req.Args[0]); err != nil {
			return nil, err
		}
		conf.Options[connection.OptionURL] = req.Args[0]
	}

	if x, ok := flags["insecure"]; ok {
		if v, isBool := x.RawData().Value.(bool); isBool && v {
			conf.Insecure = true
		}
	}

	// The files are read here, on the machine that runs the CLI: the
	// certificate travels in the inventory, the key as a credential.
	if path := flagOrEnv(flags, "client-cert", connection.EnvironmentClientCertificate()); path != "" {
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("cannot read the client certificate: %w", err)
		}
		conf.Options[connection.OptionClientCertificate] = string(pem)
	}
	if path := flagOrEnv(flags, "client-key", connection.EnvironmentClientKey()); path != "" {
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("cannot read the client key: %w", err)
		}
		conf.Credentials = append(conf.Credentials, vault.NewPrivateKeyCredential("", pem, ""))
	}
	if path := flagOrEnv(flags, "ca-cert", connection.EnvironmentCACertificate()); path != "" {
		pem, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("cannot read the CA certificate: %w", err)
		}
		conf.Options[connection.OptionCACertificate] = string(pem)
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
		Root:      "ejbca",
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.EjbcaConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewEjbcaConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.EjbcaConnection), nil
}

func (s *Service) detect(asset *inventory.Asset, conn *connection.EjbcaConnection) error {
	// Listing the CAs needs a login EJBCA accepts, so a certificate that is
	// none, or an instance without the REST API, fails here once and not on
	// every field of a scan.
	if err := conn.Get(context.Background(), "/v1/ca", nil); err != nil {
		switch {
		case connection.IsUnauthenticated(err):
			err = fmt.Errorf("EJBCA on %s did not accept the client certificate as a login: %w", conn.Host(), err)
		case connection.IsDisabled(err):
			err = fmt.Errorf("EJBCA on %s has the REST API \"REST Certificate Management\" switched off (System Configuration, Protocol Configuration): %w", conn.Host(), err)
		case connection.IsForbidden(err):
			err = fmt.Errorf("the client certificate is not a member of a role that may read EJBCA on %s: %w", conn.Host(), err)
		}
		return connection.Classify(err)
	}

	if asset.Name == "" {
		asset.Name = "EJBCA " + conn.Host()
	}
	asset.Platform = connection.NewInstancePlatform(conn.Host())
	asset.PlatformIds = []string{connection.NewInstanceIdentifier(conn.Host())}
	return nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
