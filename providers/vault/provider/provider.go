// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/vault/connection"
	"go.mondoo.com/mql/providers/vault/resources"
)

const (
	DefaultConnectionType = "vault"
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

	// The address is positional, like other providers that target one server.
	// The connection falls back to VAULT_ADDR when it is not given.
	if len(req.Args) > 0 && req.Args[0] != "" {
		conf.Options[connection.OptionAddress] = req.Args[0]
	}
	if ns := flagString("namespace"); ns != "" {
		conf.Options[connection.OptionNamespace] = ns
	}
	if ca := flagString("ca-cert"); ca != "" {
		conf.Options[connection.OptionCACert] = ca
	}
	if x, ok := flags["insecure"]; ok {
		if v, isBool := x.RawData().Value.(bool); isBool && v {
			conf.Options[connection.OptionInsecure] = "true"
		}
	}
	for opt, flag := range map[string]string{
		connection.OptionAuthMethod: "auth-method",
		connection.OptionAuthMount:  "auth-mount",
		connection.OptionRole:       "role",
		connection.OptionJWTFile:    "jwt-file",
	} {
		if v := flagString(flag); v != "" {
			conf.Options[opt] = v
		}
	}

	// The password credential carries the secret of the auth method: the
	// token, or the AppRole role ID and secret ID.
	token, roleID, secretID := flagString("token"), flagString("role-id"), flagString("secret-id")
	method := strings.ToLower(conf.Options[connection.OptionAuthMethod])
	switch {
	case method == "" || method == connection.AuthMethodToken:
		if roleID != "" || secretID != "" {
			return nil, errors.New("--role-id and --secret-id need --auth-method approle")
		}
		if token != "" {
			conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential("", token))
		}
	case token != "":
		return nil, fmt.Errorf("--token cannot be combined with --auth-method %s, which logs in to get a token", method)
	case method == connection.AuthMethodAppRole:
		if roleID != "" || secretID != "" {
			conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(roleID, secretID))
		}
	case roleID != "" || secretID != "":
		return nil, fmt.Errorf("--role-id and --secret-id belong to --auth-method approle, not %s", method)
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

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.VaultConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewVaultConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.VaultConnection), nil
}

// detect describes the asset. A cluster is identified by the cluster id Vault
// reports, so two addresses of one cluster are one asset, and by its address,
// so a sealed scan lands on the same asset. A namespace is an asset of its own.
func detect(asset *inventory.Asset, conn *connection.VaultConnection) {
	key := conn.ClusterKey()
	health := conn.Health()

	// Keep a name the user gave the asset.
	if asset.Name == "" {
		asset.Name = "Vault " + key
		if health.ClusterName != "" {
			asset.Name = "Vault " + health.ClusterName
		}
		if ns := conn.Client().Namespace(); ns != "" {
			asset.Name += " (" + ns + ")"
		}
	}
	// `asset.version` is the cross-provider way to ask for a version, and
	// every root carries `asset` (ADR 031).
	asset.Platform = connection.NewVaultPlatform(key, health.Version)
	asset.PlatformIds = conn.PlatformIDs()
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
