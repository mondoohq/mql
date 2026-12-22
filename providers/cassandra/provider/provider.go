// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"strconv"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/cassandra/connection"
	"go.mondoo.com/mql/providers/cassandra/resources"
)

const (
	DefaultConnectionType = "cassandra"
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

	if len(req.Args) > 0 {
		conf.Host = req.Args[0]
	}
	if h := flagString("host"); h != "" {
		conf.Host = h
	}

	if v := flagString("tls-ca"); v != "" {
		conf.Options["tls-ca"] = v
	}
	for _, name := range []string{"tls", "tls-insecure"} {
		if x, ok := flags[name]; ok && x.RawData().Value == true {
			conf.Options[name] = "true"
		}
	}
	if x, ok := flags["port"]; ok {
		if p, ok := x.RawData().Value.(int64); ok && p != 0 {
			conf.Options["port"] = strconv.FormatInt(p, 10)
		}
	}

	if user := flagString("user"); user != "" || flagString("password") != "" {
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(user, flagString("password")))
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
		if err := s.detect(req.Asset, conn); err != nil {
			return nil, err
		}
	}

	return &plugin.ConnectRes{
		Id:    conn.ID(),
		Name:  conn.Name(),
		Asset: req.Asset,
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.CassandraConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		var conn *connection.CassandraConnection
		var err error

		switch conf.Type {
		default:
			conn, err = connection.NewCassandraConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.CassandraConnection), nil
}

func (s *Service) detect(asset *inventory.Asset, conn *connection.CassandraConnection) error {
	session, err := conn.Session()
	if err != nil {
		return err
	}

	var clusterName, releaseVersion, hostID string
	err = session.Query(`SELECT cluster_name, release_version, host_id FROM system.local`).
		Scan(&clusterName, &releaseVersion, &hostID)
	if err != nil {
		return err
	}

	clusterID := hostID
	if clusterID == "" {
		clusterID = conn.ServerID()
	}

	isScylla, err := conn.IsScyllaDB()
	if err != nil {
		return err
	}
	product, name, version := connection.ProductCassandra, "Cassandra", releaseVersion
	if isScylla {
		// release_version is the Cassandra release ScyllaDB is compatible with,
		// so it is no stand-in for a version the role may not read.
		product, name = connection.ProductScyllaDB, "ScyllaDB"
		version, err = conn.ScyllaDBVersion()
		if err != nil {
			log.Warn().Err(err).Msg("cassandra> cannot read the ScyllaDB version from system.versions")
			version = ""
		}
	}

	id := connection.NewCassandraClusterIdentifier(clusterID)
	asset.Id = id
	asset.Name = name + " " + clusterName
	asset.Platform = connection.NewCassandraClusterPlatform(clusterID, product)
	asset.Platform.Version = version
	asset.PlatformIds = []string{id}
	return nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
