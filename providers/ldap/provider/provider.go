// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/ldap/connection"
	"go.mondoo.com/mql/providers/ldap/resources"
)

const (
	DefaultConnectionType = "ldap"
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

	for flag, env := range map[string]string{
		connection.OptionHost:   "LDAP_HOST",
		connection.OptionBindDN: "LDAP_BIND_DN",
		connection.OptionBaseDN: "LDAP_BASE_DN",
		connection.OptionCACert: "LDAP_CA_CERT",
	} {
		value := flagString(flags, flag)
		if value == "" {
			value = os.Getenv(env)
		}
		if value != "" {
			conf.Options[flag] = value
		}
	}
	if conf.Options[connection.OptionHost] == "" && len(req.Args) > 0 {
		conf.Options[connection.OptionHost] = req.Args[0]
	}

	port, err := portFlag(flags[connection.OptionPort])
	if err != nil {
		return nil, err
	}
	if port == 0 {
		if env := os.Getenv("LDAP_PORT"); env != "" {
			port, err = strconv.Atoi(env)
			if err != nil {
				return nil, fmt.Errorf("invalid LDAP_PORT %q", env)
			}
		}
	}
	if port != 0 {
		conf.Options[connection.OptionPort] = strconv.Itoa(port)
	}

	for _, flag := range []string{connection.OptionLDAPS, connection.OptionStartTLS, connection.OptionInsecure} {
		if flagBool(flags, flag) {
			conf.Options[flag] = "true"
		}
	}

	password := flagString(flags, "password")
	if password == "" {
		password = os.Getenv("LDAP_BIND_PASSWORD")
	}
	if password != "" {
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(conf.Options[connection.OptionBindDN], password))
	}

	// Validate early, so a bad flag fails before the connection is attempted.
	if _, err := connection.ParseSettings(conf.Options); err != nil {
		return nil, err
	}

	asset := inventory.Asset{
		Connections: []*inventory.Config{conf},
	}
	return &plugin.ParseCLIRes{Asset: &asset}, nil
}

func flagString(flags map[string]*llx.Primitive, name string) string {
	if x, ok := flags[name]; ok && len(x.Value) != 0 {
		return string(x.Value)
	}
	return ""
}

func flagBool(flags map[string]*llx.Primitive, name string) bool {
	x, ok := flags[name]
	if !ok || x == nil {
		return false
	}
	b, ok := x.RawData().Value.(bool)
	return ok && b
}

// portFlag reads the --port flag, which arrives as an int.
func portFlag(flag *llx.Primitive) (int, error) {
	if flag == nil || len(flag.Value) == 0 {
		return 0, nil
	}
	var port int64
	switch v := flag.RawData().Value.(type) {
	case int64:
		port = v
	case string:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid --port %q", v)
		}
		port = n
	default:
		return 0, fmt.Errorf("--port must be an integer, got %s", flag.Type)
	}
	if port < 0 || port > 65535 {
		return 0, fmt.Errorf("--port must be between 1 and 65535, got %d", port)
	}
	return int(port), nil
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

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.LdapConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewLdapConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.LdapConnection), nil
}

func (s *Service) detect(asset *inventory.Asset, conn *connection.LdapConnection) error {
	addr := conn.Host() + ":" + strconv.Itoa(conn.Port())
	if asset.Name == "" {
		asset.Name = addr
	}
	asset.Platform = &inventory.Platform{}
	connection.PlatformByName("ldap").Apply(asset.Platform)
	asset.Platform.TechnologyUrlSegments = []string{"directory-service", "ldap", "host", conn.Host()}
	asset.PlatformIds = []string{connection.PlatformID(conn.Host(), conn.Port())}
	return nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
