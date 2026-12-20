// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/vcd/connection"
	"go.mondoo.com/mql/providers/vcd/resources"
)

const ConnectionType = "vcd"

// Environment variables, named as terraform-provider-vcd names them.
const (
	EnvURL                = "VCD_URL"
	EnvUser               = "VCD_USER"
	EnvPassword           = "VCD_PASSWORD"
	EnvSysOrg             = "VCD_SYS_ORG"
	EnvOrg                = "VCD_ORG"
	EnvAllowUnverifiedSSL = "VCD_ALLOW_UNVERIFIED_SSL"
)

// hostFromURL returns the host of a VCD_URL value. The Terraform provider
// takes the API URL (https://vcd.example.com/api); the --host flag takes only
// the host, and the connection always talks HTTPS to its /api path.
func hostFromURL(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Host
}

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

	conn := &inventory.Config{
		Type:    req.Connector,
		Options: make(map[string]string),
	}

	flag := func(name string) string {
		if x, ok := flags[name]; ok && len(x.Value) != 0 {
			return string(x.Value)
		}
		return ""
	}

	// The environment variables are the ones VMware's Terraform provider
	// (terraform-provider-vcd) reads. A flag always wins over them.
	user := flag("user")
	if user == "" {
		user = os.Getenv(EnvUser)
	}
	if user == "" {
		return nil, errors.New("a VMware Cloud Director user is required, pass --user or set " + EnvUser)
	}
	conn.Options["user"] = user

	password := flag("password")
	if password == "" {
		password = os.Getenv(EnvPassword)
	}
	if password != "" {
		conn.Credentials = append(conn.Credentials, vault.NewPasswordCredential(user, password))
	}

	conn.Host = flag("host")
	if conn.Host == "" {
		conn.Host = hostFromURL(os.Getenv(EnvURL))
	}
	if conn.Host == "" {
		return nil, errors.New("a VMware Cloud Director host is required, pass --host or set " + EnvURL)
	}

	// The organization is the one the user signs in to, which the Terraform
	// provider calls sysorg and falls back to org for.
	organization := flag("organization")
	if organization == "" {
		organization = os.Getenv(EnvSysOrg)
	}
	if organization == "" {
		organization = os.Getenv(EnvOrg)
	}
	if organization != "" {
		conn.Options["organization"] = organization
	}

	if x, ok := flags["insecure"]; ok {
		if v, ok := x.RawData().Value.(bool); ok {
			conn.Insecure = v
		}
	}
	// A bool flag arrives as false whether it was left out or passed as
	// --insecure=false, so VCD_ALLOW_UNVERIFIED_SSL=true enables insecure mode
	// unless the flag is true. This is the one variable a flag cannot override.
	if !conn.Insecure {
		if v, err := strconv.ParseBool(os.Getenv(EnvAllowUnverifiedSSL)); err == nil {
			conn.Insecure = v
		}
	}

	asset := inventory.Asset{
		Connections: []*inventory.Config{conn},
	}

	return &plugin.ParseCLIRes{Asset: &asset}, nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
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

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.VcdConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]

	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewVcdConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.VcdConnection), nil
}

func (s *Service) detect(asset *inventory.Asset, conn *connection.VcdConnection) error {
	asset.Name = conn.Conf.Host

	c := conn.Client()
	vcdVersion, err := c.Client.GetVcdFullVersion()
	if err != nil {
		return err
	}

	digits := vcdVersion.Version.Segments()

	asset.Platform = &inventory.Platform{
		Title:   "VMware Cloud Director " + conn.Conf.Host,
		Version: fmt.Sprintf("%d.%d.%d", digits[0], digits[1], digits[2]),
		Build:   strconv.Itoa(digits[3]),
		Labels: map[string]string{
			"vcd.vmware.com/api-version": c.Client.APIVersion,
		},
	}
	PlatformByName("vcd").Apply(asset.Platform)

	// TODO: Add platform IDs
	asset.PlatformIds = []string{"//platformid.api.mondoo.app/runtime/vcd/host/" + conn.Conf.Host}
	return nil
}
