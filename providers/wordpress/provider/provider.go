// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"net/url"
	"path/filepath"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/wordpress/connection"
	"go.mondoo.com/mql/providers/wordpress/resources"
)

const (
	DefaultConnectionType = "wordpress"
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
	conf := &inventory.Config{
		Type:    req.Connector,
		Options: map[string]string{},
	}
	if len(req.Args) > 0 {
		site, err := connection.ParseSiteURL(req.Args[0])
		if err != nil {
			return nil, err
		}
		conf.Options[connection.OptionURL] = site.String()
		conf.Host = site.Host
	}
	if root := stringFlag(req.Flags, connection.OptionPath); root != "" {
		// --path . means the directory mql runs in.
		abs, err := filepath.Abs(root)
		if err != nil {
			return nil, err
		}
		conf.Options[connection.OptionPath] = filepath.ToSlash(abs)
	}
	if insecure, ok := boolFlag(req.Flags, connection.OptionInsecure); ok && insecure {
		conf.Options[connection.OptionInsecure] = "true"
	}

	// The application password is a secret, so it travels as a credential
	// rather than as an option. Options are recorded with the asset;
	// credentials are not.
	user := stringFlag(req.Flags, "user")
	secret := stringFlag(req.Flags, "application-password")
	if user != "" || secret != "" {
		conf.Credentials = append(conf.Credentials, &vault.Credential{
			Type:   vault.CredentialType_password,
			User:   user,
			Secret: []byte(secret),
		})
	}

	asset := inventory.Asset{
		Connections: []*inventory.Config{conf},
	}

	return &plugin.ParseCLIRes{Asset: &asset}, nil
}

func stringFlag(flags map[string]*llx.Primitive, name string) string {
	if flag, ok := flags[name]; ok && flag != nil {
		return string(flag.Value)
	}
	return ""
}

// boolFlag reads a bool flag. It reports false for ok when the flag is absent
// or is not a bool.
func boolFlag(flags map[string]*llx.Primitive, name string) (value bool, ok bool) {
	flag, found := flags[name]
	if !found || flag == nil || len(flag.Value) == 0 {
		return false, false
	}
	value, ok = flag.RawData().Value.(bool)
	return value, ok
}

// Connect connects to a live site. It reads the site through the WordPress
// REST API and a few public pages; a recording carries what they do not
// serve.
func (s *Service) Connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	if req == nil || req.Asset == nil {
		return nil, errors.New("no connection data provided")
	}
	conn, err := s.connect(req, callback)
	if err != nil {
		return nil, err
	}
	// Without an address the connection serves a recording: mql run wordpress
	// --use-recording connects with the recorded asset, which names no site.
	// Without a recording either, every field says to give the address.
	switch {
	case req.Asset.Platform != nil:
	case conn.Site() == nil:
		detect(req.Asset, "")
	default:
		detect(req.Asset, siteKey(conn.Site()))
		if v := conn.Fields()["version"]; v.Err == nil {
			req.Asset.Platform.Version, _ = v.Value.(string)
		}
	}

	return &plugin.ConnectRes{
		Id:    conn.ID(),
		Name:  conn.Name(),
		Asset: req.Asset,
	}, nil
}

// MockConnect connects the provider to a recorded asset. Every field value is
// read from the recording.
func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	if req == nil || req.Asset == nil {
		return nil, errors.New("no connection data provided")
	}

	asset := &inventory.Asset{
		Mrn:         req.Asset.Mrn,
		Name:        req.Asset.Name,
		PlatformIds: req.Asset.PlatformIds,
		Platform:    req.Asset.Platform,
		Connections: []*inventory.Config{{
			Type: "mock",
		}},
	}
	if asset.Platform == nil {
		detect(asset, "")
	}

	conn, err := s.connect(&plugin.ConnectReq{
		Features:     req.Features,
		Upstream:     req.Upstream,
		Asset:        asset,
		HasRecording: true,
	}, callback)
	if err != nil {
		return nil, err
	}

	return &plugin.ConnectRes{
		Id:    conn.ID(),
		Name:  conn.Name(),
		Asset: asset,
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.WordpressConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewWordpressConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.WordpressConnection), nil
}

// siteKey names a site by its host and path: two installs on one host, such
// as example.com and example.com/blog, are two sites. The host is
// case-insensitive, the path is not.
func siteKey(site *url.URL) string {
	return strings.ToLower(site.Host) + strings.TrimRight(site.EscapedPath(), "/")
}

// detect sets the platform and platform id of an asset that arrives without
// them. A site without an address is the local site.
func detect(asset *inventory.Asset, key string) {
	if key == "" {
		key = "local"
	}
	asset.Name = "WordPress " + key
	if len(asset.PlatformIds) == 0 {
		asset.PlatformIds = []string{"//platformid.api.mondoo.app/runtime/wordpress/" + key}
	}
	asset.Platform = &inventory.Platform{}
	connection.PlatformByName("wordpress").Apply(asset.Platform)
}
