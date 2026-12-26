// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"fmt"
	"net/url"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/cloudfoundry/connection"
	"go.mondoo.com/mql/providers/cloudfoundry/resources"
)

const (
	DefaultConnectionType = "cloudfoundry"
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
		conf.Options[connection.OptionAPI] = req.Args[0]
	}

	if x, ok := flags["insecure"]; ok {
		if v, isBool := x.RawData().Value.(bool); isBool && v {
			conf.Insecure = true
		}
	}

	// A flag wins over the environment, and a token over a client.
	token := flagOrEnv(flags, "token", "")
	clientID := flagOrEnv(flags, "client-id", "")
	clientSecret := flagOrEnv(flags, "client-secret", "")
	if token == "" && clientID == "" {
		token = connection.EnvironmentToken()
	}
	if token == "" {
		if clientID == "" {
			clientID = connection.EnvironmentClientID()
		}
		if clientSecret == "" {
			clientSecret = connection.EnvironmentClientSecret()
		}
	}
	switch {
	case token != "":
		conf.Credentials = append(conf.Credentials, &vault.Credential{Type: vault.CredentialType_bearer, Secret: []byte(token)})
	case clientID != "" && clientSecret != "":
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential(clientID, clientSecret))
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
		Root:      "cloudfoundry",
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.CloudfoundryConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewCloudfoundryConnection(connId, asset, conf)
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

	return runtime.Connection.(*connection.CloudfoundryConnection), nil
}

func (s *Service) detect(asset *inventory.Asset, conn *connection.CloudfoundryConnection) error {
	ctx := context.Background()
	// The root document needs no login and says whether this is a Cloud
	// Controller with the v3 API.
	var root struct {
		Links struct {
			V3 *struct {
				Href string `json:"href"`
			} `json:"cloud_controller_v3"`
		} `json:"links"`
	}
	if err := conn.GetRoot(ctx, &root); err != nil {
		return connection.Classify(fmt.Errorf("%s does not answer as a Cloud Foundry API: %w", conn.Host(), err))
	}
	if root.Links.V3 == nil {
		return fmt.Errorf("%s does not answer as a Cloud Foundry API with version 3 of the Cloud Controller API", conn.Host())
	}

	// One small read with the login, so that a token the API does not
	// accept fails here once and not on every field of a scan.
	if err := conn.Get(ctx, "/v3/organizations", url.Values{"per_page": {"1"}}, nil); err != nil {
		if connection.IsUnauthenticated(err) {
			err = fmt.Errorf("Cloud Foundry on %s did not accept the login: %w", conn.Host(), err)
		}
		return connection.Classify(err)
	}

	if asset.Name == "" {
		asset.Name = "Cloud Foundry " + conn.Host()
	}
	asset.Platform = connection.NewFoundationPlatform(conn.Host())
	asset.PlatformIds = []string{connection.NewFoundationIdentifier(conn.Host())}
	return nil
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	return nil, errors.New("mock connect not yet implemented")
}
