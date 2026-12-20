// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/okta/connection"
	"go.mondoo.com/mql/providers/okta/resources"
)

const ConnectionType = "okta"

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
		Options: make(map[string]string),
	}

	// Service app credentials are the alternative to an API token. An SSWS
	// token carries the full privileges of the admin who minted it, so orgs
	// that require least privilege authenticate a scoped service app with a
	// private key JWT instead. The environment variable names match the ones
	// the Okta Terraform provider and the Okta Go SDK read, so an org that
	// already configures either does not need a second set.
	settings, err := defaultSettingsSources.resolveSettings(flags)
	if err != nil {
		return nil, err
	}

	switch settings.authorizationMode {
	case authModePrivateKey:
		// The value is either the PEM itself or a path to it, matching how the
		// Okta Terraform provider accepts the same argument.
		cred, err := privateKeyCredential(settings.privateKey)
		if err != nil {
			return nil, err
		}
		conf.Credentials = append(conf.Credentials, cred)
		conf.Options["client-id"] = settings.clientID
		conf.Options["private-key-id"] = settings.privateKeyID
		conf.Options["scopes"] = settings.scopes
	default:
		conf.Credentials = append(conf.Credentials, vault.NewPasswordCredential("", settings.token))
	}
	conf.Options["organization"] = settings.organization

	asset := inventory.Asset{
		Connections: []*inventory.Config{conf},
	}

	return &plugin.ParseCLIRes{Asset: &asset}, nil
}

// privateKeyCredential accepts the service app's key either as the PEM itself
// or as a path to a file holding it, matching how the Okta Terraform provider
// reads the same argument. A value that starts a PEM block is taken literally;
// anything else is read from disk.
func privateKeyCredential(value string) (*vault.Credential, error) {
	if strings.HasPrefix(strings.TrimSpace(value), "-----BEGIN") {
		return vault.NewPrivateKeyCredential("", []byte(value), ""), nil
	}

	cred, err := vault.NewPrivateKeyCredentialFromPath("", value, "")
	if err != nil {
		return nil, errors.Join(errors.New("failed to read okta private key from "+value), err)
	}
	return cred, nil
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

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*connection.OktaConnection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	asset := req.Asset
	conf := asset.Connections[0]
	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		conn, err := connection.NewOktaConnection(connId, asset, conf)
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

		asset.Connections[0].Id = connId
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

	return runtime.Connection.(*connection.OktaConnection), nil
}

func (s *Service) detect(asset *inventory.Asset, conn *connection.OktaConnection) error {
	asset.Name = "Okta Organization " + conn.OrganizationID()
	asset.Platform = &inventory.Platform{
		Name:                  "okta-org",
		Family:                []string{"okta"},
		Kind:                  "api",
		Title:                 "Okta Organization",
		Runtime:               "okta",
		TechnologyUrlSegments: []string{"saas", "okta", "org"},
	}

	id, err := conn.Identifier()
	if err != nil {
		return err
	}
	asset.PlatformIds = []string{"//platformid.api.mondoo.app/runtime/okta/organization/" + id}
	return nil
}
