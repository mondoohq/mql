// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// DefaultBaseURL is the root of the PlanetScale API v1.
const DefaultBaseURL = "https://api.planetscale.com/v1"

// Connection option keys and credential user names.
const (
	OptionOrganization = "organization"
	// OptionBaseURL overrides the API endpoint. Tests point it at an
	// httptest server.
	OptionBaseURL = "base-url"
)

// Environment variables read when no flag is given. They match the names the
// pscale CLI and the Terraform provider read.
const (
	EnvServiceTokenID = "PLANETSCALE_SERVICE_TOKEN_ID"
	EnvServiceToken   = "PLANETSCALE_SERVICE_TOKEN"
	EnvOrganization   = "PLANETSCALE_ORG"
)

type PlanetscaleConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset

	organization string
	tokenID      string
	token        string
	baseURL      string
	client       *http.Client
}

func NewPlanetscaleConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*PlanetscaleConnection, error) {
	conn := &PlanetscaleConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		baseURL:    DefaultBaseURL,
		client:     &http.Client{Timeout: 60 * time.Second},
	}
	if u := conf.Options[OptionBaseURL]; u != "" {
		conn.baseURL = strings.TrimSuffix(u, "/")
	}

	conn.tokenID, conn.token = serviceToken(conf)
	if conn.token == "" {
		return nil, llx.Unauthenticated(errors.New("a PlanetScale service token is required (set " + EnvServiceTokenID + " and " + EnvServiceToken + ", or use --token-id and --token)"))
	}

	conn.organization = conf.Options[OptionOrganization]
	if conn.organization == "" {
		conn.organization = os.Getenv(EnvOrganization)
	}
	if conn.organization == "" {
		org, err := conn.soleOrganization(context.Background())
		if err != nil {
			return nil, err
		}
		conn.organization = org
	}
	conf.Options[OptionOrganization] = conn.organization

	return conn, nil
}

// serviceToken returns the service token ID and token. The connection's
// password credential wins over the environment; its user is the token ID.
func serviceToken(conf *inventory.Config) (string, string) {
	for _, cred := range conf.Credentials {
		if cred == nil || len(cred.Secret) == 0 {
			continue
		}
		return cred.User, string(cred.Secret)
	}
	return os.Getenv(EnvServiceTokenID), os.Getenv(EnvServiceToken)
}

// soleOrganization returns the organization the token can see when it can see
// exactly one. A token scoped to several needs --organization.
func (c *PlanetscaleConnection) soleOrganization(ctx context.Context) (string, error) {
	orgs, err := GetPaged[Organization](ctx, c, "/organizations", nil)
	if err != nil {
		err = Classify(err, "read_organization")
		if errors.Is(err, llx.ErrUnauthenticated) {
			// Naming the organization does not help a token that is wrong.
			return "", fmt.Errorf("PlanetScale does not accept the service token: %w", err)
		}
		return "", fmt.Errorf("cannot list PlanetScale organizations, set --organization: %w", err)
	}
	switch len(orgs) {
	case 0:
		return "", errors.New("the service token has access to no PlanetScale organization")
	case 1:
		return orgs[0].Name, nil
	}
	names := make([]string, 0, len(orgs))
	for _, o := range orgs {
		names = append(names, o.Name)
	}
	return "", fmt.Errorf("the service token has access to several PlanetScale organizations (%s), select one with --organization", strings.Join(names, ", "))
}

func (c *PlanetscaleConnection) Name() string {
	return "planetscale"
}

func (c *PlanetscaleConnection) Asset() *inventory.Asset {
	return c.asset
}

// Organization is the name of the organization this connection scans.
func (c *PlanetscaleConnection) Organization() string {
	return c.organization
}
