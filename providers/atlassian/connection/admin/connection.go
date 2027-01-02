// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package admin

import (
	"context"
	"errors"

	"github.com/ctreminiom/go-atlassian/v2/admin"
	"github.com/ctreminiom/go-atlassian/v2/pkg/infra/models"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/atlassian/connection/shared"
)

const (
	Admin shared.ConnectionType = "admin"
)

type AdminConnection struct {
	plugin.Connection
	Conf   *inventory.Config
	asset  *inventory.Asset
	client *admin.Client
	name   string
	// The organization the API key belongs to, read when connecting.
	organization *models.OrganizationModelScheme
}

func NewConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*AdminConnection, error) {
	// A hosted scan delivers the token as an inventory vault credential; a CLI
	// scan as --admin-token or the env var. See shared.Secret.
	adminToken := shared.Secret(conf, "admin-token", "ATLASSIAN_ADMIN_TOKEN")
	if adminToken == "" {
		return nil, errors.New("you must provide an Atlassian admin token via the ATLASSIAN_ADMIN_TOKEN env or via the --admin-token flag")
	}

	client, err := admin.New(nil)
	if err != nil {
		return nil, err
	}

	client.Auth.SetBearerToken(adminToken)
	client.Auth.SetUserAgent("curl/7.54.0")

	organization, err := readOrganization(client)
	if err != nil {
		return nil, err
	}

	return &AdminConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
		client:     client,
		name:       "admin.atlassian.com",

		organization: organization,
	}, nil
}

// readOrganization returns the organization that the client's API key belongs
// to. An API key is created in one organization and sees only that one. If the
// API returns none or several, there is no single organization to identify the
// asset by, and atlassian.admin.organization can't be resolved either, so that
// is an error.
func readOrganization(client *admin.Client) (*models.OrganizationModelScheme, error) {
	page, response, err := client.Organization.Gets(context.Background(), "")
	if err != nil {
		if response != nil && response.StatusCode == 401 {
			return nil, errors.New("failed to authenticate")
		}
		return nil, errors.New("failed to reach Atlassian Admin: " + err.Error())
	}

	if len(page.Data) == 0 {
		return nil, errors.New("no organization found for this API key")
	}
	if len(page.Data) > 1 {
		return nil, errors.New("unexpectedly received more than 1 organization")
	}
	org := page.Data[0]
	if org == nil || org.ID == "" {
		return nil, errors.New("Atlassian Admin returned an organization without an ID")
	}
	return org, nil
}

// Organization returns the organization that the connection's API key belongs
// to.
func (c *AdminConnection) Organization() *models.OrganizationModelScheme {
	return c.organization
}

func (c *AdminConnection) Name() string {
	return c.name
}

func (c *AdminConnection) Asset() *inventory.Asset {
	return c.asset
}

func (c *AdminConnection) Client() *admin.Client {
	return c.client
}

func (c *AdminConnection) Type() shared.ConnectionType {
	return Admin
}

func (c *AdminConnection) ConnectionType() string {
	return "admin"
}

func (c *AdminConnection) Config() *inventory.Config {
	return c.Conf
}
