// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tfe/connection"
	"go.mondoo.com/mql/utils/stringx"
)

// Discover emits one asset per organization the token can read. A connection
// that is already scoped to an organization discovers nothing further.
func Discover(runtime *plugin.Runtime) (*inventory.Inventory, error) {
	conn := tfeConn(runtime)
	in := &inventory.Inventory{Spec: &inventory.InventorySpec{Assets: []*inventory.Asset{}}}

	conf := conn.Asset().Connections[0]
	if conf.Discover == nil || conn.Organization() != "" {
		return in, nil
	}
	if !stringx.ContainsAnyOf(conf.Discover.Targets, connection.DiscoveryAll, connection.DiscoveryAuto, connection.DiscoveryOrganizations) {
		return in, nil
	}

	orgs, err := listOrganizations(runtime)
	if err != nil {
		return nil, err
	}
	for _, org := range orgs {
		in.Spec.Assets = append(in.Spec.Assets, organizationAsset(conf, conn.ID(), conn.Hostname(), org.Name, org.ExternalID))
	}
	return in, nil
}

// organizationAsset clones the connection config and scopes it to one
// organization.
func organizationAsset(conf *inventory.Config, parentID uint32, hostname, name, externalID string) *inventory.Asset {
	c := conf.Clone(inventory.WithoutDiscovery(), inventory.WithParentConnectionId(parentID))
	if c.Options == nil {
		c.Options = map[string]string{}
	}
	c.Options[connection.OptionOrganization] = name

	return &inventory.Asset{
		Name:        name,
		PlatformIds: []string{connection.NewOrganizationPlatformID(hostname, externalID)},
		Platform:    connection.NewOrganizationPlatform(name),
		Labels:      map[string]string{},
		Connections: []*inventory.Config{c},
	}
}

// DetectOrganization fills in the asset of a connection scoped to one
// organization with --organization.
func DetectOrganization(runtime *plugin.Runtime, asset *inventory.Asset) error {
	conn := tfeConn(runtime)
	org, err := readOrganization(runtime, conn.Organization())
	if err != nil {
		return err
	}
	asset.Name = org.Name
	asset.Platform = connection.NewOrganizationPlatform(org.Name)
	asset.PlatformIds = []string{connection.NewOrganizationPlatformID(conn.Hostname(), org.ExternalID)}
	return nil
}
