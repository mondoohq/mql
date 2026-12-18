// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/supabase/connection"
	"go.mondoo.com/mql/utils/stringx"
)

func Discover(runtime *plugin.Runtime) (*inventory.Inventory, error) {
	conn := supabaseConn(runtime)

	in := &inventory.Inventory{Spec: &inventory.InventorySpec{
		Assets: []*inventory.Asset{},
	}}

	targets := handleTargets(conn.Asset().Connections[0].Discover.Targets)
	list, err := discover(runtime, targets)
	if err != nil {
		return in, err
	}

	in.Spec.Assets = list
	return in, nil
}

func handleTargets(targets []string) []string {
	if stringx.ContainsAnyOf(targets, connection.DiscoveryAll, connection.DiscoveryAuto) {
		return []string{
			connection.DiscoveryOrganizations,
			connection.DiscoveryProjects,
		}
	}
	return targets
}

func discover(runtime *plugin.Runtime, targets []string) ([]*inventory.Asset, error) {
	conn := supabaseConn(runtime)
	conf := conn.Asset().Connections[0]

	wantOrgs := stringx.Contains(targets, connection.DiscoveryOrganizations)
	wantProjects := stringx.Contains(targets, connection.DiscoveryProjects)
	if !wantOrgs && !wantProjects {
		return nil, nil
	}

	root, err := getSupabase(runtime)
	if err != nil {
		return nil, err
	}

	assetList := []*inventory.Asset{}

	if wantOrgs {
		// The organization list already honors the --organization flag, so
		// discovery emits assets for exactly the organizations a plain query
		// would see.
		organizations := root.GetOrganizations()
		if organizations.Error != nil {
			return nil, organizations.Error
		}
		for _, it := range organizations.Data {
			org, ok := it.(*mqlSupabaseOrganization)
			if !ok {
				continue
			}
			name := org.Name.Data
			if name == "" {
				name = org.Slug.Data
			}
			assetList = append(assetList, &inventory.Asset{
				PlatformIds: []string{connection.NewSupabaseOrganizationIdentifier(org.Slug.Data)},
				Name:        name,
				Platform:    connection.NewSupabaseOrganizationPlatform(org.Slug.Data),
				Labels:      map[string]string{},
				Connections: []*inventory.Config{scopedConfig(conf, conn.ID(), org.Slug.Data, "")},
			})
		}
	}

	if wantProjects {
		projects := root.GetProjects()
		if projects.Error != nil {
			return nil, projects.Error
		}
		for _, it := range projects.Data {
			project, ok := it.(*mqlSupabaseProject)
			if !ok {
				continue
			}
			assetList = append(assetList, &inventory.Asset{
				PlatformIds: []string{connection.NewSupabaseProjectIdentifier(project.Ref.Data)},
				Name:        project.Name.Data,
				Platform:    connection.NewSupabaseProjectPlatform(project.cacheOrgSlug, project.Ref.Data),
				Labels:      map[string]string{},
				Connections: []*inventory.Config{scopedConfig(conf, conn.ID(), project.cacheOrgSlug, project.Ref.Data)},
			})
		}
	}

	return assetList, nil
}

// scopedConfig clones the parent connection config for a discovered child
// asset, stamping the organization (and optional project) it is scoped to.
func scopedConfig(conf *inventory.Config, parentID uint32, orgSlug, projectRef string) *inventory.Config {
	child := conf.Clone(inventory.WithoutDiscovery(), inventory.WithParentConnectionId(parentID))
	// Carry the parent's whole options map, then stamp the scoped keys, so an
	// option added to the parent later (a credential hint, a region) is not
	// silently lost. The parent's OptionOrganization rides along with it.
	options := map[string]string{}
	for k, v := range conf.Options {
		options[k] = v
	}
	if orgSlug != "" {
		options[connection.OptionOrgSlug] = orgSlug
	}
	if projectRef != "" {
		options[connection.OptionProjectRef] = projectRef
	}
	child.Options = options
	return child
}
