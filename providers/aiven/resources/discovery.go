// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"slices"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aiven/connection"
)

// Discover returns the child assets the discovery targets ask for. The account
// the token belongs to stays the connected asset.
func Discover(runtime *plugin.Runtime) (*inventory.Inventory, error) {
	conn := aivenConn(runtime)
	wantProjects, wantServices := discoveryTargets(conn.Conf.GetDiscover().GetTargets())
	if !wantProjects && !wantServices {
		return nil, nil
	}

	projects, err := listProjects(conn)
	if errors.Is(err, llx.ErrForbidden) {
		// The account asset can still be scanned.
		log.Warn().Err(err).Msg("aiven> cannot list projects, no project or service is discovered")
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	services := make([][]serviceRecord, len(projects))
	errs := make([]error, len(projects))
	if wantServices {
		forEachBounded(len(projects), func(i int) {
			services[i], errs[i] = listServices(conn, projects[i].ProjectName)
		})
	}

	assets := []*inventory.Asset{}
	for i := range projects {
		project := projects[i].ProjectName
		if wantProjects {
			assets = append(assets, &inventory.Asset{
				PlatformIds: []string{connection.ProjectPlatformID(project)},
				Name:        project,
				Platform:    connection.NewProjectPlatform(project),
				Connections: []*inventory.Config{childConfig(conn, project, "")},
			})
		}
		if errors.Is(errs[i], llx.ErrForbidden) {
			log.Warn().Err(errs[i]).Str("project", project).Msg("aiven> skipping project whose services cannot be listed")
			continue
		}
		if errs[i] != nil {
			return nil, errs[i]
		}
		for _, svc := range services[i] {
			assets = append(assets, &inventory.Asset{
				PlatformIds: []string{connection.ServicePlatformID(project, svc.name)},
				Name:        svc.name,
				Platform:    connection.NewServicePlatform(project, svc.name),
				Connections: []*inventory.Config{childConfig(conn, project, svc.name)},
			})
		}
	}
	return &inventory.Inventory{Spec: &inventory.InventorySpec{Assets: assets}}, nil
}

// discoveryTargets resolves the discovery targets. "auto" is projects only:
// services can number in the hundreds and are already covered by the project
// assets, so they become assets of their own only when asked for.
func discoveryTargets(targets []string) (projects, services bool) {
	all := slices.Contains(targets, connection.DiscoveryAll)
	projects = all || slices.Contains(targets, connection.DiscoveryAuto) || slices.Contains(targets, connection.DiscoveryProjects)
	services = all || slices.Contains(targets, connection.DiscoveryServices)
	return projects, services
}

// childConfig scopes a copy of the connection's config to a project, or to one
// service of it. The copy does not discover any further.
func childConfig(conn *connection.AivenConnection, project, service string) *inventory.Config {
	cfg := conn.Conf.Clone(inventory.WithoutDiscovery(), inventory.WithParentConnectionId(conn.ID()))
	if cfg.Options == nil {
		cfg.Options = map[string]string{}
	}
	cfg.Options[connection.OptionProject] = project
	if service != "" {
		cfg.Options[connection.OptionService] = service
	}
	return cfg
}
