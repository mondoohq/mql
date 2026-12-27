// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Discovery targets. The account the token belongs to is always the connected
// asset; these name the child assets discovered next to it.
const (
	DiscoveryAuto     = "auto"
	DiscoveryAll      = "all"
	DiscoveryProjects = "projects"
	DiscoveryServices = "services"
)

// Connection options that scope a connection to one discovered project, or to
// one service of that project.
const (
	OptionProject = "project"
	OptionService = "service"
)

// Platform names, as listed in Platforms.
const (
	PlatformAccount = "aiven"
	PlatformProject = "aiven-project"
	PlatformService = "aiven-service"
)

// Platforms is the static catalog of platforms this provider emits. The build
// exports it into dist/aiven.json, and `cnspec policy lint` reads it.
var Platforms = []*plugin.PlatformInfo{
	{Name: PlatformAccount, Title: "Aiven", Family: []string{"aiven"}, Kind: []string{"api"}, Runtime: []string{"aiven"}},
	{Name: PlatformProject, Title: "Aiven Project", Family: []string{"aiven"}, Kind: []string{"api"}, Runtime: []string{"aiven"}},
	{Name: PlatformService, Title: "Aiven Service", Family: []string{"aiven"}, Kind: []string{"api"}, Runtime: []string{"aiven"}},
}

var platformsByName = plugin.PlatformsByName(Platforms)

// PlatformByName returns the catalog entry for the given platform name.
func PlatformByName(name string) *plugin.PlatformInfo {
	return platformsByName[name]
}

// NewProjectPlatform is the platform of a discovered project.
func NewProjectPlatform(project string) *inventory.Platform {
	p := &inventory.Platform{TechnologyUrlSegments: []string{"saas", "aiven", "project", project}}
	PlatformByName(PlatformProject).Apply(p)
	return p
}

// NewServicePlatform is the platform of a discovered service.
func NewServicePlatform(project, service string) *inventory.Platform {
	p := &inventory.Platform{TechnologyUrlSegments: []string{"saas", "aiven", "project", project, "service", service}}
	PlatformByName(PlatformService).Apply(p)
	return p
}

// ProjectPlatformID identifies a project. Aiven project names are unique
// across the whole platform.
func ProjectPlatformID(project string) string {
	return platformIDPrefix + "project/" + project
}

// ServicePlatformID identifies a service. Service names are unique only
// within their project.
func ServicePlatformID(project, service string) string {
	return ProjectPlatformID(project) + "/service/" + service
}
