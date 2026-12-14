// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

const (
	DiscoveryAll           = "all"
	DiscoveryAuto          = "auto"
	DiscoveryOrganizations = "organizations"
	DiscoveryProjects      = "projects"
)

const (
	PlatformIdSupabaseOrganization = "//platformid.api.mondoo.app/runtime/supabase/organization/"
	PlatformIdSupabaseProject      = "//platformid.api.mondoo.app/runtime/supabase/project/"
)

func NewSupabaseOrganizationPlatform(orgSlug string) *inventory.Platform {
	pf := &inventory.Platform{
		TechnologyUrlSegments: []string{"saas", "supabase", "organization", orgSlug},
	}
	PlatformByName("supabase-organization").Apply(pf)
	return pf
}

func NewSupabaseProjectPlatform(orgSlug, projectRef string) *inventory.Platform {
	segments := []string{"saas", "supabase"}
	if orgSlug != "" {
		segments = append(segments, "organization", orgSlug)
	}
	segments = append(segments, "project", projectRef)

	pf := &inventory.Platform{TechnologyUrlSegments: segments}
	PlatformByName("supabase-project").Apply(pf)
	return pf
}

func NewSupabaseOrganizationIdentifier(orgSlug string) string {
	return PlatformIdSupabaseOrganization + orgSlug
}

func NewSupabaseProjectIdentifier(projectRef string) string {
	return PlatformIdSupabaseProject + projectRef
}
