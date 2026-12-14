// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic account: project and URN shapes follow the DigitalOcean API
// reference for GET /v2/projects and GET /v2/projects/{id}/resources.
var testProjects = []godo.Project{
	{ID: "4e1bfbc3-dc3e-41f2-a18f-1b4d7ba71679", Name: "web", IsDefault: true},
	{ID: "8f6a3c2b-1d4e-4b5a-9c7d-2e8f1a3b4c5d", Name: "data"},
}

var testAssignments = map[string][]string{
	"4e1bfbc3-dc3e-41f2-a18f-1b4d7ba71679": {"do:droplet:1234", "do:kubernetes:bd5f5959-5e1e-4205-a714-a914373942af"},
	"8f6a3c2b-1d4e-4b5a-9c7d-2e8f1a3b4c5d": {"do:space:data-exports", "do:dbaas:9cc10173-e9ea-4176-9dbc-a4cee4c4ff30"},
}

func resolveTestScope(t *testing.T, f GeneralDiscoveryFilters) (*ProjectScope, []string) {
	t.Helper()
	var listed []string
	scope, err := ResolveProjectScope(context.Background(), f,
		func(context.Context) ([]godo.Project, error) { return testProjects, nil },
		func(_ context.Context, id string) ([]string, error) {
			listed = append(listed, id)
			return testAssignments[id], nil
		})
	require.NoError(t, err)
	return scope, listed
}

func TestProjectScopeNilAdmitsEverything(t *testing.T) {
	var scope *ProjectScope
	assert.True(t, scope.Admits("", ""))
	assert.True(t, scope.Admits("any", "do:droplet:1"))
}

func TestProjectScopeInclude(t *testing.T) {
	scope, listed := resolveTestScope(t, GeneralDiscoveryFilters{Projects: []string{"web"}})

	// Only the named project's assignments are listed.
	assert.Equal(t, []string{"4e1bfbc3-dc3e-41f2-a18f-1b4d7ba71679"}, listed)

	assert.True(t, scope.Admits("4e1bfbc3-dc3e-41f2-a18f-1b4d7ba71679", ""), "project_id on the object")
	assert.True(t, scope.Admits("", "do:kubernetes:bd5f5959-5e1e-4205-a714-a914373942af"), "URN in the assignments")
	assert.False(t, scope.Admits("8f6a3c2b-1d4e-4b5a-9c7d-2e8f1a3b4c5d", ""), "another project's object")
	assert.False(t, scope.Admits("", "do:space:data-exports"), "another project's assignment")
	assert.False(t, scope.Admits("", ""), "a resource that cannot belong to a project")
}

func TestProjectScopeMatchesIDOrNameCaseInsensitively(t *testing.T) {
	for _, value := range []string{"WEB", " web ", "4E1BFBC3-DC3E-41F2-A18F-1B4D7BA71679"} {
		scope, _ := resolveTestScope(t, GeneralDiscoveryFilters{Projects: []string{value}})
		assert.True(t, scope.Admits("4e1bfbc3-dc3e-41f2-a18f-1b4d7ba71679", ""), value)
	}
}

func TestProjectScopeExclude(t *testing.T) {
	scope, listed := resolveTestScope(t, GeneralDiscoveryFilters{ExcludeProjects: []string{"data"}})

	assert.Equal(t, []string{"8f6a3c2b-1d4e-4b5a-9c7d-2e8f1a3b4c5d"}, listed)
	assert.False(t, scope.Admits("8f6a3c2b-1d4e-4b5a-9c7d-2e8f1a3b4c5d", ""))
	assert.False(t, scope.Admits("", "do:space:data-exports"))
	assert.True(t, scope.Admits("4e1bfbc3-dc3e-41f2-a18f-1b4d7ba71679", ""))
	assert.True(t, scope.Admits("", ""), "exclude leaves project-less resources alone")
}

func TestProjectScopeExcludeBeatsInclude(t *testing.T) {
	scope, _ := resolveTestScope(t, GeneralDiscoveryFilters{
		Projects:        []string{"web", "data"},
		ExcludeProjects: []string{"data"},
	})
	assert.True(t, scope.Admits("4e1bfbc3-dc3e-41f2-a18f-1b4d7ba71679", ""))
	assert.False(t, scope.Admits("8f6a3c2b-1d4e-4b5a-9c7d-2e8f1a3b4c5d", ""))
}

func TestProjectScopeUnknownIncludeAdmitsNothing(t *testing.T) {
	scope, listed := resolveTestScope(t, GeneralDiscoveryFilters{Projects: []string{"does-not-exist"}})
	assert.Empty(t, listed)
	assert.False(t, scope.Admits("4e1bfbc3-dc3e-41f2-a18f-1b4d7ba71679", ""))
	assert.False(t, scope.Admits("", "do:droplet:1234"))
}

func TestProjectScopeListErrorsAreReturned(t *testing.T) {
	boom := errors.New("403 Forbidden")
	_, err := ResolveProjectScope(context.Background(), GeneralDiscoveryFilters{Projects: []string{"web"}},
		func(context.Context) ([]godo.Project, error) { return nil, boom },
		func(context.Context, string) ([]string, error) { return nil, nil })
	require.ErrorIs(t, err, boom)

	_, err = ResolveProjectScope(context.Background(), GeneralDiscoveryFilters{Projects: []string{"web"}},
		func(context.Context) ([]godo.Project, error) { return testProjects, nil },
		func(context.Context, string) ([]string, error) { return nil, boom })
	require.ErrorIs(t, err, boom)
}

func TestConnectionProjectScopeWithoutFilterMakesNoCalls(t *testing.T) {
	// client is nil: any API call would panic.
	conn := &DigitaloceanConnection{Filters: DiscoveryFilters{General: GeneralDiscoveryFilters{Regions: []string{"nyc1"}}}}
	scope, err := conn.ProjectScope()
	require.NoError(t, err)
	assert.Nil(t, scope)
}

func TestListAllPagesRefusesAStuckCursor(t *testing.T) {
	stuck := func(context.Context, *godo.ListOptions) ([]int, *godo.Response, error) {
		return []int{1}, &godo.Response{Links: &godo.Links{Pages: &godo.Pages{
			Prev: "https://api.digitalocean.com/v2/projects?page=1",
			Next: "https://api.digitalocean.com/v2/projects?page=3",
		}}}, nil
	}
	_, err := listAllPages(context.Background(), stuck)
	require.Error(t, err)
}
