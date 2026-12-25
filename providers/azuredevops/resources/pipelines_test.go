// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/azuredevops/internal/fakeado"
)

func TestPipelineSettingsOfAProject(t *testing.T) {
	runtime, srv := newDiscoveryRuntime(t, nil, nil)
	project := repositoriesOf(t, newOrganization(t, runtime))[fakeado.RepoAppID].GetProject()
	require.NoError(t, project.Error)

	jobs := project.Data.GetPipelineJobScopeLimitedToProject()
	require.NoError(t, jobs.Error)
	assert.False(t, jobs.IsNull(), "off is an answer")
	assert.False(t, jobs.Data)
	assert.True(t, project.Data.GetPipelineRepositoryAccessLimited().Data)

	releases := project.Data.GetReleaseJobScopeLimitedToProject()
	require.NoError(t, releases.Error)
	assert.True(t, releases.IsNull(), "a setting the answer leaves out is not off")

	reads := 0
	for _, r := range srv.Requests() {
		if strings.Contains(r, "/_apis/build/generalsettings") {
			reads++
		}
	}
	assert.Equal(t, 1, reads, "the three fields share one request")
}

func TestPipelineSettingsTheCredentialCannotReadAreForbidden(t *testing.T) {
	runtime, srv := newDiscoveryRuntime(t, nil, nil)
	srv.Deny("/generalsettings")
	project := repositoriesOf(t, newOrganization(t, runtime))[fakeado.RepoAppID].GetProject()
	require.NoError(t, project.Error)
	assert.ErrorIs(t, project.Data.GetPipelineJobScopeLimitedToProject().Error, llx.ErrForbidden)
}
