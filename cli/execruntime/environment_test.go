// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package execruntime

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: repository URLs with credentials in the variables of the CI
// systems; no CI system showed this.
func TestLabels_urlsWithoutUserinfo(t *testing.T) {
	t.Cleanup(func() { environmentProvider = newMockEnvProvider() })
	environmentProvider = newMockEnvProvider()
	require.NoError(t, environmentProvider.Setenv("GIT_URL", "https://user:pw@example.com/project"))
	require.NoError(t, environmentProvider.Setenv("CIRCLE_REPOSITORY_URL", "https://tok@example.com/project"))

	assert.Equal(t, "https://example.com/project", environmentDef[JENKINS].Labels()["jenkins.io/giturl"])
	assert.Equal(t, "https://example.com/project", environmentDef[CIRCLE].Labels()["circleci.com/repository-url"])
}

func TestDetectGitlab(t *testing.T) {
	gl := environmentDef["gitlab"]
	assert.NotNil(t, gl)
	assert.Equal(t, "gitlab", gl.Id)
	assert.Equal(t, "GitLab CI", gl.Name)

	assert.False(t, gl.Detect())

	// set mock provider
	environmentProvider = newMockEnvProvider()
	require.NoError(t, environmentProvider.Setenv("CI", "1"))
	require.NoError(t, environmentProvider.Setenv("GITLAB_CI", "1"))
	assert.True(t, gl.Detect())

	require.NoError(t, environmentProvider.Setenv("CI_JOB_NAME", "test-job"))
	require.NoError(t, environmentProvider.Setenv("GITLAB_USER_ID", "testuser"))
	annotations := gl.Labels()
	assert.Equal(t, 3, len(annotations))
	assert.Equal(t, "gitlab.com", annotations["mondoo.com/exec-environment"])
	assert.Equal(t, "test-job", annotations["gitlab.com/job-name"])
	assert.Equal(t, "testuser", annotations["gitlab.com/user-id"])
}
