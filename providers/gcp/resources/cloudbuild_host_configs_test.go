// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"cloud.google.com/go/cloudbuild/apiv1/v2/cloudbuildpb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestNormalizeCloudBuildConfigName(t *testing.T) {
	// Synthetic: the location-less form the v1 API documents for project parents; no target showed this.
	assert.Equal(t,
		"projects/p1/locations/global/githubEnterpriseConfigs/abc",
		normalizeCloudBuildConfigName("projects/p1/githubEnterpriseConfigs/abc"))
	// Synthetic: a regional name stays as it is; no target showed this.
	assert.Equal(t,
		"projects/p1/locations/us-central1/githubEnterpriseConfigs/abc",
		normalizeCloudBuildConfigName("projects/p1/locations/us-central1/githubEnterpriseConfigs/abc"))
	// Synthetic: malformed input is returned unchanged; no target showed this.
	assert.Equal(t, "projects//githubEnterpriseConfigs/abc", normalizeCloudBuildConfigName("projects//githubEnterpriseConfigs/abc"))
	assert.Equal(t, "", normalizeCloudBuildConfigName(""))
}

func TestCloudBuildConfigLocation(t *testing.T) {
	// Synthetic: name shapes from the API reference; no target showed this.
	assert.Equal(t, "us-central1", cloudBuildConfigLocation("projects/p1/locations/us-central1/bitbucketServerConfigs/b1"))
	assert.Equal(t, "global", cloudBuildConfigLocation("projects/p1/githubEnterpriseConfigs/abc"))
	assert.Equal(t, "", cloudBuildConfigLocation("not-a-name"))
}

func TestSameCloudBuildConfigName(t *testing.T) {
	number := func() string { return "123456" }

	// Synthetic: a trigger naming the config by project number; no target showed this.
	assert.True(t, sameCloudBuildConfigName(
		"projects/p1/locations/global/githubEnterpriseConfigs/abc",
		"projects/123456/locations/global/githubEnterpriseConfigs/abc",
		"p1", number))
	// Synthetic: location-less and global forms of one config; no target showed this.
	assert.True(t, sameCloudBuildConfigName(
		"projects/p1/locations/global/githubEnterpriseConfigs/abc",
		"projects/p1/githubEnterpriseConfigs/abc",
		"p1", number))
	// Synthetic: another project's number; no target showed this.
	assert.False(t, sameCloudBuildConfigName(
		"projects/p1/locations/global/githubEnterpriseConfigs/abc",
		"projects/999/locations/global/githubEnterpriseConfigs/abc",
		"p1", number))
	// Synthetic: same id in another location; no target showed this.
	assert.False(t, sameCloudBuildConfigName(
		"projects/p1/locations/us-central1/githubEnterpriseConfigs/abc",
		"projects/p1/locations/global/githubEnterpriseConfigs/abc",
		"p1", number))
}

func TestBitbucketConnectedRepositories(t *testing.T) {
	// Synthetic: connected repositories as the API reference describes them; no target showed this.
	got := bitbucketConnectedRepositories([]*cloudbuildpb.BitbucketServerRepositoryId{
		{ProjectKey: "PROJ", RepoSlug: "app", WebhookId: 7},
		{ProjectKey: "", RepoSlug: "orphan"},
		nil,
		{ProjectKey: "OPS", RepoSlug: "infra"},
	})
	assert.Equal(t, []any{"PROJ/app", "OPS/infra"}, got)

	empty := bitbucketConnectedRepositories(nil)
	require.NotNil(t, empty)
	assert.Empty(t, empty)
}

func TestCloudBuildSecretNullWithoutName(t *testing.T) {
	// Synthetic: a config with no secret version set, and one naming a secret
	// in another project by ID; no target showed this.
	for _, name := range []string{"", "projects/other/secrets/s/versions/1"} {
		var field plugin.TValue[*mqlGcpProjectSecretmanagerServiceSecret]
		res, err := cloudBuildSecret(nil, &field, name, "p1")
		require.NoError(t, err)
		assert.Nil(t, res)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, field.State, name)
	}
}

func TestCloudBuildPeeredNetworkNullWithoutName(t *testing.T) {
	// Synthetic: a config that reaches its server over the public internet; no target showed this.
	var field plugin.TValue[*mqlGcpProjectComputeServiceNetwork]
	res, err := cloudBuildPeeredNetwork(nil, &field, "")
	require.NoError(t, err)
	assert.Nil(t, res)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, field.State)
}
