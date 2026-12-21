// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"
	"time"

	"cloud.google.com/go/artifactregistry/apiv1/artifactregistrypb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

//go:fix inline
func int32Ptr(v int32) *int32 { return new(v) }

func TestCleanupPolicyType(t *testing.T) {
	t.Run("condition policy", func(t *testing.T) {
		p := &artifactregistrypb.CleanupPolicy{
			ConditionType: &artifactregistrypb.CleanupPolicy_Condition{
				Condition: &artifactregistrypb.CleanupPolicyCondition{},
			},
		}
		assert.Equal(t, "condition", cleanupPolicyType(p))
	})

	t.Run("mostRecentVersions policy", func(t *testing.T) {
		p := &artifactregistrypb.CleanupPolicy{
			ConditionType: &artifactregistrypb.CleanupPolicy_MostRecentVersions{
				MostRecentVersions: &artifactregistrypb.CleanupPolicyMostRecentVersions{
					KeepCount: int32Ptr(5),
				},
			},
		}
		assert.Equal(t, "mostRecentVersions", cleanupPolicyType(p))
	})

	t.Run("no condition type set", func(t *testing.T) {
		p := &artifactregistrypb.CleanupPolicy{}
		assert.Equal(t, "", cleanupPolicyType(p))
	})
}

func TestExtractFormatConfigFields(t *testing.T) {
	t.Run("docker config with immutable tags", func(t *testing.T) {
		r := &artifactregistrypb.Repository{
			Format: artifactregistrypb.Repository_DOCKER,
			FormatConfig: &artifactregistrypb.Repository_DockerConfig{
				DockerConfig: &artifactregistrypb.Repository_DockerRepositoryConfig{
					ImmutableTags: true,
				},
			},
		}
		f := extractFormatConfigFields(r)
		assert.True(t, f.immutableTags)
		assert.False(t, f.allowSnapshotOverwrites)
		assert.Empty(t, f.mavenVersionPolicy)
	})

	t.Run("docker config without immutable tags", func(t *testing.T) {
		r := &artifactregistrypb.Repository{
			Format: artifactregistrypb.Repository_DOCKER,
			FormatConfig: &artifactregistrypb.Repository_DockerConfig{
				DockerConfig: &artifactregistrypb.Repository_DockerRepositoryConfig{
					ImmutableTags: false,
				},
			},
		}
		f := extractFormatConfigFields(r)
		assert.False(t, f.immutableTags)
	})

	t.Run("maven config with snapshot overwrites", func(t *testing.T) {
		r := &artifactregistrypb.Repository{
			Format: artifactregistrypb.Repository_MAVEN,
			FormatConfig: &artifactregistrypb.Repository_MavenConfig{
				MavenConfig: &artifactregistrypb.Repository_MavenRepositoryConfig{
					AllowSnapshotOverwrites: true,
					VersionPolicy:           artifactregistrypb.Repository_MavenRepositoryConfig_RELEASE,
				},
			},
		}
		f := extractFormatConfigFields(r)
		assert.False(t, f.immutableTags)
		assert.True(t, f.allowSnapshotOverwrites)
		assert.Equal(t, "RELEASE", f.mavenVersionPolicy)
	})

	t.Run("maven config with snapshot policy", func(t *testing.T) {
		r := &artifactregistrypb.Repository{
			Format: artifactregistrypb.Repository_MAVEN,
			FormatConfig: &artifactregistrypb.Repository_MavenConfig{
				MavenConfig: &artifactregistrypb.Repository_MavenRepositoryConfig{
					VersionPolicy: artifactregistrypb.Repository_MavenRepositoryConfig_SNAPSHOT,
				},
			},
		}
		f := extractFormatConfigFields(r)
		assert.Equal(t, "SNAPSHOT", f.mavenVersionPolicy)
		assert.False(t, f.allowSnapshotOverwrites)
	})

	t.Run("no format config (e.g. NPM, Python, Go)", func(t *testing.T) {
		r := &artifactregistrypb.Repository{
			Format: artifactregistrypb.Repository_NPM,
		}
		f := extractFormatConfigFields(r)
		assert.False(t, f.immutableTags)
		assert.False(t, f.allowSnapshotOverwrites)
		assert.Empty(t, f.mavenVersionPolicy)
	})

	t.Run("nil docker config inner", func(t *testing.T) {
		r := &artifactregistrypb.Repository{
			Format: artifactregistrypb.Repository_DOCKER,
			FormatConfig: &artifactregistrypb.Repository_DockerConfig{
				DockerConfig: nil,
			},
		}
		f := extractFormatConfigFields(r)
		assert.False(t, f.immutableTags)
	})
}

func TestTimestampAsTimePtrFromVulnScanConfig(t *testing.T) {
	t.Run("nil config", func(t *testing.T) {
		assert.Nil(t, timestampAsTimePtrFromVulnScanConfig(nil))
	})

	t.Run("nil timestamp in config", func(t *testing.T) {
		cfg := &artifactregistrypb.Repository_VulnerabilityScanningConfig{}
		assert.Nil(t, timestampAsTimePtrFromVulnScanConfig(cfg))
	})

	t.Run("valid timestamp", func(t *testing.T) {
		ts := timestamppb.New(time.Date(2025, 1, 15, 12, 0, 0, 0, time.UTC))
		cfg := &artifactregistrypb.Repository_VulnerabilityScanningConfig{
			LastEnableTime: ts,
		}
		result := timestampAsTimePtrFromVulnScanConfig(cfg)
		assert.NotNil(t, result)
		assert.Equal(t, time.Date(2025, 1, 15, 12, 0, 0, 0, time.UTC), *result)
	})
}

// repositoryWithDetail is a listed repository whose repositories.get answer
// (or error) is already loaded.
func repositoryWithDetail(t *testing.T, detail *artifactregistrypb.Repository, detailErr error) *mqlGcpProjectArtifactRegistryServiceRepository {
	t.Helper()
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Callback: &testCallbacks{}}
	// Measured: repositories.list for a Docker repository with a cleanup
	// policy, 2026-12-21. It carried neither registryUri nor cleanupPolicies.
	repo, err := newArtifactRegistryRepository(runtime, testProjectId, &artifactregistrypb.Repository{
		Name:   "projects/test-project/locations/us-central1/repositories/repo-1",
		Format: artifactregistrypb.Repository_DOCKER,
	})
	require.NoError(t, err)
	repo.detail, repo.detailErr = detail, detailErr
	repo.detailLoaded.Store(true)
	return repo
}

func TestArtifactRegistryRepositoryDetailFields(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })

	// Measured: repositories.get for the same repository.
	t.Run("from repositories.get", func(t *testing.T) {
		repo := repositoryWithDetail(t, &artifactregistrypb.Repository{
			Name:        "projects/test-project/locations/us-central1/repositories/repo-1",
			RegistryUri: "us-central1-docker.pkg.dev/test-project/repo-1",
			CleanupPolicies: map[string]*artifactregistrypb.CleanupPolicy{
				"delete-old": {
					Id:     "delete-old",
					Action: artifactregistrypb.CleanupPolicy_DELETE,
					ConditionType: &artifactregistrypb.CleanupPolicy_Condition{
						Condition: &artifactregistrypb.CleanupPolicyCondition{},
					},
				},
			},
		}, nil)

		uri := repo.GetRegistryUri()
		require.NoError(t, uri.Error)
		assert.Equal(t, "us-central1-docker.pkg.dev/test-project/repo-1", uri.Data)

		policies := repo.GetCleanupPolicies()
		require.NoError(t, policies.Error)
		require.Len(t, policies.Data, 1)
		assert.Equal(t, "DELETE", policies.Data[0].(*mqlGcpProjectArtifactRegistryServiceRepositoryCleanupPolicy).Action.Data)
	})

	// Synthetic: no target refused repositories.get.
	denied := status.Error(codes.PermissionDenied, "Permission 'artifactregistry.repositories.get' denied")
	t.Run("refused without structured errors", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
		repo := repositoryWithDetail(t, nil, denied)
		uri := repo.GetRegistryUri()
		require.NoError(t, uri.Error)
		assert.True(t, uri.IsNull())
		policies := repo.GetCleanupPolicies()
		require.NoError(t, policies.Error)
		assert.True(t, policies.IsNull())
	})

	t.Run("refused with structured errors", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		repo := repositoryWithDetail(t, nil, denied)
		uri := repo.GetRegistryUri()
		require.Error(t, uri.Error)
		assert.True(t, errors.Is(uri.Error, llx.ErrForbidden))
		policies := repo.GetCleanupPolicies()
		require.Error(t, policies.Error)
		assert.True(t, errors.Is(policies.Error, llx.ErrForbidden))
	})

	t.Run("other errors are returned", func(t *testing.T) {
		plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
		boom := errors.New("boom")
		repo := repositoryWithDetail(t, nil, boom)
		uri := repo.GetRegistryUri()
		assert.ErrorIs(t, uri.Error, boom)
	})
}
