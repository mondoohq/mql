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

func TestNewModeConfigRemoteUpstream(t *testing.T) {
	type remote = artifactregistrypb.RemoteRepositoryConfig
	modeConfig := func(t *testing.T, r *artifactregistrypb.Repository) *mqlGcpProjectArtifactRegistryServiceRepositoryModeConfig {
		t.Helper()
		runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
		cfg, err := newModeConfig(runtime, "projects/p1/locations/us/repositories/r1", r)
		require.NoError(t, err)
		return cfg
	}

	// Synthetic: the upstreams each package format can have.
	for _, tc := range []struct {
		name              string
		cfg               *remote
		public, path, uri string
	}{
		{"docker public", &remote{RemoteSource: &artifactregistrypb.RemoteRepositoryConfig_DockerRepository_{DockerRepository: &artifactregistrypb.RemoteRepositoryConfig_DockerRepository{
			Upstream: &artifactregistrypb.RemoteRepositoryConfig_DockerRepository_PublicRepository_{PublicRepository: artifactregistrypb.RemoteRepositoryConfig_DockerRepository_DOCKER_HUB},
		}}}, "DOCKER_HUB", "", ""},
		{"docker custom", &remote{RemoteSource: &artifactregistrypb.RemoteRepositoryConfig_DockerRepository_{DockerRepository: &artifactregistrypb.RemoteRepositoryConfig_DockerRepository{
			Upstream: &artifactregistrypb.RemoteRepositoryConfig_DockerRepository_CustomRepository_{CustomRepository: &artifactregistrypb.RemoteRepositoryConfig_DockerRepository_CustomRepository{Uri: "https://registry.example.com"}},
		}}}, "", "", "https://registry.example.com"},
		{"maven public", &remote{RemoteSource: &artifactregistrypb.RemoteRepositoryConfig_MavenRepository_{MavenRepository: &artifactregistrypb.RemoteRepositoryConfig_MavenRepository{
			Upstream: &artifactregistrypb.RemoteRepositoryConfig_MavenRepository_PublicRepository_{PublicRepository: artifactregistrypb.RemoteRepositoryConfig_MavenRepository_MAVEN_CENTRAL},
		}}}, "MAVEN_CENTRAL", "", ""},
		{"npm custom", &remote{RemoteSource: &artifactregistrypb.RemoteRepositoryConfig_NpmRepository_{NpmRepository: &artifactregistrypb.RemoteRepositoryConfig_NpmRepository{
			Upstream: &artifactregistrypb.RemoteRepositoryConfig_NpmRepository_CustomRepository_{CustomRepository: &artifactregistrypb.RemoteRepositoryConfig_NpmRepository_CustomRepository{Uri: "https://npm.example.com/feed"}},
		}}}, "", "", "https://npm.example.com/feed"},
		{"python public", &remote{RemoteSource: &artifactregistrypb.RemoteRepositoryConfig_PythonRepository_{PythonRepository: &artifactregistrypb.RemoteRepositoryConfig_PythonRepository{
			Upstream: &artifactregistrypb.RemoteRepositoryConfig_PythonRepository_PublicRepository_{PublicRepository: artifactregistrypb.RemoteRepositoryConfig_PythonRepository_PYPI},
		}}}, "PYPI", "", ""},
		{"apt public with path", &remote{RemoteSource: &artifactregistrypb.RemoteRepositoryConfig_AptRepository_{AptRepository: &artifactregistrypb.RemoteRepositoryConfig_AptRepository{
			Upstream: &artifactregistrypb.RemoteRepositoryConfig_AptRepository_PublicRepository_{PublicRepository: &artifactregistrypb.RemoteRepositoryConfig_AptRepository_PublicRepository{
				RepositoryBase: artifactregistrypb.RemoteRepositoryConfig_AptRepository_PublicRepository_DEBIAN, RepositoryPath: "debian/dists/bookworm",
			}},
		}}}, "DEBIAN", "debian/dists/bookworm", ""},
		{"yum public with path", &remote{RemoteSource: &artifactregistrypb.RemoteRepositoryConfig_YumRepository_{YumRepository: &artifactregistrypb.RemoteRepositoryConfig_YumRepository{
			Upstream: &artifactregistrypb.RemoteRepositoryConfig_YumRepository_PublicRepository_{PublicRepository: &artifactregistrypb.RemoteRepositoryConfig_YumRepository_PublicRepository{
				RepositoryBase: artifactregistrypb.RemoteRepositoryConfig_YumRepository_PublicRepository_ROCKY, RepositoryPath: "pub/rocky/9",
			}},
		}}}, "ROCKY", "pub/rocky/9", ""},
		{"common uri", &remote{RemoteSource: &artifactregistrypb.RemoteRepositoryConfig_CommonRepository{
			CommonRepository: &artifactregistrypb.RemoteRepositoryConfig_CommonRemoteRepository{Uri: "https://proxy.example.com"},
		}}, "", "", "https://proxy.example.com"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := modeConfig(t, &artifactregistrypb.Repository{ModeConfig: &artifactregistrypb.Repository_RemoteRepositoryConfig{RemoteRepositoryConfig: tc.cfg}})
			assert.Equal(t, tc.public, got.RemotePublicRepository.Data)
			assert.Equal(t, tc.path, got.RemotePublicRepositoryPath.Data)
			assert.Equal(t, tc.uri, got.RemoteUpstreamUri.Data)
			assert.False(t, got.RemoteCredentialsConfigured.IsNull())
			assert.False(t, got.RemoteCredentialsConfigured.Data)
		})
	}

	t.Run("credentials are only reported as present", func(t *testing.T) {
		// Synthetic: a repository that signs in to its upstream.
		got := modeConfig(t, &artifactregistrypb.Repository{ModeConfig: &artifactregistrypb.Repository_RemoteRepositoryConfig{RemoteRepositoryConfig: &remote{
			UpstreamCredentials: &artifactregistrypb.RemoteRepositoryConfig_UpstreamCredentials{
				Credentials: &artifactregistrypb.RemoteRepositoryConfig_UpstreamCredentials_UsernamePasswordCredentials_{
					UsernamePasswordCredentials: &artifactregistrypb.RemoteRepositoryConfig_UpstreamCredentials_UsernamePasswordCredentials{Username: "bot"},
				},
			},
		}}})
		assert.True(t, got.RemoteCredentialsConfigured.Data)
	})

	t.Run("not a remote repository", func(t *testing.T) {
		// Synthetic: a standard repository has no upstream to sign in to.
		got := modeConfig(t, &artifactregistrypb.Repository{})
		assert.True(t, got.RemoteCredentialsConfigured.IsNull())
		assert.Empty(t, got.RemotePublicRepository.Data)
		assert.False(t, got.RemoteUpstreamUri.IsNull())
		assert.Empty(t, got.RemoteUpstreamUri.Data)
	})
}

func TestUriWithoutSecrets(t *testing.T) {
	// Synthetic: places a URI can carry a credential.
	got := uriWithoutSecrets("https://bot:hunter2@registry.example.com/v2/?token=abc#frag")
	require.NotNil(t, got)
	assert.Equal(t, "https://registry.example.com/v2/", *got)

	got = uriWithoutSecrets("projects/p1/locations/us/repositories/upstream")
	require.NotNil(t, got)
	assert.Equal(t, "projects/p1/locations/us/repositories/upstream", *got)

	assert.Nil(t, uriWithoutSecrets("https://bot:p%zz@registry.example.com"))
}
