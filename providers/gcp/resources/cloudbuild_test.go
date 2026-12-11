// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"testing"

	"cloud.google.com/go/cloudbuild/apiv1/v2/cloudbuildpb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestBuildTriggerGithubConfig(t *testing.T) {
	t.Run("nil input returns nil", func(t *testing.T) {
		result, err := buildTriggerGithubConfig(nil, "parent", "my-project", nil)
		require.NoError(t, err)
		assert.Nil(t, result)
	})
}

func TestBuildTriggerPubsubConfig(t *testing.T) {
	t.Run("nil input returns nil", func(t *testing.T) {
		result, err := buildTriggerPubsubConfig(nil, "parent", "", nil)
		require.NoError(t, err)
		assert.Nil(t, result)
	})
}

func TestBuildTriggerWebhookConfig(t *testing.T) {
	t.Run("nil input returns nil", func(t *testing.T) {
		result, err := buildTriggerWebhookConfig(nil, "parent", nil)
		require.NoError(t, err)
		assert.Nil(t, result)
	})
}

func TestBuildTriggerRepoEventConfig(t *testing.T) {
	t.Run("nil input returns nil", func(t *testing.T) {
		result, err := buildTriggerRepoEventConfig(nil, "parent", nil)
		require.NoError(t, err)
		assert.Nil(t, result)
	})
}

func TestBuildWorkerPoolWorkerConfig(t *testing.T) {
	t.Run("nil input returns nil", func(t *testing.T) {
		result, err := buildWorkerPoolWorkerConfig(nil, "parent", nil)
		require.NoError(t, err)
		assert.Nil(t, result)
	})

	t.Run("nil worker config within private pool returns nil", func(t *testing.T) {
		cfg := &cloudbuildpb.PrivatePoolV1Config{
			WorkerConfig: nil,
		}
		result, err := buildWorkerPoolWorkerConfig(nil, "parent", cfg)
		require.NoError(t, err)
		assert.Nil(t, result)
	})
}

func TestMachineSeriesNames(t *testing.T) {
	// Synthetic: a pool ranking N before E; no target showed this.
	t.Run("names keep the ranking order", func(t *testing.T) {
		got := machineSeriesNames([]cloudbuildpb.MachineSeries{
			cloudbuildpb.MachineSeries_MACHINE_SERIES_N,
			cloudbuildpb.MachineSeries_MACHINE_SERIES_E,
		})
		assert.Equal(t, []any{"MACHINE_SERIES_N", "MACHINE_SERIES_E"}, got)
	})

	// Synthetic: a pool that leaves the series to Cloud Build; no target showed this.
	t.Run("no ranking is an empty list", func(t *testing.T) {
		got := machineSeriesNames(nil)
		assert.NotNil(t, got)
		assert.Empty(t, got)
	})
}

func TestBuildWorkerPoolNetworkConfig(t *testing.T) {
	t.Run("nil input returns nil", func(t *testing.T) {
		result, err := buildWorkerPoolNetworkConfig(nil, "parent", nil)
		require.NoError(t, err)
		assert.Nil(t, result)
	})

	t.Run("nil network config within private pool returns nil", func(t *testing.T) {
		cfg := &cloudbuildpb.PrivatePoolV1Config{
			NetworkConfig: nil,
		}
		result, err := buildWorkerPoolNetworkConfig(nil, "parent", cfg)
		require.NoError(t, err)
		assert.Nil(t, result)
	})
}

func TestListCloudBuildPerLocation(t *testing.T) {
	// Measured: Cloud Build v2 locations list for a project (2026-11-15) starts
	// with these entries; ListWorkerPools answers 400 INVALID_ARGUMENT for
	// "global" and 200 for every region.
	locations := []string{"africa-south1", "global", "us-central1"}

	t.Run("results keep location order", func(t *testing.T) {
		res, err := listCloudBuildPerLocation(context.Background(), locations, func(_ context.Context, location string) ([]string, error) {
			return []string{location + "/a", location + "/b"}, nil
		})
		require.NoError(t, err)
		assert.Equal(t, []string{
			"africa-south1/a", "africa-south1/b",
			"global/a", "global/b",
			"us-central1/a", "us-central1/b",
		}, res)
	})

	t.Run("a location that does not offer the resource is skipped", func(t *testing.T) {
		res, err := listCloudBuildPerLocation(context.Background(), locations, func(_ context.Context, location string) ([]string, error) {
			if location == "global" {
				return nil, status.Error(codes.InvalidArgument, "Request contains an invalid argument.")
			}
			return []string{location}, nil
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"africa-south1", "us-central1"}, res)
	})

	// Synthetic: a transient failure in one region; no target showed this.
	t.Run("any other error fails the listing instead of dropping the location", func(t *testing.T) {
		res, err := listCloudBuildPerLocation(context.Background(), locations, func(_ context.Context, location string) ([]string, error) {
			if location == "us-central1" {
				return nil, status.Error(codes.Unavailable, "unavailable")
			}
			return []string{location}, nil
		})
		require.Error(t, err)
		assert.Nil(t, res)
	})

	t.Run("no locations lists nothing", func(t *testing.T) {
		res, err := listCloudBuildPerLocation(context.Background(), nil, func(_ context.Context, location string) ([]string, error) {
			return []string{location}, nil
		})
		require.NoError(t, err)
		assert.Empty(t, res)
	})
}

func strPtr(s string) *string { return &s }

func TestFlattenCloudBuildEventFilter(t *testing.T) {
	// Synthetic: a push trigger on a branch regex; no target showed this.
	t.Run("push on a branch", func(t *testing.T) {
		f := flattenCloudBuildEventFilter(&cloudbuildpb.PushFilter{
			GitRef: &cloudbuildpb.PushFilter_Branch{Branch: "^main$"},
		}, nil)
		require.NotNil(t, f.pushBranch)
		assert.Equal(t, "^main$", *f.pushBranch)
		assert.Nil(t, f.pushTag)
		require.NotNil(t, f.pushInvertRegex)
		assert.False(t, *f.pushInvertRegex)
		assert.Nil(t, f.pullRequestBranch)
		assert.Nil(t, f.pullRequestCommentControl)
		assert.Nil(t, f.pullRequestInvertRegex)
	})

	// Synthetic: an inverted tag regex; no target showed this.
	t.Run("push on a tag, inverted", func(t *testing.T) {
		f := flattenCloudBuildEventFilter(&cloudbuildpb.PushFilter{
			GitRef:      &cloudbuildpb.PushFilter_Tag{Tag: "^v.*"},
			InvertRegex: true,
		}, nil)
		assert.Nil(t, f.pushBranch)
		require.NotNil(t, f.pushTag)
		assert.Equal(t, "^v.*", *f.pushTag)
		require.NotNil(t, f.pushInvertRegex)
		assert.True(t, *f.pushInvertRegex)
	})

	// Synthetic: a pull-request trigger gated for external contributors; no target showed this.
	t.Run("pull request with comment control", func(t *testing.T) {
		f := flattenCloudBuildEventFilter(nil, &cloudbuildpb.PullRequestFilter{
			GitRef:         &cloudbuildpb.PullRequestFilter_Branch{Branch: "^main$"},
			CommentControl: cloudbuildpb.PullRequestFilter_COMMENTS_ENABLED_FOR_EXTERNAL_CONTRIBUTORS_ONLY,
			InvertRegex:    true,
		})
		assert.Nil(t, f.pushBranch)
		assert.Nil(t, f.pushTag)
		assert.Nil(t, f.pushInvertRegex)
		require.NotNil(t, f.pullRequestBranch)
		assert.Equal(t, "^main$", *f.pullRequestBranch)
		require.NotNil(t, f.pullRequestCommentControl)
		assert.Equal(t, "COMMENTS_ENABLED_FOR_EXTERNAL_CONTRIBUTORS_ONLY", *f.pullRequestCommentControl)
		require.NotNil(t, f.pullRequestInvertRegex)
		assert.True(t, *f.pullRequestInvertRegex)
	})

	// Synthetic: the zero comment control value, which builds every pull request; no target showed this.
	t.Run("pull request without comment control reports COMMENTS_DISABLED", func(t *testing.T) {
		f := flattenCloudBuildEventFilter(nil, &cloudbuildpb.PullRequestFilter{})
		require.NotNil(t, f.pullRequestCommentControl)
		assert.Equal(t, "COMMENTS_DISABLED", *f.pullRequestCommentControl)
		assert.Nil(t, f.pullRequestBranch)
	})

	// Synthetic: no event filter set; no target showed this.
	t.Run("no filter leaves every field null", func(t *testing.T) {
		assert.Equal(t, cloudBuildEventFilter{}, flattenCloudBuildEventFilter(nil, nil))
	})
}

func TestCloudBuildEventFilterAddTo(t *testing.T) {
	// Synthetic: a push filter; the pull-request keys must read as null; no target showed this.
	args := map[string]*llx.RawData{}
	cloudBuildEventFilter{pushBranch: strPtr("^main$"), pushInvertRegex: new(bool)}.addTo(args)
	assert.Equal(t, "^main$", args["pushBranch"].Value)
	assert.Equal(t, false, args["pushInvertRegex"].Value)
	for _, k := range []string{"pushTag", "pullRequestBranch", "pullRequestCommentControl", "pullRequestInvertRegex"} {
		require.Contains(t, args, k)
		assert.Nil(t, args[k].Value, k)
	}
	assert.Len(t, args, 6)
}

func TestBitbucketServerTriggerConfigName(t *testing.T) {
	// Synthetic: the configured resource name wins; no target showed this.
	assert.Equal(t, "projects/p1/locations/global/bitbucketServerConfigs/b1",
		bitbucketServerTriggerConfigName(&cloudbuildpb.BitbucketServerTriggerConfig{
			BitbucketServerConfigResource: "projects/p1/locations/global/bitbucketServerConfigs/b1",
			BitbucketServerConfig:         &cloudbuildpb.BitbucketServerConfig{Name: "projects/p1/locations/global/bitbucketServerConfigs/other"},
		}))
	// Synthetic: only the embedded output-only config is set; no target showed this.
	assert.Equal(t, "projects/p1/locations/us-central1/bitbucketServerConfigs/b2",
		bitbucketServerTriggerConfigName(&cloudbuildpb.BitbucketServerTriggerConfig{
			BitbucketServerConfig: &cloudbuildpb.BitbucketServerConfig{Name: "projects/p1/locations/us-central1/bitbucketServerConfigs/b2"},
		}))
	assert.Equal(t, "", bitbucketServerTriggerConfigName(&cloudbuildpb.BitbucketServerTriggerConfig{}))
	assert.Equal(t, "", bitbucketServerTriggerConfigName(nil))
}

func TestBuildTriggerBitbucketServerAndDeveloperConnectConfig(t *testing.T) {
	t.Run("nil input returns nil", func(t *testing.T) {
		bb, err := buildTriggerBitbucketServerConfig(nil, "parent", "p1", nil)
		require.NoError(t, err)
		assert.Nil(t, bb)
		dc, err := buildTriggerDeveloperConnectConfig(nil, "parent", nil)
		require.NoError(t, err)
		assert.Nil(t, dc)
	})
}

func TestFindCloudBuildHostConfigWithoutMatchableName(t *testing.T) {
	list := func(*mqlGcpProjectCloudBuildService) *plugin.TValue[[]any] {
		t.Fatal("must not list connections")
		return nil
	}
	nameOf := func(any) string { return "" }
	// Synthetic: no connection named, and a name of another connection kind; no target showed this.
	for _, want := range []string{"", "projects/p1/locations/global/githubEnterpriseConfigs/x", "not-a-name"} {
		res, err := findCloudBuildHostConfig(nil, want, "p1", "bitbucketServerConfigs", list, nameOf)
		require.NoError(t, err)
		assert.Nil(t, res, want)
	}
}

func TestCloudBuildDigest(t *testing.T) {
	sha256 := []byte{0xde, 0xad, 0xbe, 0xef}
	sha512 := []byte{0x01, 0x02}

	// Synthetic: SHA-256 is preferred even when listed after SHA-512; no target showed this.
	d := cloudBuildDigest(&cloudbuildpb.FileHashes{FileHash: []*cloudbuildpb.Hash{
		{Type: cloudbuildpb.Hash_MD5, Value: []byte{0xff}},
		{Type: cloudbuildpb.Hash_SHA512, Value: sha512},
		{Type: cloudbuildpb.Hash_SHA256, Value: sha256},
	}})
	require.NotNil(t, d)
	assert.Equal(t, "sha256:deadbeef", *d)

	// Synthetic: only SHA-512; no target showed this.
	d = cloudBuildDigest(&cloudbuildpb.FileHashes{FileHash: []*cloudbuildpb.Hash{
		{Type: cloudbuildpb.Hash_SHA256},
		{Type: cloudbuildpb.Hash_SHA512, Value: sha512},
	}})
	require.NotNil(t, d)
	assert.Equal(t, "sha512:0102", *d)

	// Synthetic: only hashes that are no content digest; no target showed this.
	assert.Nil(t, cloudBuildDigest(&cloudbuildpb.FileHashes{FileHash: []*cloudbuildpb.Hash{
		{Type: cloudbuildpb.Hash_MD5, Value: []byte{0xff}},
		{Type: cloudbuildpb.Hash_GO_MODULE_H1, Value: []byte("h1:abc")},
		nil,
	}}))
	assert.Nil(t, cloudBuildDigest(nil))
}

func TestCloudBuildPushedArtifacts(t *testing.T) {
	t.Run("nil results give an empty list", func(t *testing.T) {
		res := cloudBuildPushedArtifacts(nil)
		require.NotNil(t, res)
		assert.Empty(t, res)
	})

	// Synthetic: a build pushing an OCI image index, a Docker image without a
	// reported digest, a generic artifact, and an npm package with only an
	// MD5 hash; no target showed this.
	t.Run("images first, then other kinds", func(t *testing.T) {
		res := cloudBuildPushedArtifacts(&cloudbuildpb.Results{
			Images: []*cloudbuildpb.BuiltImage{
				{
					Name:                    "us-docker.pkg.dev/p1/repo/app:v1",
					Digest:                  "sha256:aaaa",
					ArtifactRegistryPackage: "projects/p1/locations/us/repositories/repo/packages/app",
					OciMediaType:            cloudbuildpb.BuiltImage_IMAGE_INDEX,
				},
				nil,
				{Name: "gcr.io/p1/legacy"},
			},
			GenericArtifacts: []*cloudbuildpb.UploadedGenericArtifact{{
				Uri: "projects/p1/locations/us/repositories/r1/packages/bin/versions/v1",
				ArtifactFingerprint: &cloudbuildpb.FileHashes{FileHash: []*cloudbuildpb.Hash{
					{Type: cloudbuildpb.Hash_SHA256, Value: []byte{0xab}},
				}},
			}},
			NpmPackages: []*cloudbuildpb.UploadedNpmPackage{{
				Uri:        "https://us-npm.pkg.dev/p1/npm/pkg",
				FileHashes: &cloudbuildpb.FileHashes{FileHash: []*cloudbuildpb.Hash{{Type: cloudbuildpb.Hash_MD5, Value: []byte{0x01}}}},
			}},
			PythonPackages: []*cloudbuildpb.UploadedPythonPackage{nil},
		})
		require.Len(t, res, 4)

		assert.Equal(t, "CONTAINER_IMAGE", res[0].kind)
		assert.Equal(t, "us-docker.pkg.dev/p1/repo/app:v1", res[0].uri)
		assert.Equal(t, strPtr("sha256:aaaa"), res[0].digest)
		assert.Equal(t, "projects/p1/locations/us/repositories/repo/packages/app", res[0].artifactRegistryPackage)
		assert.Equal(t, strPtr("IMAGE_INDEX"), res[0].ociMediaType)

		assert.Equal(t, "gcr.io/p1/legacy", res[1].uri)
		assert.Nil(t, res[1].digest)
		assert.Equal(t, strPtr("OCI_MEDIA_TYPE_UNSPECIFIED"), res[1].ociMediaType)

		assert.Equal(t, "GENERIC", res[2].kind)
		assert.Equal(t, strPtr("sha256:ab"), res[2].digest)
		assert.Nil(t, res[2].ociMediaType)

		assert.Equal(t, "NPM_PACKAGE", res[3].kind)
		assert.Equal(t, "https://us-npm.pkg.dev/p1/npm/pkg", res[3].uri)
		assert.Nil(t, res[3].digest)
		assert.Nil(t, res[3].ociMediaType)
	})

	// Synthetic: one artifact of each remaining kind; no target showed this.
	t.Run("python, maven, and go module kinds", func(t *testing.T) {
		res := cloudBuildPushedArtifacts(&cloudbuildpb.Results{
			PythonPackages: []*cloudbuildpb.UploadedPythonPackage{{Uri: "py"}},
			MavenArtifacts: []*cloudbuildpb.UploadedMavenArtifact{{Uri: "mvn"}},
			GoModules:      []*cloudbuildpb.UploadedGoModule{{Uri: "go"}},
		})
		require.Len(t, res, 3)
		assert.Equal(t, []string{"PYTHON_PACKAGE", "MAVEN_ARTIFACT", "GO_MODULE"}, []string{res[0].kind, res[1].kind, res[2].kind})
		assert.Equal(t, []string{"py", "mvn", "go"}, []string{res[0].uri, res[1].uri, res[2].uri})
	})
}
