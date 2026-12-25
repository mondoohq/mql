// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"google.golang.org/api/googleapi"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestAllResolvedResources(t *testing.T) {
	expected := []string{
		DiscoveryOrganization,
		DiscoveryFolders,
		DiscoveryProjects,
		DiscoveryComputeImages,
		DiscoveryComputeNetworks,
		DiscoveryComputeSubnetworks,
		DiscoveryComputeFirewalls,
		DiscoveryGkeClusters,
		DiscoveryStorageBuckets,
		DiscoveryBigQueryDatasets,
		DiscoverCloudSQLMySQL,
		DiscoverCloudSQLPostgreSQL,
		DiscoverCloudSQLSQLServer,
		DiscoverCloudDNSZones,
		DiscoverCloudKMSKeyrings,
		DiscoverMemorystoreRedis,
		DiscoverMemorystoreRedisCluster,
		DiscoveryComputeInstances,
		DiscoverSecretManager,
		DiscoverPubSubTopics,
		DiscoverPubSubSubscriptions,
		DiscoverPubSubSnapshots,
		DiscoverCloudRunServices,
		DiscoverCloudRunJobs,
		DiscoverCloudFunctions,
		DiscoverDataprocClusters,
		DiscoverLoggingBuckets,
		DiscoverApiKeys,
		DiscoverIamServiceAccounts,
		DiscoverAlloyDBClusters,
		DiscoverSpannerInstances,
		DiscoverFirestoreDatabases,
		DiscoverBigtableInstances,
		DiscoverMemorystoreInstances,
		DiscoverArtifactRegistryRepos,
		DiscoverMemcacheInstances,
		DiscoverVertexAIJobs,
		DiscoverVertexAIEndpoints,
		DiscoverVertexAIPipelineJobs,
		DiscoverVertexAINotebookRuntimeTemplates,
		DiscoverVertexAINotebookRuntimes,
		DiscoverVertexAIReasoningEngines,
		DiscoverVertexAIIndexEndpoints,
		DiscoverWorkbenchInstances,
		DiscoverDiscoveryEngineDataStores,
		DiscoverDiscoveryEngineEngines,
		DiscoverDiscoveryEngineDataConnectors,
		DiscoverModelArmorTemplates,
		DiscoverDatastreamProfiles,
	}
	require.ElementsMatch(t, expected, All)
}

func TestAutoResolvedResources(t *testing.T) {
	expected := []string{
		DiscoveryOrganization,
		DiscoveryFolders,
		DiscoveryProjects,
		DiscoveryComputeImages,
		DiscoveryComputeNetworks,
		DiscoveryComputeSubnetworks,
		DiscoveryComputeFirewalls,
		DiscoveryGkeClusters,
		DiscoveryStorageBuckets,
		DiscoveryBigQueryDatasets,
		DiscoverCloudSQLMySQL,
		DiscoverCloudSQLPostgreSQL,
		DiscoverCloudSQLSQLServer,
		DiscoverCloudDNSZones,
		DiscoverCloudKMSKeyrings,
		DiscoverMemorystoreRedis,
		DiscoverMemorystoreRedisCluster,
		DiscoveryComputeInstances,
		DiscoverSecretManager,
		DiscoverPubSubTopics,
		DiscoverPubSubSubscriptions,
		DiscoverCloudRunServices,
		DiscoverCloudRunJobs,
		DiscoverCloudFunctions,
		DiscoverDataprocClusters,
		DiscoverLoggingBuckets,
		DiscoverApiKeys,
		DiscoverIamServiceAccounts,
		DiscoverAlloyDBClusters,
		DiscoverSpannerInstances,
		DiscoverFirestoreDatabases,
		DiscoverBigtableInstances,
		DiscoverMemorystoreInstances,
		DiscoverArtifactRegistryRepos,
		DiscoverMemcacheInstances,
		DiscoverVertexAIJobs,
		DiscoverVertexAIEndpoints,
		DiscoverVertexAIPipelineJobs,
		DiscoverVertexAINotebookRuntimeTemplates,
		DiscoverVertexAINotebookRuntimes,
		DiscoverVertexAIReasoningEngines,
		DiscoverVertexAIIndexEndpoints,
		DiscoverWorkbenchInstances,
		DiscoverDiscoveryEngineDataStores,
		DiscoverDiscoveryEngineEngines,
		DiscoverDiscoveryEngineDataConnectors,
		DiscoverModelArmorTemplates,
		DiscoverDatastreamProfiles,
	}
	require.ElementsMatch(t, expected, Auto)
}

// Additional resources must stay out of the default set but remain reachable,
// both through "all" and by naming them explicitly.
func TestAdditionalResourcesAreNotDiscoveredByDefault(t *testing.T) {
	for _, target := range AdditionalResources {
		require.NotContains(t, Auto, target, "%s must not be in the auto set", target)
		require.Contains(t, All, target, "%s must still be in the all set", target)

		auto := getDiscoveryTargets(&inventory.Config{
			Discover: &inventory.Discovery{Targets: []string{DiscoveryAuto}},
		})
		require.NotContains(t, auto, target)

		explicit := getDiscoveryTargets(&inventory.Config{
			Discover: &inventory.Discovery{Targets: []string{target}},
		})
		require.Contains(t, explicit, target)
	}
}

func TestGetDiscoveryTargets(t *testing.T) {
	cases := []struct {
		name    string
		targets []string
		want    []string
	}{
		{
			name:    "empty returns nothing",
			targets: []string{},
			want:    []string{},
		},
		{
			name:    "all",
			targets: []string{"all"},
			want:    All,
		},
		{
			name:    "all with extras",
			targets: []string{"all", "projects", "instances"},
			want:    All,
		},
		{
			name:    "auto",
			targets: []string{"auto"},
			want:    Auto,
		},
		{
			name:    "auto with extras already in auto",
			targets: []string{"auto", "cloud-dns-zones", "compute-images"},
			want:    Auto,
		},
		{
			name:    "auto with unique extras",
			targets: []string{"auto", "some-custom-target"},
			want:    append(slices.Clone(Auto), "some-custom-target"),
		},
		{
			name:    "explicit targets",
			targets: []string{"cloud-dns-zones", "compute-images", "projects", "instances"},
			want:    []string{DiscoverCloudDNSZones, DiscoveryComputeImages, DiscoveryProjects, DiscoveryComputeInstances},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := &inventory.Config{
				Discover: &inventory.Discovery{
					Targets: tc.targets,
				},
			}
			got := getDiscoveryTargets(config)
			require.ElementsMatch(t, tc.want, got)
		})
	}
}

func TestRunDiscoveryStep(t *testing.T) {
	t.Run("returns nil and runs fn on success", func(t *testing.T) {
		called := false
		err := runDiscoveryStep("compute-instances", func() error {
			called = true
			return nil
		})
		require.NoError(t, err)
		require.True(t, called)
	})

	t.Run("swallows skippable errors (403)", func(t *testing.T) {
		err := runDiscoveryStep("cloud-kms-keyrings", func() error {
			return &googleapi.Error{Code: 403, Message: "permission denied"}
		})
		require.NoError(t, err, "skippable errors must not fail the whole discovery")
	})

	t.Run("swallows skippable errors (gRPC PermissionDenied)", func(t *testing.T) {
		err := runDiscoveryStep("pubsub-topics", func() error {
			return status.Error(codes.PermissionDenied, "no access")
		})
		require.NoError(t, err)
	})

	t.Run("swallows API-not-enabled errors", func(t *testing.T) {
		err := runDiscoveryStep("dataproc-clusters", func() error {
			return &googleapi.Error{Code: 403, Message: "Cloud Dataproc API has not been used in project foo before"}
		})
		require.NoError(t, err)
	})

	t.Run("propagates non-skippable errors", func(t *testing.T) {
		orig := errors.New("connection reset")
		err := runDiscoveryStep("compute-instances", func() error {
			return orig
		})
		require.ErrorIs(t, err, orig)
	})

	t.Run("emits a one-line API-name message", func(t *testing.T) {
		// Capture zerolog output into a buffer for inspection.
		var buf bytes.Buffer
		origLogger := log.Logger
		log.Logger = zerolog.New(&buf)
		defer func() { log.Logger = origLogger }()

		err := runDiscoveryStep("memorystore-instances", func() error {
			return &googleapi.Error{
				Code:    403,
				Message: "Memorystore API has not been used in project luna-common before or it is disabled. Enable it by visiting https://console.developers.google.com/apis/api/memorystore.googleapis.com/overview?project=luna-common then retry.",
			}
		})
		require.NoError(t, err)

		out := buf.String()
		require.Contains(t, out,
			`"message":"Memorystore API not available. Skipping memorystore-instances discovery"`,
			"log message should embed both the API name and the target")
		require.NotContains(t, out, "console.developers.google.com",
			"log line should not embed the full wrapped GCP error blob")
	})
}

func TestGCPAPIServiceRe(t *testing.T) {
	cases := []struct {
		name string
		msg  string
		want string // captured group, "" means no match
	}{
		{
			name: "googleapi 403, single-word service",
			msg:  "googleapi: Error 403: Memorystore API has not been used in project luna-common before or it is disabled",
			want: "Memorystore",
		},
		{
			name: "gRPC PermissionDenied, multi-word service",
			msg:  "rpc error: code = PermissionDenied desc = Cloud Memorystore for Memcached API has not been used in project luna-common before",
			want: "Cloud Memorystore for Memcached",
		},
		{
			name: "two-word service",
			msg:  "googleapi: Error 403: Cloud KMS API has not been used in project foo",
			want: "Cloud KMS",
		},
		{
			name: "no match on plain permission denied",
			msg:  "rpc error: code = PermissionDenied desc = caller does not have permission",
			want: "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := gcpAPIServiceRe.FindStringSubmatch(tc.msg)
			if tc.want == "" {
				require.Len(t, m, 0)
				return
			}
			require.Len(t, m, 2)
			require.Equal(t, tc.want, m[1])
		})
	}
}

func TestPropagateProjectLabelsToAssets(t *testing.T) {
	t.Run("fills missing keys and preserves asset labels on collision", func(t *testing.T) {
		assets := []*inventory.Asset{
			{Labels: map[string]string{"env": "prod"}}, // "env" must win over project label
			{Labels: map[string]string{}},              // empty map gets all project labels
			nil,                                        // nil asset is skipped safely
			{Labels: nil},                              // nil map gets initialized + filled
		}
		projectLabels := map[string]string{"env": "shared", "team": "platform"}

		propagateProjectLabelsToAssets(assets, projectLabels)

		require.Equal(t, map[string]string{"env": "prod", "team": "platform"}, assets[0].Labels)
		require.Equal(t, map[string]string{"env": "shared", "team": "platform"}, assets[1].Labels)
		require.Equal(t, map[string]string{"env": "shared", "team": "platform"}, assets[3].Labels)
	})

	t.Run("no project labels leaves assets untouched", func(t *testing.T) {
		assets := []*inventory.Asset{{Labels: map[string]string{"env": "prod"}}}
		propagateProjectLabelsToAssets(assets, map[string]string{})
		require.Equal(t, map[string]string{"env": "prod"}, assets[0].Labels)
	})
}

func TestRegionalAssetName(t *testing.T) {
	// Measured: shape of a Vertex AI endpoint created with a display name,
	// 2026-12-21 (id replaced).
	require.Equal(t, "us-central1/my-endpoint", regionalAssetName("us-central1", "my-endpoint", "1234567890"))
	// Synthetic: empty displayName falls back to the id; no target showed this.
	require.Equal(t, "us-central1/1234567890", regionalAssetName("us-central1", "", "1234567890"))
}

// Synthetic: these cases cover how steps are scheduled and merged, not API data.
func TestRunDiscoverySteps(t *testing.T) {
	named := func(names ...string) []*inventory.Asset {
		var res []*inventory.Asset
		for _, n := range names {
			res = append(res, &inventory.Asset{Name: n})
		}
		return res
	}
	names := func(assets []*inventory.Asset) []string {
		res := []string{}
		for _, a := range assets {
			res = append(res, a.Name)
		}
		return res
	}

	t.Run("assets keep the order of the steps", func(t *testing.T) {
		got, err := runDiscoverySteps([]discoveryStep{
			{group: "slow", target: "a", run: func() ([]*inventory.Asset, error) {
				time.Sleep(20 * time.Millisecond)
				return named("a1", "a2"), nil
			}},
			{group: "fast", target: "b", run: func() ([]*inventory.Asset, error) { return named("b1"), nil }},
			{group: "slow", target: "c", run: func() ([]*inventory.Asset, error) { return named("c1"), nil }},
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"a1", "a2", "b1", "c1"}, names(got))
	})

	t.Run("groups run in parallel and steps of one group do not", func(t *testing.T) {
		var inGroup, all, peak atomic.Int32
		step := func(group string) discoveryStep {
			return discoveryStep{group: group, target: group, run: func() ([]*inventory.Asset, error) {
				if group == "shared" {
					assert.Equal(t, int32(1), inGroup.Add(1))
					defer inGroup.Add(-1)
				}
				n := all.Add(1)
				defer all.Add(-1)
				for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
				}
				time.Sleep(20 * time.Millisecond)
				return nil, nil
			}}
		}
		_, err := runDiscoverySteps([]discoveryStep{step("shared"), step("shared"), step("shared"), step("other")})
		require.NoError(t, err)
		assert.Equal(t, int32(2), peak.Load())
	})

	t.Run("a refused step keeps its first assets and the other steps", func(t *testing.T) {
		got, err := runDiscoverySteps([]discoveryStep{
			{group: "a", target: "a", run: func() ([]*inventory.Asset, error) {
				return named("a1"), status.Error(codes.PermissionDenied, "denied")
			}},
			{group: "a", target: "b", run: func() ([]*inventory.Asset, error) { return named("b1"), nil }},
		})
		require.NoError(t, err)
		assert.Equal(t, []string{"a1", "b1"}, names(got))
	})

	t.Run("any other error fails the discovery", func(t *testing.T) {
		boom := errors.New("boom")
		_, err := runDiscoverySteps([]discoveryStep{
			{group: "a", target: "a", run: func() ([]*inventory.Asset, error) { return nil, boom }},
			{group: "b", target: "b", run: func() ([]*inventory.Asset, error) { return named("b1"), nil }},
		})
		assert.Equal(t, boom, err)
	})
}

// A Vertex AI step outside vertexAITargets would compute the project's
// vertexai field from several goroutines.
func TestVertexAITargetsAreComplete(t *testing.T) {
	var want []string
	for _, target := range All {
		if strings.HasPrefix(target, "vertexai-") {
			want = append(want, target)
		}
	}
	assert.ElementsMatch(t, want, vertexAITargets)
}

// Synthetic: a panic in one step reaches the goroutine that serves the request.
func TestRunDiscoveryStepsPanicsInTheCaller(t *testing.T) {
	assert.PanicsWithValue(t, "nil pointer", func() {
		_, _ = runDiscoverySteps([]discoveryStep{
			{group: "a", target: "a", run: func() ([]*inventory.Asset, error) { return nil, nil }},
			{group: "b", target: "b", run: func() ([]*inventory.Asset, error) { panic("nil pointer") }},
		})
	})
}
