// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"cloud.google.com/go/aiplatform/apiv1/aiplatformpb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
	aiplatformrest "google.golang.org/api/aiplatform/v1"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestVertexaiEndpointInternetReachable(t *testing.T) {
	cases := []struct {
		name    string
		network string
		psc     bool
		want    bool
	}{
		// Synthetic: an endpoint with no network and no PSC, served on the
		// shared {region}-aiplatform.googleapis.com host or, when dedicated,
		// on its own public DNS name.
		{name: "shared or dedicated public endpoint", want: true},
		// Synthetic: an endpoint peered into a VPC network.
		{name: "VPC-peered endpoint", network: "projects/123/global/networks/default", want: false},
		// Synthetic: an endpoint exposed only through Private Service Connect.
		{name: "PSC endpoint", psc: true, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, vertexaiEndpointInternetReachable(tc.network, tc.psc))
		})
	}
}

func TestVertexaiPscEnabled(t *testing.T) {
	// Synthetic: PSC set only through the current config message, the way the
	// API reports endpoints created after the top-level flag was deprecated.
	assert.True(t, vertexaiPscEnabled(false, &aiplatformpb.PrivateServiceConnectConfig{EnablePrivateServiceConnect: true}))
	// Synthetic: PSC set only through the deprecated top-level flag.
	assert.True(t, vertexaiPscEnabled(true, nil))
	// Synthetic: a config message that does not enable PSC.
	assert.False(t, vertexaiPscEnabled(false, &aiplatformpb.PrivateServiceConnectConfig{}))
	// Synthetic: no PSC configuration at all.
	assert.False(t, vertexaiPscEnabled(false, nil))
}

func TestRagCorpusBackendOf(t *testing.T) {
	t.Run("RAG managed database", func(t *testing.T) {
		// Synthetic: the default backend of a new corpus.
		b := ragCorpusBackendOf(&aiplatformpb.RagCorpus{
			BackendConfig: &aiplatformpb.RagCorpus_VectorDbConfig{VectorDbConfig: &aiplatformpb.RagVectorDbConfig{
				VectorDb: &aiplatformpb.RagVectorDbConfig_RagManagedDb_{RagManagedDb: &aiplatformpb.RagVectorDbConfig_RagManagedDb{}},
			}},
		})
		assert.Equal(t, "ragManagedDb", b.backendType)
		assert.Empty(t, b.pineconeIndexName)
		assert.Equal(t, secretVersionRef{}, b.apiKeySecret)
	})

	t.Run("Pinecone with an API key secret", func(t *testing.T) {
		// Synthetic: a corpus whose embeddings live in Pinecone, reached with a
		// key held in Secret Manager.
		b := ragCorpusBackendOf(&aiplatformpb.RagCorpus{
			BackendConfig: &aiplatformpb.RagCorpus_VectorDbConfig{VectorDbConfig: &aiplatformpb.RagVectorDbConfig{
				VectorDb: &aiplatformpb.RagVectorDbConfig_Pinecone_{Pinecone: &aiplatformpb.RagVectorDbConfig_Pinecone{IndexName: "docs-index"}},
				ApiAuth: &aiplatformpb.ApiAuth{AuthConfig: &aiplatformpb.ApiAuth_ApiKeyConfig_{
					ApiKeyConfig: &aiplatformpb.ApiAuth_ApiKeyConfig{ApiKeySecretVersion: "projects/p1/secrets/pinecone-key/versions/3"},
				}},
			}},
		})
		assert.Equal(t, "pinecone", b.backendType)
		assert.Equal(t, "docs-index", b.pineconeIndexName)
		assert.Equal(t, secretVersionRef{project: "p1", secret: "pinecone-key", version: "3"}, b.apiKeySecret)
		assert.Empty(t, b.servingConfig)
	})

	t.Run("Vertex Vector Search", func(t *testing.T) {
		// Synthetic: a corpus backed by a Vector Search index.
		b := ragCorpusBackendOf(&aiplatformpb.RagCorpus{
			BackendConfig: &aiplatformpb.RagCorpus_VectorDbConfig{VectorDbConfig: &aiplatformpb.RagVectorDbConfig{
				VectorDb: &aiplatformpb.RagVectorDbConfig_VertexVectorSearch_{VertexVectorSearch: &aiplatformpb.RagVectorDbConfig_VertexVectorSearch{
					IndexEndpoint: "projects/p1/locations/us-central1/indexEndpoints/1",
					Index:         "projects/p1/locations/us-central1/indexes/2",
				}},
			}},
		})
		assert.Equal(t, "vertexVectorSearch", b.backendType)
		assert.Equal(t, "projects/p1/locations/us-central1/indexes/2", b.vectorSearchIndex)
		assert.Equal(t, "projects/p1/locations/us-central1/indexEndpoints/1", b.vectorSearchIndexEndpoint)
	})

	t.Run("Vertex AI Search", func(t *testing.T) {
		// Synthetic: a corpus that retrieves from a Vertex AI Search serving config.
		cfg := "projects/p1/locations/global/collections/default_collection/engines/e1/servingConfigs/default_search"
		b := ragCorpusBackendOf(&aiplatformpb.RagCorpus{
			BackendConfig: &aiplatformpb.RagCorpus_VertexAiSearchConfig{VertexAiSearchConfig: &aiplatformpb.VertexAiSearchConfig{ServingConfig: cfg}},
		})
		assert.Equal(t, "vertexAiSearch", b.backendType)
		assert.Equal(t, cfg, b.servingConfig)
	})

	t.Run("no backend reported", func(t *testing.T) {
		// Synthetic: the API omits the backend.
		assert.Equal(t, ragCorpusBackend{}, ragCorpusBackendOf(&aiplatformpb.RagCorpus{}))
	})
}

func TestParseSecretVersionName(t *testing.T) {
	// Synthetic: a global secret pinned to a version.
	assert.Equal(t, secretVersionRef{project: "p1", secret: "s1", version: "3"},
		parseSecretVersionName("projects/p1/secrets/s1/versions/3"))
	// Synthetic: a regional secret following latest.
	assert.Equal(t, secretVersionRef{project: "p1", location: "us-east1", secret: "s1", version: "latest"},
		parseSecretVersionName("projects/p1/locations/us-east1/secrets/s1/versions/latest"))
	// Synthetic: a secret name without a version is not a version name.
	assert.Equal(t, secretVersionRef{}, parseSecretVersionName("projects/p1/secrets/s1"))
	// Synthetic: empty when no API key is configured.
	assert.Equal(t, secretVersionRef{}, parseSecretVersionName(""))
}

func TestReasoningEngineDeploymentOf(t *testing.T) {
	t.Run("source code deployment from Developer Connect", func(t *testing.T) {
		// Synthetic: an ADK agent deployed from a Git repository with plain
		// and secret-backed env vars, a PSC interface and scaling bounds.
		minI, maxI := int32(1), int32(5)
		spec := &aiplatformpb.ReasoningEngineSpec{
			DeploymentSpec: &aiplatformpb.ReasoningEngineSpec_DeploymentSpec{
				Env: []*aiplatformpb.EnvVar{{Name: "MODE", Value: "prod"}, {Name: "REGION", Value: "us"}},
				SecretEnv: []*aiplatformpb.SecretEnvVar{
					{Name: "DB_PASSWORD", SecretRef: &aiplatformpb.SecretRef{Secret: "db-password", Version: "3"}},
					{Name: "DB_PASSWORD_OLD", SecretRef: &aiplatformpb.SecretRef{Secret: "db-password", Version: "2"}},
					{Name: "SHARED", SecretRef: &aiplatformpb.SecretRef{Secret: "projects/shared-proj/secrets/api-key"}},
					{Name: "BROKEN"},
				},
				PscInterfaceConfig: &aiplatformpb.PscInterfaceConfig{NetworkAttachment: "projects/p1/regions/us-central1/networkAttachments/agents"},
				MinInstances:       &minI,
				MaxInstances:       &maxI,
			},
			DeploymentSource: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_{SourceCodeSpec: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec{
				Source: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_DeveloperConnectSource_{
					DeveloperConnectSource: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_DeveloperConnectSource{
						Config: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_DeveloperConnectConfig{
							GitRepositoryLink: "projects/p1/locations/us-central1/connections/gh/gitRepositoryLinks/agent",
							Revision:          "main",
						},
					},
				},
				LanguageSpec: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_PythonSpec_{
					PythonSpec: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_PythonSpec{Version: "3.12"},
				},
			}},
		}

		d := reasoningEngineDeploymentOf(spec, "p1")
		assert.Equal(t, []string{"MODE", "REGION"}, d.envVarNames)
		assert.Equal(t, []reasoningEngineSecretRef{
			{project: "p1", secret: "db-password"},
			{project: "shared-proj", secret: "api-key"},
		}, d.secrets)
		assert.Equal(t, "projects/p1/regions/us-central1/networkAttachments/agents", d.networkAttachment)
		require.NotNil(t, d.minInstances)
		assert.Equal(t, int64(1), *d.minInstances)
		require.NotNil(t, d.maxInstances)
		assert.Equal(t, int64(5), *d.maxInstances)
		assert.Equal(t, "projects/p1/locations/us-central1/connections/gh/gitRepositoryLinks/agent", d.sourceRepository)
		assert.Equal(t, "main", d.revision)
		assert.Equal(t, "3.12", d.pythonVersion)
		assert.Empty(t, d.containerImage)
	})

	t.Run("container deployment", func(t *testing.T) {
		// Synthetic: an agent deployed from a container image, no scaling set.
		spec := &aiplatformpb.ReasoningEngineSpec{
			DeploymentSource: &aiplatformpb.ReasoningEngineSpec_ContainerSpec_{ContainerSpec: &aiplatformpb.ReasoningEngineSpec_ContainerSpec{
				ImageUri: "us-docker.pkg.dev/p1/agents/agent:1",
			}},
		}
		d := reasoningEngineDeploymentOf(spec, "p1")
		assert.Equal(t, "us-docker.pkg.dev/p1/agents/agent:1", d.containerImage)
		assert.Nil(t, d.minInstances)
		assert.Nil(t, d.maxInstances)
		assert.Empty(t, d.envVarNames)
		assert.Empty(t, d.secrets)
		assert.Empty(t, d.sourceRepository)
	})

	t.Run("pickled package", func(t *testing.T) {
		// Synthetic: the older package spec carries the Python version.
		spec := &aiplatformpb.ReasoningEngineSpec{
			PackageSpec: &aiplatformpb.ReasoningEngineSpec_PackageSpec{PythonVersion: "3.10"},
		}
		assert.Equal(t, "3.10", reasoningEngineDeploymentOf(spec, "p1").pythonVersion)
	})

	t.Run("no spec", func(t *testing.T) {
		// Synthetic: the API returned no spec.
		d := reasoningEngineDeploymentOf(nil, "p1")
		assert.Empty(t, d.envVarNames)
		assert.Nil(t, d.minInstances)
	})
}

func TestReasoningEngineEffectiveIdentityOf(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		// Synthetic: field names and values from the ReasoningEngineSpec of
		// the Vertex AI v1 REST discovery document (revision 20261114); no
		// reasoning engine was available to read.
		{
			name: "agent identity",
			body: `{"name":"projects/p/locations/us-central1/reasoningEngines/456","spec":{"identityType":"AGENT_IDENTITY","effectiveIdentity":"agents.global.org-1.system.id.goog/resources/aiplatform/projects/123/locations/us-central1/reasoningEngines/456"}}`,
			want: "agents.global.org-1.system.id.goog/resources/aiplatform/projects/123/locations/us-central1/reasoningEngines/456",
		},
		// Synthetic: a dedicated service account; effectiveIdentity is that
		// account, not serviceAccount read back.
		{
			name: "service account",
			body: `{"spec":{"identityType":"SERVICE_ACCOUNT","serviceAccount":"other@p.iam.gserviceaccount.com","effectiveIdentity":"agent@p.iam.gserviceaccount.com"}}`,
			want: "agent@p.iam.gserviceaccount.com",
		},
		// Synthetic: an engine without a spec.
		{name: "no spec", body: `{"name":"projects/p/locations/us-central1/reasoningEngines/1"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var engine aiplatformrest.GoogleCloudAiplatformV1ReasoningEngine
			require.NoError(t, json.Unmarshal([]byte(tc.body), &engine))
			assert.Equal(t, tc.want, reasoningEngineEffectiveIdentityOf(&engine))
		})
	}
	assert.Equal(t, "", reasoningEngineEffectiveIdentityOf(nil))
}

func TestReasoningEngineIdentityTypeOf(t *testing.T) {
	// Synthetic: enum values from aiplatformpb v1.128.0.
	assert.Equal(t, "AGENT_IDENTITY", reasoningEngineIdentityTypeOf(&aiplatformpb.ReasoningEngineSpec{
		IdentityType: aiplatformpb.ReasoningEngineSpec_AGENT_IDENTITY,
	}))
	assert.Equal(t, "SERVICE_ACCOUNT", reasoningEngineIdentityTypeOf(&aiplatformpb.ReasoningEngineSpec{
		IdentityType: aiplatformpb.ReasoningEngineSpec_SERVICE_ACCOUNT,
	}))
	// Synthetic: unspecified reads as empty, as the REST API reported it.
	assert.Equal(t, "", reasoningEngineIdentityTypeOf(&aiplatformpb.ReasoningEngineSpec{}))
	assert.Equal(t, "", reasoningEngineIdentityTypeOf(nil))
}

func TestReasoningEngineGitSource(t *testing.T) {
	gitSpec := func(url, dir, rev string) *aiplatformpb.ReasoningEngineSpec {
		return &aiplatformpb.ReasoningEngineSpec{
			DeploymentSource: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_{SourceCodeSpec: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec{
				Source: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_GitSource_{
					GitSource: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_GitSource{Url: url, Dir: dir, Revision: rev},
				},
			}},
		}
	}

	t.Run("public repository on a branch", func(t *testing.T) {
		// Synthetic: a public GitHub repository built from main.
		d := reasoningEngineDeploymentOf(gitSpec("https://GitHub.com/example/agent.git", "agents/support", "main"), "p1")
		assert.Equal(t, "github.com", d.gitSourceUrlHost)
		assert.Equal(t, "https", d.gitSourceUrlScheme)
		assert.Equal(t, "agents/support", d.gitSourceDirectory)
		assert.Equal(t, "main", d.revision)
		require.NotNil(t, d.revisionPinned)
		assert.False(t, *d.revisionPinned)
		assert.Empty(t, d.sourceRepository)
	})

	t.Run("public repository pinned to a commit", func(t *testing.T) {
		// Synthetic: a full 40-digit commit SHA.
		d := reasoningEngineDeploymentOf(gitSpec("https://github.com/example/agent", "", "9fceb02d0ae598e95dc970b74767f19372d61af8"), "p1")
		require.NotNil(t, d.revisionPinned)
		assert.True(t, *d.revisionPinned)
	})

	t.Run("developer connect on a tag", func(t *testing.T) {
		// Synthetic: Developer Connect source at a tag, which can move.
		spec := &aiplatformpb.ReasoningEngineSpec{
			DeploymentSource: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_{SourceCodeSpec: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec{
				Source: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_DeveloperConnectSource_{
					DeveloperConnectSource: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_DeveloperConnectSource{
						Config: &aiplatformpb.ReasoningEngineSpec_SourceCodeSpec_DeveloperConnectConfig{Revision: "v1.2.0"},
					},
				},
			}},
		}
		d := reasoningEngineDeploymentOf(spec, "p1")
		require.NotNil(t, d.revisionPinned)
		assert.False(t, *d.revisionPinned)
		assert.Empty(t, d.gitSourceUrlHost)
	})

	t.Run("not from git", func(t *testing.T) {
		// Synthetic: a container deployment has no revision to pin.
		spec := &aiplatformpb.ReasoningEngineSpec{
			DeploymentSource: &aiplatformpb.ReasoningEngineSpec_ContainerSpec_{ContainerSpec: &aiplatformpb.ReasoningEngineSpec_ContainerSpec{ImageUri: "x"}},
		}
		assert.Nil(t, reasoningEngineDeploymentOf(spec, "p1").revisionPinned)
	})
}

func TestIsFullCommitSha(t *testing.T) {
	// Synthetic: SHA-1 and SHA-256 commit ids, and refs that are not pins.
	assert.True(t, isFullCommitSha("9fceb02d0ae598e95dc970b74767f19372d61af8"))
	assert.True(t, isFullCommitSha("9FCEB02D0AE598E95DC970B74767F19372D61AF8"))
	assert.True(t, isFullCommitSha("5e1c309dae7f45e0f39b1bf3ac3cd9db12e7d689a7ce4e0fbc7f1c3ddc8f5a1e"))
	assert.False(t, isFullCommitSha("9fceb02"))
	assert.False(t, isFullCommitSha("main"))
	assert.False(t, isFullCommitSha("refs/heads/9fceb02d0ae598e95dc970b74767f19372d61a"))
	assert.False(t, isFullCommitSha("9fceb02d0ae598e95dc970b74767f19372d61afg"))
	assert.False(t, isFullCommitSha(""))
}

func TestServiceAccountEmailOf(t *testing.T) {
	// Synthetic: both formats the BuildSpec.service_account comment allows.
	assert.Equal(t, "build@p1.iam.gserviceaccount.com", serviceAccountEmailOf("projects/p1/serviceAccounts/build@p1.iam.gserviceaccount.com"))
	assert.Equal(t, "build@p1.iam.gserviceaccount.com", serviceAccountEmailOf("build@p1.iam.gserviceaccount.com"))
	assert.Equal(t, "", serviceAccountEmailOf(""))
}

func TestVertexaiRESTEndpoint(t *testing.T) {
	// Synthetic: region names in the GCP shape.
	for region, want := range map[string]string{
		"europe-west4":            "https://europe-west4-aiplatform.googleapis.com/",
		"us-central1":             "https://us-central1-aiplatform.googleapis.com/",
		"northamerica-northeast2": "https://northamerica-northeast2-aiplatform.googleapis.com/",
	} {
		got, err := vertexaiRESTEndpoint(region)
		require.NoError(t, err, region)
		assert.Equal(t, want, got)
	}
	// Synthetic: values that are not a region must never reach the host name.
	for _, region := range []string{"", "evil.com/x", "us-central1.attacker", "us-central1/", "US-CENTRAL1", "global", "us-central1@x"} {
		got, err := vertexaiRESTEndpoint(region)
		assert.Error(t, err, region)
		assert.Empty(t, got, region)
	}
}

func TestVertexaiEndpoint(t *testing.T) {
	// Synthetic: region names in the GCP shape.
	for region, want := range map[string]string{
		"us-central1":             "us-central1-aiplatform.googleapis.com:443",
		"europe-west4":            "europe-west4-aiplatform.googleapis.com:443",
		"northamerica-northeast2": "northamerica-northeast2-aiplatform.googleapis.com:443",
	} {
		got, err := vertexaiEndpoint(region)
		require.NoError(t, err, region)
		assert.Equal(t, want, got)
	}
	// Synthetic: a region parsed from a crafted resource name must never reach
	// the host name the scanner's credentials are sent to.
	for _, region := range []string{"", "evil.com/x", "US-CENTRAL1", "us-central1.attacker", "us-central1:8443", "us-central1@x", "global"} {
		got, err := vertexaiEndpoint(region)
		assert.Error(t, err, region)
		assert.Empty(t, got, region)
	}
	// Synthetic: the region of a crafted name is refused end to end.
	_, err := vertexaiEndpoint(vertexaiRegionFromName("projects/p/locations/evil.com/x/endpoints/1"))
	assert.Error(t, err)
}

func TestParseReasoningEngineSecret(t *testing.T) {
	// Synthetic: the documented bare secret name, a full name, and malformed values.
	assert.Equal(t, reasoningEngineSecretRef{project: "p1", secret: "s"}, parseReasoningEngineSecret("s", "p1"))
	assert.Equal(t, reasoningEngineSecretRef{project: "p2", secret: "s"}, parseReasoningEngineSecret("projects/p2/secrets/s", "p1"))
	assert.Equal(t, reasoningEngineSecretRef{}, parseReasoningEngineSecret("", "p1"))
	assert.Equal(t, reasoningEngineSecretRef{}, parseReasoningEngineSecret("projects/p2/secrets/s/versions/1", "p1"))
}

func TestVertexaiNameWithoutProject(t *testing.T) {
	// Synthetic: list results use the project number, references the ID.
	assert.Equal(t, "locations/us-central1/indexes/2", vertexaiNameWithoutProject("projects/123/locations/us-central1/indexes/2"))
	assert.Equal(t,
		vertexaiNameWithoutProject("projects/123/locations/us-central1/indexes/2"),
		vertexaiNameWithoutProject("projects/my-proj/locations/us-central1/indexes/2"))
	assert.Equal(t, "indexes/2", vertexaiNameWithoutProject("indexes/2"))
}

func TestVertexaiIamPolicyBindingsRefusals(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })

	// Synthetic: the gRPC codes a GetIamPolicy call answers with.
	denied := status.Error(codes.PermissionDenied, "caller lacks aiplatform.endpoints.getIamPolicy")
	unimplemented := status.Error(codes.Unimplemented, "method not supported for this resource")
	unavailable := status.Error(codes.Unavailable, "backend unavailable")

	for _, structured := range []bool{false, true} {
		if structured {
			plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
		} else {
			plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
		}

		var field plugin.TValue[[]any]
		res, err := vertexaiIamPolicyBindings(nil, &field, "projects/p/locations/l/endpoints/1", nil, denied, "aiplatform.endpoints.getIamPolicy")
		assert.Nil(t, res)
		if structured {
			require.Error(t, err)
			assert.True(t, errors.Is(err, llx.ErrForbidden))
		} else {
			assert.NoError(t, err)
			assert.True(t, field.IsNull())
		}

		res, err = vertexaiIamPolicyBindings(nil, &field, "projects/p/locations/l/reasoningEngines/1", nil, unimplemented)
		assert.Nil(t, res)
		if structured {
			require.Error(t, err)
			assert.True(t, errors.Is(err, llx.ErrNotApplicable))
		} else {
			assert.NoError(t, err)
		}

		_, err = vertexaiIamPolicyBindings(nil, &field, "projects/p/locations/l/endpoints/1", nil, unavailable)
		assert.Equal(t, unavailable, err)
	}
}

func TestVertexaiRegionalLocations(t *testing.T) {
	// Synthetic: ListLocations answers with regions, a global entry, a
	// multi-region and a duplicate.
	got := vertexaiRegionalLocations([]string{"us-central1", "global", "europe-west4", "us", "us-central1", "me-central2"})
	assert.Equal(t, []string{"us-central1", "europe-west4", "me-central2"}, got)

	assert.Empty(t, vertexaiRegionalLocations(nil))
}

func TestVertexaiCandidateRegionsFallsBackWithoutConnection(t *testing.T) {
	// Synthetic: no runtime to ask, so the built-in list is used.
	svc := &mqlGcpProjectVertexaiService{}
	assert.Equal(t, vertexaiRegions, svc.candidateRegions())
}

func TestVertexaiScheduleTargetOf(t *testing.T) {
	const template = "projects/123/locations/us-central1/notebookRuntimeTemplates/7"
	notebook := func(job *aiplatformpb.NotebookExecutionJob) *aiplatformpb.Schedule {
		return &aiplatformpb.Schedule{Request: &aiplatformpb.Schedule_CreateNotebookExecutionJobRequest{
			CreateNotebookExecutionJobRequest: &aiplatformpb.CreateNotebookExecutionJobRequest{NotebookExecutionJob: job},
		}}
	}
	pipeline := func(job *aiplatformpb.PipelineJob) *aiplatformpb.Schedule {
		return &aiplatformpb.Schedule{Request: &aiplatformpb.Schedule_CreatePipelineJobRequest{
			CreatePipelineJobRequest: &aiplatformpb.CreatePipelineJobRequest{PipelineJob: job},
		}}
	}
	// Synthetic: every request shape the API documents; no target showed these.
	cases := []struct {
		name string
		in   *aiplatformpb.Schedule
		want vertexaiScheduleTarget
	}{
		{
			name: "pipeline",
			in:   pipeline(&aiplatformpb.PipelineJob{ServiceAccount: "sa@p.iam.gserviceaccount.com", Network: "projects/123/global/networks/vpc"}),
			want: vertexaiScheduleTarget{requestType: new("PIPELINE_JOB"), serviceAccount: "sa@p.iam.gserviceaccount.com", network: "projects/123/global/networks/vpc"},
		},
		{
			// The default account is not named: only the API knows it.
			name: "pipeline without a service account",
			in:   pipeline(&aiplatformpb.PipelineJob{}),
			want: vertexaiScheduleTarget{requestType: new("PIPELINE_JOB")},
		},
		{
			name: "notebook run as a user from a template",
			in: notebook(&aiplatformpb.NotebookExecutionJob{
				ExecutionIdentity: &aiplatformpb.NotebookExecutionJob_ExecutionUser{ExecutionUser: "user@example.com"},
				EnvironmentSpec:   &aiplatformpb.NotebookExecutionJob_NotebookRuntimeTemplateResourceName{NotebookRuntimeTemplateResourceName: template},
			}),
			want: vertexaiScheduleTarget{requestType: new("NOTEBOOK_EXECUTION_JOB"), executionUser: new("user@example.com"), notebookRuntimeTemplate: template},
		},
		{
			name: "notebook run as a service account in its own environment",
			in: notebook(&aiplatformpb.NotebookExecutionJob{
				ExecutionIdentity: &aiplatformpb.NotebookExecutionJob_ServiceAccount{ServiceAccount: "nb@p.iam.gserviceaccount.com"},
				EnvironmentSpec: &aiplatformpb.NotebookExecutionJob_CustomEnvironmentSpec_{CustomEnvironmentSpec: &aiplatformpb.NotebookExecutionJob_CustomEnvironmentSpec{
					NetworkSpec: &aiplatformpb.NetworkSpec{Network: "projects/123/global/networks/nb"},
				}},
			}),
			want: vertexaiScheduleTarget{requestType: new("NOTEBOOK_EXECUTION_JOB"), serviceAccount: "nb@p.iam.gserviceaccount.com", network: "projects/123/global/networks/nb"},
		},
		{name: "no request", in: &aiplatformpb.Schedule{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, vertexaiScheduleTargetOf(tc.in))
		})
	}
}

func TestVertexaiJobsOfSchedule(t *testing.T) {
	// Synthetic: jobs name their schedule by project number or ID; the same
	// schedule ID in another region is a different schedule, and a job started
	// by hand names none.
	jobs := []any{
		"projects/123/locations/us-central1/schedules/9",
		"projects/my-proj/locations/us-central1/schedules/9",
		"projects/123/locations/europe-west1/schedules/9",
		"",
	}
	got := vertexaiJobsOfSchedule("projects/my-proj/locations/us-central1/schedules/9", jobs, func(j any) string { return j.(string) })
	assert.Equal(t, jobs[:2], got)
	assert.Empty(t, vertexaiJobsOfSchedule("", jobs, func(j any) string { return j.(string) }))
}

func TestVertexaiPipelineJobTasks(t *testing.T) {
	const name = "projects/p1/locations/us-central1/pipelineJobs/train"
	start := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	detailed := &aiplatformpb.PipelineJob{Name: name, JobDetail: &aiplatformpb.PipelineJobDetail{TaskDetails: []*aiplatformpb.PipelineTaskDetail{
		{
			TaskId: 1, TaskName: "prepare", State: aiplatformpb.PipelineTaskDetail_FAILED,
			StartTime: timestamppb.New(start), EndTime: timestamppb.New(start.Add(time.Minute)),
			Error: &rpcstatus.Status{Message: "out of memory"},
		},
		{TaskId: 2, TaskName: "train", State: aiplatformpb.PipelineTaskDetail_PENDING},
	}}}

	// Synthetic: a job that was listed, then read on its own. Both calls share
	// one cached resource.
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	listed, err := newMqlVertexaiPipelineJob(runtime, &aiplatformpb.PipelineJob{Name: name})
	require.NoError(t, err)
	assert.True(t, listed.Tasks.IsNull())
	assert.True(t, listed.TaskCount.IsNull())

	job, err := newMqlVertexaiPipelineJob(runtime, detailed)
	require.NoError(t, err)
	require.NoError(t, job.setTasks(detailed))
	assert.False(t, job.Tasks.IsNull())
	assert.Equal(t, int64(2), job.TaskCount.Data)
	require.Len(t, job.Tasks.Data, 2)

	failed := job.Tasks.Data[0].(*mqlGcpProjectVertexaiServicePipelineJobTask)
	assert.Equal(t, int64(1), failed.Id.Data)
	assert.Equal(t, "prepare", failed.Name.Data)
	assert.Equal(t, "FAILED", failed.State.Data)
	assert.Equal(t, start, failed.StartedAt.Data.UTC())
	assert.Equal(t, start.Add(time.Minute), failed.EndedAt.Data.UTC())
	assert.Equal(t, "out of memory", failed.ErrorMessage.Data)

	pending := job.Tasks.Data[1].(*mqlGcpProjectVertexaiServicePipelineJobTask)
	assert.True(t, pending.StartedAt.IsNull())
	assert.True(t, pending.EndedAt.IsNull())
	assert.True(t, pending.ErrorMessage.IsNull())

	t.Run("no run details", func(t *testing.T) {
		// Synthetic: a job the API returns without details stays unknown.
		runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
		bare := &aiplatformpb.PipelineJob{Name: name}
		job, err := newMqlVertexaiPipelineJob(runtime, bare)
		require.NoError(t, err)
		require.NoError(t, job.setTasks(bare))
		assert.True(t, job.Tasks.IsNull())
	})
}

func TestLimitPipelineTasks(t *testing.T) {
	ids := func(tasks []*aiplatformpb.PipelineTaskDetail) []int64 {
		res := []int64{}
		for _, task := range tasks {
			res = append(res, task.TaskId)
		}
		return res
	}
	// Synthetic: failures near the end of a run that is over the limit.
	tasks := []*aiplatformpb.PipelineTaskDetail{
		{TaskId: 1, State: aiplatformpb.PipelineTaskDetail_SUCCEEDED},
		{TaskId: 2, State: aiplatformpb.PipelineTaskDetail_SUCCEEDED},
		{TaskId: 3, State: aiplatformpb.PipelineTaskDetail_SUCCEEDED},
		{TaskId: 4, State: aiplatformpb.PipelineTaskDetail_FAILED},
		{TaskId: 5, State: aiplatformpb.PipelineTaskDetail_CANCELLED},
	}
	assert.Equal(t, []int64{1, 2, 3, 4, 5}, ids(limitPipelineTasks(tasks, 5)))
	assert.Equal(t, []int64{1, 4, 5}, ids(limitPipelineTasks(tasks, 3)))
	assert.Equal(t, []int64{4}, ids(limitPipelineTasks(tasks, 1)))
}

func TestVertexaiPipelineJobPscInterface(t *testing.T) {
	t.Run("set", func(t *testing.T) {
		// Synthetic: an interface with one peered domain.
		runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
		job, err := newMqlVertexaiPipelineJob(runtime, &aiplatformpb.PipelineJob{
			Name: "projects/p1/locations/us-central1/pipelineJobs/train",
			PscInterfaceConfig: &aiplatformpb.PscInterfaceConfig{
				NetworkAttachment: "projects/p1/regions/us-central1/networkAttachments/pipelines",
				DnsPeeringConfigs: []*aiplatformpb.DnsPeeringConfig{{Domain: "corp.example.com.", TargetProject: "host", TargetNetwork: "shared"}},
			},
		})
		require.NoError(t, err)
		assert.Equal(t, "projects/p1/regions/us-central1/networkAttachments/pipelines", job.NetworkAttachment.Data)
		require.Len(t, job.DnsPeerings.Data, 1)
		peering := job.DnsPeerings.Data[0].(*mqlGcpProjectVertexaiServicePipelineJobDnsPeering)
		assert.Equal(t, "corp.example.com.", peering.Domain.Data)
		assert.Equal(t, "host", peering.TargetProjectId.Data)
		assert.Equal(t, "projects/host/global/networks/shared", peering.cacheTargetNetwork)
	})

	t.Run("unset", func(t *testing.T) {
		// Synthetic: a job without an interface.
		runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
		job, err := newMqlVertexaiPipelineJob(runtime, &aiplatformpb.PipelineJob{Name: "projects/p1/locations/us-central1/pipelineJobs/train"})
		require.NoError(t, err)
		assert.Empty(t, job.NetworkAttachment.Data)
		assert.Empty(t, job.DnsPeerings.Data)
	})
}

func TestVertexaiNotebookRuntimeTemplate(t *testing.T) {
	const template = "projects/p1/locations/us-central1/notebookRuntimeTemplates/t1"

	t.Run("set", func(t *testing.T) {
		// Synthetic: the runtime's template was already read.
		runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
		want, err := newMqlVertexaiNotebookRuntimeTemplate(runtime, &aiplatformpb.NotebookRuntimeTemplate{Name: template})
		require.NoError(t, err)
		rt, err := newMqlVertexaiNotebookRuntime(runtime, "p1", &aiplatformpb.NotebookRuntime{
			Name:                       "projects/p1/locations/us-central1/notebookRuntimes/r1",
			NotebookRuntimeTemplateRef: &aiplatformpb.NotebookRuntimeTemplateRef{NotebookRuntimeTemplate: template},
		})
		require.NoError(t, err)
		got := rt.GetNotebookRuntimeTemplate()
		require.NoError(t, got.Error)
		assert.Same(t, want, got.Data)
	})

	t.Run("unset", func(t *testing.T) {
		// Synthetic: a runtime that names no template.
		runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
		rt, err := newMqlVertexaiNotebookRuntime(runtime, "p1", &aiplatformpb.NotebookRuntime{Name: "projects/p1/locations/us-central1/notebookRuntimes/r1"})
		require.NoError(t, err)
		got := rt.GetNotebookRuntimeTemplate()
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
	})
}
