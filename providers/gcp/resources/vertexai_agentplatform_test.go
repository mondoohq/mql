// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"
	"time"

	"cloud.google.com/go/aiplatform/apiv1/aiplatformpb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/genproto/googleapis/type/interval"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestSessionExpiration(t *testing.T) {
	// Synthetic: a session created with an absolute expire time.
	exp := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	at, ttl := sessionExpiration(&aiplatformpb.Session{
		Expiration: &aiplatformpb.Session_ExpireTime{ExpireTime: timestamppb.New(exp)},
	})
	require.NotNil(t, at)
	assert.True(t, at.Equal(exp))
	assert.Nil(t, ttl)

	// Synthetic: a session created with a TTL.
	at, ttl = sessionExpiration(&aiplatformpb.Session{
		Expiration: &aiplatformpb.Session_Ttl{Ttl: durationpb.New(36 * time.Hour)},
	})
	assert.Nil(t, at)
	require.NotNil(t, ttl)
	assert.Equal(t, int64(36*3600), *ttl)

	// Synthetic: a session that does not expire reads null for both, not zero.
	at, ttl = sessionExpiration(&aiplatformpb.Session{})
	assert.Nil(t, at)
	assert.Nil(t, ttl)
}

func TestFeatureViewSourceOf(t *testing.T) {
	// Synthetic: BigQuery source.
	src := featureViewSourceOf(&aiplatformpb.FeatureView{
		Source: &aiplatformpb.FeatureView_BigQuerySource_{BigQuerySource: &aiplatformpb.FeatureView_BigQuerySource{
			Uri: "bq://p.d.t", EntityIdColumns: []string{"user_id"},
		}},
	})
	assert.Equal(t, "bigQuery", src.sourceType)
	assert.Equal(t, "bq://p.d.t", src.bigQueryUri)
	assert.Equal(t, []string{"user_id"}, src.entityIdColumns)
	assert.Nil(t, src.registry)

	// Synthetic: Feature Registry source.
	reg := &aiplatformpb.FeatureView_FeatureRegistrySource{
		FeatureGroups: []*aiplatformpb.FeatureView_FeatureRegistrySource_FeatureGroup{{FeatureGroupId: "fg1"}},
	}
	src = featureViewSourceOf(&aiplatformpb.FeatureView{
		Source: &aiplatformpb.FeatureView_FeatureRegistrySource_{FeatureRegistrySource: reg},
	})
	assert.Equal(t, "featureRegistry", src.sourceType)
	assert.Same(t, reg, src.registry)
	assert.Empty(t, src.bigQueryUri)

	// Synthetic: Vertex RAG source carries both a BigQuery URI and a corpus.
	src = featureViewSourceOf(&aiplatformpb.FeatureView{
		Source: &aiplatformpb.FeatureView_VertexRagSource_{VertexRagSource: &aiplatformpb.FeatureView_VertexRagSource{
			Uri: "bq://p.d.rag", RagCorpusId: 42,
		}},
	})
	assert.Equal(t, "vertexRag", src.sourceType)
	assert.Equal(t, "bq://p.d.rag", src.bigQueryUri)
	assert.Equal(t, int64(42), src.ragCorpusId)

	// Synthetic: no source.
	assert.Equal(t, "", featureViewSourceOf(&aiplatformpb.FeatureView{}).sourceType)
}

func TestFeatureViewFeatureGroupNames(t *testing.T) {
	view := "projects/123/locations/us-central1/featureOnlineStores/s/featureViews/v"

	// Synthetic: groups resolve in the view's project and region.
	names := featureViewFeatureGroupNames(view, &aiplatformpb.FeatureView_FeatureRegistrySource{
		FeatureGroups: []*aiplatformpb.FeatureView_FeatureRegistrySource_FeatureGroup{
			{FeatureGroupId: "a"}, {FeatureGroupId: ""}, {FeatureGroupId: "b"},
		},
	})
	assert.Equal(t, []string{
		"projects/123/locations/us-central1/featureGroups/a",
		"projects/123/locations/us-central1/featureGroups/b",
	}, names)

	// Synthetic: a source naming another project number uses that project.
	names = featureViewFeatureGroupNames(view, &aiplatformpb.FeatureView_FeatureRegistrySource{
		ProjectNumber: proto.Int64(456),
		FeatureGroups: []*aiplatformpb.FeatureView_FeatureRegistrySource_FeatureGroup{{FeatureGroupId: "a"}},
	})
	assert.Equal(t, []string{"projects/456/locations/us-central1/featureGroups/a"}, names)

	// Synthetic: no registry source.
	assert.Nil(t, featureViewFeatureGroupNames(view, nil))
}

func TestFeatureViewRagCorpusName(t *testing.T) {
	view := "projects/123/locations/europe-west4/featureOnlineStores/s/featureViews/v"
	assert.Equal(t, "projects/123/locations/europe-west4/ragCorpora/42", featureViewRagCorpusName(view, 42))
	// Synthetic: no corpus ID, or a name without a location, yields no reference.
	assert.Equal(t, "", featureViewRagCorpusName(view, 0))
	assert.Equal(t, "", featureViewRagCorpusName("projects/123", 42))
}

func TestParseBigQueryUri(t *testing.T) {
	p, d, tbl, ok := parseBigQueryUri("bq://my-project.my_dataset.my_table")
	assert.True(t, ok)
	assert.Equal(t, "my-project", p)
	assert.Equal(t, "my_dataset", d)
	assert.Equal(t, "my_table", tbl)

	// Synthetic: malformed URIs are refused.
	for _, uri := range []string{"", "my-project.my_dataset.my_table", "bq://p.d", "bq://p..t", "gs://b/o"} {
		_, _, _, ok := parseBigQueryUri(uri)
		assert.False(t, ok, uri)
	}
}

func TestFeatureViewSyncResultOf(t *testing.T) {
	start := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	end := start.Add(5 * time.Minute)
	// Synthetic: a finished, failed run.
	r := featureViewSyncResultOf(&aiplatformpb.FeatureViewSync{
		RunTime:     &interval.Interval{StartTime: timestamppb.New(start), EndTime: timestamppb.New(end)},
		FinalStatus: &statuspb.Status{Code: int32(codes.PermissionDenied), Message: "bigquery.tables.getData denied"},
		SyncSummary: &aiplatformpb.FeatureViewSync_SyncSummary{RowSynced: 10, TotalSlot: 2000},
	})
	require.NotNil(t, r.startedAt)
	assert.True(t, r.startedAt.Equal(start))
	require.NotNil(t, r.endedAt)
	assert.True(t, r.endedAt.Equal(end))
	require.NotNil(t, r.statusCode)
	assert.Equal(t, int64(codes.PermissionDenied), *r.statusCode)
	assert.Equal(t, "bigquery.tables.getData denied", r.statusMessage)
	require.NotNil(t, r.rowsSynced)
	assert.Equal(t, int64(10), *r.rowsSynced)
	require.NotNil(t, r.totalSlot)
	assert.Equal(t, int64(2000), *r.totalSlot)

	// Synthetic: a run still in progress reads null status and counts, not 0 (OK).
	r = featureViewSyncResultOf(&aiplatformpb.FeatureViewSync{
		RunTime: &interval.Interval{StartTime: timestamppb.New(start)},
	})
	assert.Nil(t, r.statusCode)
	assert.Nil(t, r.endedAt)
	assert.Nil(t, r.rowsSynced)
	assert.Nil(t, r.systemWatermarkTime)
}

func TestRagFileSourceOf(t *testing.T) {
	// Synthetic: Cloud Storage source.
	typ, uris, src := ragFileSourceOf(&aiplatformpb.RagFile{
		RagFileSource: &aiplatformpb.RagFile_GcsSource{GcsSource: &aiplatformpb.GcsSource{Uris: []string{"gs://b/doc.pdf"}}},
	})
	assert.Equal(t, "gcs", typ)
	assert.Equal(t, []string{"gs://b/doc.pdf"}, uris)
	assert.NotNil(t, src)

	// Synthetic: Slack source has no Cloud Storage URIs.
	typ, uris, src = ragFileSourceOf(&aiplatformpb.RagFile{
		RagFileSource: &aiplatformpb.RagFile_SlackSource{SlackSource: &aiplatformpb.SlackSource{}},
	})
	assert.Equal(t, "slack", typ)
	assert.Nil(t, uris)
	assert.NotNil(t, src)

	// Synthetic: SharePoint and Drive name their source type.
	typ, _, _ = ragFileSourceOf(&aiplatformpb.RagFile{
		RagFileSource: &aiplatformpb.RagFile_SharePointSources{SharePointSources: &aiplatformpb.SharePointSources{}},
	})
	assert.Equal(t, "sharePoint", typ)
	typ, _, _ = ragFileSourceOf(&aiplatformpb.RagFile{
		RagFileSource: &aiplatformpb.RagFile_GoogleDriveSource{GoogleDriveSource: &aiplatformpb.GoogleDriveSource{}},
	})
	assert.Equal(t, "googleDrive", typ)

	// Synthetic: no source.
	typ, uris, src = ragFileSourceOf(&aiplatformpb.RagFile{})
	assert.Equal(t, "", typ)
	assert.Nil(t, uris)
	assert.Nil(t, src)
}

func TestRagManagedDbTierOf(t *testing.T) {
	cfg := func(db *aiplatformpb.RagManagedDbConfig) *aiplatformpb.RagEngineConfig {
		return &aiplatformpb.RagEngineConfig{RagManagedDbConfig: db}
	}
	// Synthetic: each tier of the oneof.
	assert.Equal(t, "scaled", ragManagedDbTierOf(cfg(&aiplatformpb.RagManagedDbConfig{
		Tier: &aiplatformpb.RagManagedDbConfig_Scaled_{Scaled: &aiplatformpb.RagManagedDbConfig_Scaled{}},
	})))
	assert.Equal(t, "basic", ragManagedDbTierOf(cfg(&aiplatformpb.RagManagedDbConfig{
		Tier: &aiplatformpb.RagManagedDbConfig_Basic_{Basic: &aiplatformpb.RagManagedDbConfig_Basic{}},
	})))
	assert.Equal(t, "unprovisioned", ragManagedDbTierOf(cfg(&aiplatformpb.RagManagedDbConfig{
		Tier: &aiplatformpb.RagManagedDbConfig_Unprovisioned_{Unprovisioned: &aiplatformpb.RagManagedDbConfig_Unprovisioned{}},
	})))
	// Synthetic: no tier reported reads empty, not an invented default.
	assert.Equal(t, "", ragManagedDbTierOf(cfg(nil)))
	assert.Equal(t, "", ragManagedDbTierOf(nil))
}

func TestVertexaiRegionRefusal(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
	denied := status.Error(codes.PermissionDenied, "denied")

	// v13 behavior: a refused region reads as empty, not skipped.
	plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
	items, skipped, err := vertexaiRegionRefusal(denied, "test", "aiplatform.specialistPools.list")
	require.NoError(t, err)
	assert.Nil(t, items)
	assert.False(t, skipped)

	// Structured errors: the refusal is returned, classified Forbidden.
	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	_, _, err = vertexaiRegionRefusal(denied, "test", "aiplatform.specialistPools.list")
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	// A transport error passes through unclassified either way.
	transport := status.Error(codes.Unavailable, "connection reset")
	_, _, err = vertexaiRegionRefusal(transport, "test", "aiplatform.specialistPools.list")
	assert.Equal(t, transport, err)
	assert.False(t, errors.Is(err, llx.ErrForbidden))
}
