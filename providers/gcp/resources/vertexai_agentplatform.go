// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strings"
	"time"

	aiplatform "cloud.google.com/go/aiplatform/apiv1"
	"cloud.google.com/go/aiplatform/apiv1/aiplatformpb"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// vertexaiRegionRefusal is listRefusal for a per-region callback of
// listAcrossRegions: a refusal reads as an empty region unless structured
// errors are on, in which case it is returned classified.
func vertexaiRegionRefusal(err error, msg string, permission string) ([]any, bool, error) {
	items, err := listRefusal(err, msg, permission)
	return items, false, err
}

// vertexaiClientOptions are the options for a Vertex AI gRPC client on the
// regional endpoint of the resource named name.
func vertexaiClientOptions(runtime *plugin.Runtime, name string) ([]option.ClientOption, error) {
	conn := runtime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(aiplatform.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}
	endpoint, err := vertexaiEndpoint(vertexaiRegionFromName(name))
	if err != nil {
		return nil, err
	}
	return []option.ClientOption{
		option.WithCredentials(creds), connection.GRPCClientTraceOption(),
		option.WithEndpoint(endpoint),
	}, nil
}

// ---------------------------------------------------------------
// Agent Engine sessions
// ---------------------------------------------------------------

// sessionExpiration reads the expiration oneof of a session: an absolute
// expire time, or the TTL it was created with. Either may be absent.
func sessionExpiration(s *aiplatformpb.Session) (expiresAt *time.Time, ttlSeconds *int64) {
	if t := s.GetExpireTime(); t != nil {
		expiresAt = timestampAsTimePtr(t)
	}
	if d := s.GetTtl(); d != nil {
		secs := d.GetSeconds()
		ttlSeconds = &secs
	}
	return expiresAt, ttlSeconds
}

func (a *mqlGcpProjectVertexaiServiceReasoningEngine) sessions() ([]any, error) {
	if a.Name.Error != nil {
		return nil, a.Name.Error
	}
	name := a.Name.Data
	opts, err := vertexaiClientOptions(a.MqlRuntime, name)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	client, err := aiplatform.NewSessionClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	it := client.ListSessions(ctx, &aiplatformpb.ListSessionsRequest{Parent: name})
	res := []any{}
	for {
		s, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return listRefusal(err, "could not list reasoning engine sessions", "aiplatform.sessions.list")
		}
		// Session state and events hold conversation content and are never read.
		expiresAt, ttl := sessionExpiration(s)
		r, err := CreateResource(a.MqlRuntime, "gcp.project.vertexaiService.reasoningEngine.session", map[string]*llx.RawData{
			"name":        llx.StringData(s.GetName()),
			"displayName": llx.StringData(s.GetDisplayName()),
			"userId":      llx.StringData(s.GetUserId()),
			"labels":      llx.MapData(convert.MapToInterfaceMap(s.GetLabels()), types.String),
			"createdAt":   llx.TimeDataPtr(timestampAsTimePtr(s.GetCreateTime())),
			"updatedAt":   llx.TimeDataPtr(timestampAsTimePtr(s.GetUpdateTime())),
			"expiresAt":   llx.TimeDataPtr(expiresAt),
			"ttl":         llx.IntDataPtr(ttl),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlGcpProjectVertexaiServiceReasoningEngineSession) id() (string, error) {
	return a.Name.Data, a.Name.Error
}

// ---------------------------------------------------------------
// Feature views
// ---------------------------------------------------------------

// featureViewSource is the source oneof of a feature view, flattened.
type featureViewSource struct {
	sourceType      string
	bigQueryUri     string
	entityIdColumns []string
	registry        *aiplatformpb.FeatureView_FeatureRegistrySource
	ragCorpusId     int64
}

func featureViewSourceOf(fv *aiplatformpb.FeatureView) featureViewSource {
	switch {
	case fv.GetBigQuerySource() != nil:
		src := fv.GetBigQuerySource()
		return featureViewSource{sourceType: "bigQuery", bigQueryUri: src.GetUri(), entityIdColumns: src.GetEntityIdColumns()}
	case fv.GetFeatureRegistrySource() != nil:
		return featureViewSource{sourceType: "featureRegistry", registry: fv.GetFeatureRegistrySource()}
	case fv.GetVertexRagSource() != nil:
		src := fv.GetVertexRagSource()
		return featureViewSource{sourceType: "vertexRag", bigQueryUri: src.GetUri(), ragCorpusId: src.GetRagCorpusId()}
	}
	return featureViewSource{}
}

// featureViewFeatureGroupNames builds the resource names of the feature
// groups a Feature Registry source serves. The groups live in the view's
// region, under the source's project number when it names one and otherwise
// under the view's own project.
func featureViewFeatureGroupNames(viewName string, src *aiplatformpb.FeatureView_FeatureRegistrySource) []string {
	if src == nil {
		return nil
	}
	project := vertexaiProjectFromName(viewName)
	if src.ProjectNumber != nil {
		project = fmt.Sprintf("%d", src.GetProjectNumber())
	}
	region := vertexaiRegionFromName(viewName)
	if project == "" || region == "" {
		return nil
	}
	names := make([]string, 0, len(src.GetFeatureGroups()))
	for _, g := range src.GetFeatureGroups() {
		if g.GetFeatureGroupId() == "" {
			continue
		}
		names = append(names, fmt.Sprintf("projects/%s/locations/%s/featureGroups/%s", project, region, g.GetFeatureGroupId()))
	}
	return names
}

// featureViewRagCorpusName builds the resource name of the RAG corpus a
// Vertex RAG source serves, in the view's project and region.
func featureViewRagCorpusName(viewName string, ragCorpusId int64) string {
	project := vertexaiProjectFromName(viewName)
	region := vertexaiRegionFromName(viewName)
	if ragCorpusId == 0 || project == "" || region == "" {
		return ""
	}
	return fmt.Sprintf("projects/%s/locations/%s/ragCorpora/%d", project, region, ragCorpusId)
}

// parseBigQueryUri splits a BigQuery URI of the form
// bq://project.dataset.table into its parts.
func parseBigQueryUri(uri string) (project, dataset, table string, ok bool) {
	rest, found := strings.CutPrefix(uri, "bq://")
	if !found {
		return "", "", "", false
	}
	parts := strings.SplitN(rest, ".", 3)
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return "", "", "", false
	}
	return parts[0], parts[1], parts[2], true
}

type mqlGcpProjectVertexaiServiceFeatureOnlineStoreFeatureViewInternal struct {
	cacheProjectId     string
	cacheBigQueryUri   string
	cacheFeatureGroups []string
	cacheRagCorpus     string
}

func (a *mqlGcpProjectVertexaiServiceFeatureOnlineStore) featureViews() ([]any, error) {
	if a.Name.Error != nil {
		return nil, a.Name.Error
	}
	name := a.Name.Data
	opts, err := vertexaiClientOptions(a.MqlRuntime, name)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	client, err := aiplatform.NewFeatureOnlineStoreAdminClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	it := client.ListFeatureViews(ctx, &aiplatformpb.ListFeatureViewsRequest{Parent: name})
	res := []any{}
	for {
		fv, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return listRefusal(err, "could not list feature views", "aiplatform.featureViews.list")
		}
		r, err := newMqlVertexaiFeatureView(a.MqlRuntime, a.cacheProjectId, fv)
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func newMqlVertexaiFeatureView(runtime *plugin.Runtime, projectId string, fv *aiplatformpb.FeatureView) (*mqlGcpProjectVertexaiServiceFeatureOnlineStoreFeatureView, error) {
	src := featureViewSourceOf(fv)
	registry, err := protoToDict(src.registry)
	if err != nil {
		return nil, err
	}
	indexConfig, err := protoToDict(fv.GetIndexConfig())
	if err != nil {
		return nil, err
	}
	optimizedConfig, err := protoToDict(fv.GetOptimizedConfig())
	if err != nil {
		return nil, err
	}
	r, err := CreateResource(runtime, "gcp.project.vertexaiService.featureOnlineStore.featureView", map[string]*llx.RawData{
		"name":                   llx.StringData(fv.GetName()),
		"labels":                 llx.MapData(convert.MapToInterfaceMap(fv.GetLabels()), types.String),
		"etag":                   llx.StringData(fv.GetEtag()),
		"createdAt":              llx.TimeDataPtr(timestampAsTimePtr(fv.GetCreateTime())),
		"updatedAt":              llx.TimeDataPtr(timestampAsTimePtr(fv.GetUpdateTime())),
		"sourceType":             llx.StringData(src.sourceType),
		"bigQueryUri":            llx.StringData(src.bigQueryUri),
		"entityIdColumns":        llx.ArrayData(convert.SliceAnyToInterface(src.entityIdColumns), types.String),
		"featureRegistrySource":  llx.DictData(registry),
		"syncCron":               llx.StringData(fv.GetSyncConfig().GetCron()),
		"syncContinuous":         llx.BoolData(fv.GetSyncConfig().GetContinuous()),
		"indexConfig":            llx.DictData(indexConfig),
		"optimizedConfig":        llx.DictData(optimizedConfig),
		"bigtableReadAppProfile": llx.StringData(fv.GetBigtableMetadata().GetReadAppProfile()),
		"serviceAgentType":       llx.StringData(fv.GetServiceAgentType().String()),
		"serviceAccountEmail":    llx.StringData(fv.GetServiceAccountEmail()),
		"satisfiesPzs":           llx.BoolData(fv.GetSatisfiesPzs()),
		"satisfiesPzi":           llx.BoolData(fv.GetSatisfiesPzi()),
	})
	if err != nil {
		return nil, err
	}
	view := r.(*mqlGcpProjectVertexaiServiceFeatureOnlineStoreFeatureView)
	view.cacheProjectId = projectId
	view.cacheBigQueryUri = src.bigQueryUri
	view.cacheFeatureGroups = featureViewFeatureGroupNames(fv.GetName(), src.registry)
	view.cacheRagCorpus = featureViewRagCorpusName(fv.GetName(), src.ragCorpusId)
	return view, nil
}

func (a *mqlGcpProjectVertexaiServiceFeatureOnlineStoreFeatureView) id() (string, error) {
	return a.Name.Data, a.Name.Error
}

func (a *mqlGcpProjectVertexaiServiceFeatureOnlineStoreFeatureView) serviceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	if a.ServiceAccountEmail.Error != nil {
		return nil, a.ServiceAccountEmail.Error
	}
	return vertexaiServiceAccountRef(a.MqlRuntime, &a.ServiceAccount, a.cacheProjectId, a.ServiceAccountEmail.Data)
}

func (a *mqlGcpProjectVertexaiServiceFeatureOnlineStoreFeatureView) bigQueryTable() (*mqlGcpProjectBigqueryServiceTable, error) {
	project, dataset, table, ok := parseBigQueryUri(a.cacheBigQueryUri)
	if !ok {
		a.BigQueryTable.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "gcp.project.bigqueryService.table", map[string]*llx.RawData{
		"id":        llx.StringData(table),
		"projectId": llx.StringData(project),
		"datasetId": llx.StringData(dataset),
		"name":      llx.StringData(table),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectBigqueryServiceTable), nil
}

func (a *mqlGcpProjectVertexaiServiceFeatureOnlineStoreFeatureView) featureGroups() ([]any, error) {
	res := []any{}
	for _, name := range a.cacheFeatureGroups {
		match, err := findVertexaiResource(a.MqlRuntime, name, func(svc *mqlGcpProjectVertexaiService) ([]any, error) {
			l := svc.GetFeatureGroups()
			return l.Data, l.Error
		}, func(r any) string { return r.(*mqlGcpProjectVertexaiServiceFeatureGroup).Name.Data })
		if err != nil {
			return nil, err
		}
		if match == nil {
			log.Debug().Str("featureGroup", name).Msg("vertexai: feature group of a feature view not found")
			continue
		}
		res = append(res, match)
	}
	return res, nil
}

func (a *mqlGcpProjectVertexaiServiceFeatureOnlineStoreFeatureView) ragCorpus() (*mqlGcpProjectVertexaiServiceRagCorpus, error) {
	match, err := findVertexaiResource(a.MqlRuntime, a.cacheRagCorpus, func(svc *mqlGcpProjectVertexaiService) ([]any, error) {
		l := svc.GetRagCorpora()
		return l.Data, l.Error
	}, func(r any) string { return r.(*mqlGcpProjectVertexaiServiceRagCorpus).Name.Data })
	if err != nil {
		return nil, err
	}
	if match == nil {
		a.RagCorpus.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return match.(*mqlGcpProjectVertexaiServiceRagCorpus), nil
}

func (a *mqlGcpProjectVertexaiServiceFeatureOnlineStoreFeatureView) iamPolicy() ([]any, error) {
	if a.Name.Error != nil {
		return nil, a.Name.Error
	}
	name := a.Name.Data
	opts, err := vertexaiClientOptions(a.MqlRuntime, name)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	// The serving client: its IAM mixin reads the feature view's policy, and
	// the permission extractor tells it apart from the admin client that
	// reads the online store's.
	client, err := aiplatform.NewFeatureOnlineStoreClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	policy, err := client.GetIamPolicy(ctx, vertexaiIamPolicyRequest(name))
	return vertexaiIamPolicyBindings(a.MqlRuntime, &a.IamPolicy, name, policy, err, "aiplatform.featureViews.getIamPolicy")
}

func (a *mqlGcpProjectVertexaiServiceFeatureOnlineStoreFeatureView) public() (bool, error) {
	return publicFromIamPolicy(&a.Public, a.GetIamPolicy())
}

// featureViewSyncResult is a feature view sync run, flattened.
type featureViewSyncResult struct {
	startedAt           *time.Time
	endedAt             *time.Time
	statusCode          *int64
	statusMessage       string
	rowsSynced          *int64
	totalSlot           *int64
	systemWatermarkTime *time.Time
}

func featureViewSyncResultOf(s *aiplatformpb.FeatureViewSync) featureViewSyncResult {
	var res featureViewSyncResult
	if rt := s.GetRunTime(); rt != nil {
		res.startedAt = timestampAsTimePtr(rt.GetStartTime())
		res.endedAt = timestampAsTimePtr(rt.GetEndTime())
	}
	if st := s.GetFinalStatus(); st != nil {
		code := int64(st.GetCode())
		res.statusCode = &code
		res.statusMessage = st.GetMessage()
	}
	if sum := s.GetSyncSummary(); sum != nil {
		rows, slot := sum.GetRowSynced(), sum.GetTotalSlot()
		res.rowsSynced = &rows
		res.totalSlot = &slot
		res.systemWatermarkTime = timestampAsTimePtr(sum.GetSystemWatermarkTime())
	}
	return res
}

func (a *mqlGcpProjectVertexaiServiceFeatureOnlineStoreFeatureView) syncs() ([]any, error) {
	if a.Name.Error != nil {
		return nil, a.Name.Error
	}
	name := a.Name.Data
	opts, err := vertexaiClientOptions(a.MqlRuntime, name)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	client, err := aiplatform.NewFeatureOnlineStoreAdminClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	it := client.ListFeatureViewSyncs(ctx, &aiplatformpb.ListFeatureViewSyncsRequest{Parent: name})
	res := []any{}
	for {
		s, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return listRefusal(err, "could not list feature view syncs", "aiplatform.featureViewSyncs.list")
		}
		sr := featureViewSyncResultOf(s)
		r, err := CreateResource(a.MqlRuntime, "gcp.project.vertexaiService.featureOnlineStore.featureView.sync", map[string]*llx.RawData{
			"name":                llx.StringData(s.GetName()),
			"createdAt":           llx.TimeDataPtr(timestampAsTimePtr(s.GetCreateTime())),
			"startedAt":           llx.TimeDataPtr(sr.startedAt),
			"endedAt":             llx.TimeDataPtr(sr.endedAt),
			"statusCode":          llx.IntDataPtr(sr.statusCode),
			"statusMessage":       llx.StringData(sr.statusMessage),
			"rowsSynced":          llx.IntDataPtr(sr.rowsSynced),
			"totalSlot":           llx.IntDataPtr(sr.totalSlot),
			"systemWatermarkTime": llx.TimeDataPtr(sr.systemWatermarkTime),
			"satisfiesPzs":        llx.BoolData(s.GetSatisfiesPzs()),
			"satisfiesPzi":        llx.BoolData(s.GetSatisfiesPzi()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlGcpProjectVertexaiServiceFeatureOnlineStoreFeatureViewSync) id() (string, error) {
	return a.Name.Data, a.Name.Error
}

// ---------------------------------------------------------------
// RAG Engine files and configuration
// ---------------------------------------------------------------

// ragFileSourceOf names the source of a RAG file and returns its description.
func ragFileSourceOf(f *aiplatformpb.RagFile) (sourceType string, gcsUris []string, source proto.Message) {
	switch {
	case f.GetGcsSource() != nil:
		return "gcs", f.GetGcsSource().GetUris(), f.GetGcsSource()
	case f.GetGoogleDriveSource() != nil:
		return "googleDrive", nil, f.GetGoogleDriveSource()
	case f.GetDirectUploadSource() != nil:
		return "directUpload", nil, f.GetDirectUploadSource()
	case f.GetSlackSource() != nil:
		return "slack", nil, f.GetSlackSource()
	case f.GetJiraSource() != nil:
		return "jira", nil, f.GetJiraSource()
	case f.GetSharePointSources() != nil:
		return "sharePoint", nil, f.GetSharePointSources()
	}
	return "", nil, nil
}

func (a *mqlGcpProjectVertexaiServiceRagCorpus) ragFiles() ([]any, error) {
	if a.Name.Error != nil {
		return nil, a.Name.Error
	}
	name := a.Name.Data
	opts, err := vertexaiClientOptions(a.MqlRuntime, name)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	client, err := aiplatform.NewVertexRagDataClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	it := client.ListRagFiles(ctx, &aiplatformpb.ListRagFilesRequest{Parent: name})
	res := []any{}
	for {
		f, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return listRefusal(err, "could not list RAG files", "aiplatform.ragFiles.list")
		}
		sourceType, gcsUris, src := ragFileSourceOf(f)
		var source map[string]any
		if src != nil {
			d, err := protoToDict(src)
			if err != nil {
				return nil, err
			}
			source = d
		}
		r, err := CreateResource(a.MqlRuntime, "gcp.project.vertexaiService.ragCorpus.ragFile", map[string]*llx.RawData{
			"name":        llx.StringData(f.GetName()),
			"displayName": llx.StringData(f.GetDisplayName()),
			"description": llx.StringData(f.GetDescription()),
			"createdAt":   llx.TimeDataPtr(timestampAsTimePtr(f.GetCreateTime())),
			"updatedAt":   llx.TimeDataPtr(timestampAsTimePtr(f.GetUpdateTime())),
			"state":       llx.StringData(f.GetFileStatus().GetState().String()),
			"errorStatus": llx.StringData(f.GetFileStatus().GetErrorStatus()),
			"sourceType":  llx.StringData(sourceType),
			"gcsUris":     llx.ArrayData(convert.SliceAnyToInterface(gcsUris), types.String),
			"source":      llx.DictData(source),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlGcpProjectVertexaiServiceRagCorpusRagFile) id() (string, error) {
	return a.Name.Data, a.Name.Error
}

// ragManagedDbTierOf names the RagManagedDb tier of a RAG Engine config, or
// "" when the API reports none.
func ragManagedDbTierOf(cfg *aiplatformpb.RagEngineConfig) string {
	db := cfg.GetRagManagedDbConfig()
	switch {
	case db.GetScaled() != nil:
		return "scaled"
	case db.GetBasic() != nil:
		return "basic"
	case db.GetUnprovisioned() != nil:
		return "unprovisioned"
	}
	return ""
}

func (g *mqlGcpProjectVertexaiService) ragEngineConfigs() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(aiplatform.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	return g.listAcrossRegions("ragEngineConfigs", func(ctx context.Context, region string) ([]any, bool, error) {
		endpoint, err := vertexaiEndpoint(region)
		if err != nil {
			return nil, false, err
		}
		client, err := aiplatform.NewVertexRagDataClient(ctx,
			option.WithCredentials(creds), connection.GRPCClientTraceOption(),
			option.WithEndpoint(endpoint),
		)
		if err != nil {
			return nil, false, err
		}
		defer client.Close()

		cfg, err := client.GetRagEngineConfig(ctx, &aiplatformpb.GetRagEngineConfigRequest{
			Name: fmt.Sprintf("projects/%s/locations/%s/ragEngineConfig", projectId, region),
		})
		if err != nil {
			if isInapplicable(err) {
				return nil, true, nil
			}
			if s, ok := status.FromError(err); ok && s.Code() == codes.NotFound {
				return nil, false, nil
			}
			return vertexaiRegionRefusal(err, "could not get RAG Engine config", "aiplatform.ragEngineConfigs.get")
		}
		r, err := CreateResource(g.MqlRuntime, "gcp.project.vertexaiService.ragEngineConfig", map[string]*llx.RawData{
			"name":     llx.StringData(cfg.GetName()),
			"location": llx.StringData(region),
			"tier":     llx.StringData(ragManagedDbTierOf(cfg)),
		})
		if err != nil {
			return nil, false, err
		}
		return []any{r}, false, nil
	})
}

func (a *mqlGcpProjectVertexaiServiceRagEngineConfig) id() (string, error) {
	return a.Name.Data, a.Name.Error
}

// ---------------------------------------------------------------
// Specialist pools
// ---------------------------------------------------------------

func (g *mqlGcpProjectVertexaiService) specialistPools() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(aiplatform.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	return g.listAcrossRegions("specialistPools", func(ctx context.Context, region string) ([]any, bool, error) {
		endpoint, err := vertexaiEndpoint(region)
		if err != nil {
			return nil, false, err
		}
		client, err := aiplatform.NewSpecialistPoolClient(ctx,
			option.WithCredentials(creds), connection.GRPCClientTraceOption(),
			option.WithEndpoint(endpoint),
		)
		if err != nil {
			return nil, false, err
		}
		defer client.Close()

		it := client.ListSpecialistPools(ctx, &aiplatformpb.ListSpecialistPoolsRequest{
			Parent: fmt.Sprintf("projects/%s/locations/%s", projectId, region),
		})
		var items []any
		for {
			pool, err := it.Next()
			if err == iterator.Done {
				break
			}
			if err != nil {
				if isInapplicable(err) {
					return items, true, nil
				}
				return vertexaiRegionRefusal(err, "could not list specialist pools", "aiplatform.specialistPools.list")
			}
			r, err := CreateResource(g.MqlRuntime, "gcp.project.vertexaiService.specialistPool", map[string]*llx.RawData{
				"name":                    llx.StringData(pool.GetName()),
				"displayName":             llx.StringData(pool.GetDisplayName()),
				"managersCount":           llx.IntData(int64(pool.GetSpecialistManagersCount())),
				"managerEmails":           llx.ArrayData(convert.SliceAnyToInterface(pool.GetSpecialistManagerEmails()), types.String),
				"workerEmails":            llx.ArrayData(convert.SliceAnyToInterface(pool.GetSpecialistWorkerEmails()), types.String),
				"pendingDataLabelingJobs": llx.ArrayData(convert.SliceAnyToInterface(pool.GetPendingDataLabelingJobs()), types.String),
			})
			if err != nil {
				return nil, false, err
			}
			items = append(items, r)
		}
		return items, false, nil
	})
}

func (a *mqlGcpProjectVertexaiServiceSpecialistPool) id() (string, error) {
	return a.Name.Data, a.Name.Error
}
