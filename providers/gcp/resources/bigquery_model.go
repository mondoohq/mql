// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	bqv2 "google.golang.org/api/bigquery/v2"
	"google.golang.org/api/option"
)

// getRESTService returns the BigQuery v2 REST service for the dataset's
// project. Model and routine details (remote model info, training runs, Spark
// and remote function options, security mode) are only exposed by the REST
// representation; the cloud.google.com/go/bigquery metadata types drop them.
func (g *mqlGcpProjectBigqueryServiceDataset) getRESTService() (*bqv2.Service, error) {
	g.restOnce.Do(func() {
		conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
		httpClient, err := conn.Client(bqv2.BigqueryScope)
		if err != nil {
			g.restErr = err
			return
		}
		g.rest, g.restErr = bqv2.NewService(context.Background(), option.WithHTTPClient(httpClient))
	})
	return g.rest, g.restErr
}

func (g *mqlGcpProjectBigqueryServiceDataset) models() ([]any, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId, datasetId := g.ProjectId.Data, g.Id.Data

	svc, err := g.getRESTService()
	if err != nil {
		return nil, err
	}
	ctx := context.Background()

	var modelIds []string
	err = svc.Models.List(projectId, datasetId).Pages(ctx, func(page *bqv2.ListModelsResponse) error {
		for _, m := range page.Models {
			if m == nil || m.ModelReference == nil || m.ModelReference.ModelId == "" {
				continue
			}
			modelIds = append(modelIds, m.ModelReference.ModelId)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	res := []any{}
	for _, modelId := range modelIds {
		// models.list returns only a summary; the remote model info, training
		// runs, and encryption configuration need models.get.
		m, err := svc.Models.Get(projectId, datasetId, modelId).Context(ctx).Do()
		if err != nil {
			return nil, err
		}
		mqlModel, err := newMqlBigqueryModel(g.MqlRuntime, projectId, datasetId, m)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlModel)
	}
	return res, nil
}

type mqlGcpProjectBigqueryServiceModelInternal struct {
	cacheKmsKeyName        string
	cacheConnectionName    string
	cacheVertexAiModelName string
	cacheVertexAiEndpoint  string
}

func newMqlBigqueryModel(runtime *plugin.Runtime, projectId, datasetId string, m *bqv2.Model) (*mqlGcpProjectBigqueryServiceModel, error) {
	modelId := ""
	if m.ModelReference != nil {
		modelId = m.ModelReference.ModelId
		if m.ModelReference.ProjectId != "" {
			projectId = m.ModelReference.ProjectId
		}
		if m.ModelReference.DatasetId != "" {
			datasetId = m.ModelReference.DatasetId
		}
	}

	remote := m.RemoteModelInfo
	if remote == nil {
		remote = &bqv2.RemoteModelInfo{}
	}
	last := lastBigqueryTrainingRun(m.TrainingRuns)
	opts := &bqv2.TrainingOptions{}
	vertexAiModelId := ""
	if last != nil {
		if last.TrainingOptions != nil {
			opts = last.TrainingOptions
		}
		vertexAiModelId = last.VertexAiModelId
	}

	optimal := make([]any, 0, len(m.OptimalTrialIds))
	for _, id := range m.OptimalTrialIds {
		optimal = append(optimal, id)
	}

	res, err := CreateResource(runtime, "gcp.project.bigqueryService.model", map[string]*llx.RawData{
		"id":                     llx.StringData(modelId),
		"datasetId":              llx.StringData(datasetId),
		"projectId":              llx.StringData(projectId),
		"name":                   llx.StringData(m.FriendlyName),
		"description":            llx.StringData(m.Description),
		"location":               llx.StringData(m.Location),
		"labels":                 llx.MapData(convert.MapToInterfaceMap(m.Labels), types.String),
		"created":                bigqueryMillisTime(m.CreationTime),
		"modified":               bigqueryMillisTime(m.LastModifiedTime),
		"type":                   llx.StringData(m.ModelType),
		"expirationTime":         bigqueryMillisTime(m.ExpirationTime),
		"remoteEndpoint":         llx.StringData(remote.Endpoint),
		"remoteServiceType":      llx.StringData(remote.RemoteServiceType),
		"remoteModelVersion":     llx.StringData(remote.RemoteModelVersion),
		"remoteMaxBatchingRows":  llx.IntData(remote.MaxBatchingRows),
		"remoteSpeechRecognizer": llx.StringData(remote.SpeechRecognizer),
		"featureColumns":         llx.ArrayData(bigqueryStandardSqlFieldNames(m.FeatureColumns), types.String),
		"labelColumns":           llx.ArrayData(bigqueryStandardSqlFieldNames(m.LabelColumns), types.String),
		"transformColumns":       llx.ArrayData(bigqueryTransformColumns(m.TransformColumns), types.Dict),
		"trainingRunCount":       llx.IntData(len(m.TrainingRuns)),
		"lastTrainingRunTime":    bigqueryTrainingRunTime(last),
		"modelRegistry":          llx.StringData(opts.ModelRegistry),
		"huggingFaceModelId":     llx.StringData(opts.HuggingFaceModelId),
		"modelGardenModelName":   llx.StringData(opts.ModelGardenModelName),
		"importedModelUri":       llx.StringData(opts.ModelUri),
		"hparamTrialCount":       llx.IntData(len(m.HparamTrials)),
		"defaultTrialId":         llx.IntData(m.DefaultTrialId),
		"optimalTrialIds":        llx.ArrayData(optimal, types.Int),
	})
	if err != nil {
		return nil, err
	}
	model := res.(*mqlGcpProjectBigqueryServiceModel)
	if m.EncryptionConfiguration != nil {
		model.cacheKmsKeyName = m.EncryptionConfiguration.KmsKeyName
	}
	model.cacheConnectionName = remote.Connection
	model.cacheVertexAiEndpoint = vertexaiEndpointNameFromURL(remote.Endpoint)
	model.cacheVertexAiModelName = bigqueryVertexAiModelName(projectId, m.Location, vertexAiModelId)
	return model, nil
}

func (g *mqlGcpProjectBigqueryServiceModel) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	if g.cacheKmsKeyName == "" {
		g.KmsKey.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	res, err := NewResource(g.MqlRuntime, "gcp.project.kmsService.keyring.cryptokey",
		map[string]*llx.RawData{"resourcePath": llx.StringData(g.cacheKmsKeyName)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectKmsServiceKeyringCryptokey), nil
}

func (g *mqlGcpProjectBigqueryServiceModel) connection() (*mqlGcpProjectBigqueryServiceConnection, error) {
	return bigqueryConnectionByName(g.MqlRuntime, &g.Connection, g.ProjectId.Data, g.cacheConnectionName)
}

func (g *mqlGcpProjectBigqueryServiceModel) vertexAiEndpoint() (*mqlGcpProjectVertexaiServiceEndpoint, error) {
	ok, err := vertexaiRefInProject(g.MqlRuntime, g.ProjectId.Data, g.cacheVertexAiEndpoint)
	if err != nil {
		return nil, err
	}
	if !ok {
		g.VertexAiEndpoint.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveVertexaiEndpointRef(g.MqlRuntime, &g.VertexAiEndpoint, g.cacheVertexAiEndpoint)
}

func (g *mqlGcpProjectBigqueryServiceModel) vertexAiModel() (*mqlGcpProjectVertexaiServiceModel, error) {
	ok, err := vertexaiRefInProject(g.MqlRuntime, g.ProjectId.Data, g.cacheVertexAiModelName)
	if err != nil {
		return nil, err
	}
	if !ok {
		g.VertexAiModel.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return resolveVertexaiModelRef(g.MqlRuntime, &g.VertexAiModel, g.cacheVertexAiModelName)
}

// vertexaiRefInProject reports whether a Vertex AI resource name read from API
// data belongs to the scanned project and names a region vertexaiEndpoint
// accepts. A reference that fails either check reads as null rather than as
// an error.
func vertexaiRefInProject(runtime *plugin.Runtime, projectId, name string) (bool, error) {
	if name == "" {
		return false, nil
	}
	if _, err := vertexaiEndpoint(vertexaiRegionFromName(name)); err != nil {
		return false, nil
	}
	return inScannedProject(runtime, projectId, vertexaiProjectFromName(name))
}

// projectRefMatches reports whether the project segment of a reference names
// the scanned project, by project ID or by project number.
func projectRefMatches(refProject, projectId, projectNumber string) bool {
	if refProject == "" || projectId == "" {
		return false
	}
	return refProject == projectId || (projectNumber != "" && refProject == projectNumber)
}

// inScannedProject reports whether refProject, the project segment of a
// reference read from API data, is the scanned project. The project number is
// looked up only when the reference is numeric. A number that cannot be read
// is no match.
func inScannedProject(runtime *plugin.Runtime, projectId, refProject string) (bool, error) {
	if projectRefMatches(refProject, projectId, "") {
		return true, nil
	}
	if projectId == "" || !isAllDigits(refProject) {
		return false, nil
	}
	p, err := projectRefById(runtime, projectId)
	if err != nil || p == nil {
		return false, err
	}
	number := p.GetNumber()
	if number.Error != nil {
		return false, nil
	}
	return projectRefMatches(refProject, projectId, number.Data), nil
}

// bigqueryMillisTime converts a BigQuery REST millisecond timestamp. The REST
// representation omits unset timestamps, which decode to 0; those stay null
// rather than reading as the Unix epoch.
func bigqueryMillisTime(ms int64) *llx.RawData {
	if ms == 0 {
		return llx.NilData
	}
	return llx.TimeData(time.UnixMilli(ms).UTC())
}

// bigqueryStandardSqlFieldNames returns the column names of a model's feature
// or label columns, skipping entries without a name.
func bigqueryStandardSqlFieldNames(fields []*bqv2.StandardSqlField) []any {
	res := make([]any, 0, len(fields))
	for _, f := range fields {
		if f == nil || f.Name == "" {
			continue
		}
		res = append(res, f.Name)
	}
	return res
}

// bigqueryTransformColumns returns one dict per TRANSFORM output column.
func bigqueryTransformColumns(cols []*bqv2.TransformColumn) []any {
	res := make([]any, 0, len(cols))
	for _, c := range cols {
		if c == nil {
			continue
		}
		typeKind := ""
		if c.Type != nil {
			typeKind = c.Type.TypeKind
		}
		res = append(res, map[string]any{
			"name":         c.Name,
			"type":         typeKind,
			"transformSql": c.TransformSql,
		})
	}
	return res
}

// lastBigqueryTrainingRun returns the most recent training run. The API orders
// training runs by increasing start time, so it is the last non-nil entry.
func lastBigqueryTrainingRun(runs []*bqv2.TrainingRun) *bqv2.TrainingRun {
	for i := len(runs) - 1; i >= 0; i-- {
		if runs[i] != nil {
			return runs[i]
		}
	}
	return nil
}

// bigqueryTrainingRunTime reads a training run's start time from the RFC 3339
// startTime, falling back to the millisecond trainingStartTime.
func bigqueryTrainingRunTime(run *bqv2.TrainingRun) *llx.RawData {
	if run == nil {
		return llx.NilData
	}
	if run.StartTime != "" {
		if t, err := time.Parse(time.RFC3339Nano, run.StartTime); err == nil {
			return llx.TimeData(t.UTC())
		}
	}
	return bigqueryMillisTime(run.TrainingStartTime)
}

// bigqueryVertexAiRegion maps a BigQuery dataset location to the Vertex AI
// region BigQuery ML registers its models in. Models in the US and EU
// multi-regions are registered in us-central1 and europe-west4; a regional
// dataset registers in its own region.
func bigqueryVertexAiRegion(location string) string {
	switch strings.ToUpper(location) {
	case "":
		return ""
	case "US":
		return "us-central1"
	case "EU":
		return "europe-west4"
	}
	return strings.ToLower(location)
}

// bigqueryVertexAiModelName builds the Vertex AI Model Registry resource name
// for a BigQuery ML model's vertexAiModelId. A value that is already a full
// resource name is returned unchanged.
func bigqueryVertexAiModelName(projectId, location, vertexAiModelId string) string {
	if vertexAiModelId == "" {
		return ""
	}
	if strings.HasPrefix(vertexAiModelId, "projects/") {
		return vertexAiModelId
	}
	region := bigqueryVertexAiRegion(location)
	if projectId == "" || region == "" {
		return ""
	}
	return fmt.Sprintf("projects/%s/locations/%s/models/%s", projectId, region, vertexAiModelId)
}

// vertexaiEndpointNameFromURL extracts the Vertex AI endpoint resource name
// (projects/{p}/locations/{l}/endpoints/{id}) from a remote model endpoint
// such as "https://us-central1-aiplatform.googleapis.com/v1/projects/p/locations/us-central1/endpoints/123".
// Foundation-model endpoints (publishers/google/models/...) and bare model
// names return "".
func vertexaiEndpointNameFromURL(endpoint string) string {
	idx := strings.Index(endpoint, "projects/")
	if idx < 0 {
		return ""
	}
	parts := strings.Split(endpoint[idx:], "/")
	if len(parts) < 6 || parts[2] != "locations" || parts[4] != "endpoints" {
		return ""
	}
	id := parts[5]
	// drop a trailing method suffix such as ":predict"
	if i := strings.IndexAny(id, ":?"); i >= 0 {
		id = id[:i]
	}
	if parts[1] == "" || parts[3] == "" || id == "" {
		return ""
	}
	return strings.Join([]string{"projects", parts[1], "locations", parts[3], "endpoints", id}, "/")
}

// bigqueryConnectionByName resolves a connection reference (either
// "projects/{p}/locations/{l}/connections/{c}" or the dotted
// "{p}.{l}.{c}" form) against the project's connection list. Locations are
// compared case-insensitively, since a reference may spell a multi-region "us"
// while the list reports it as "US".
func bigqueryConnectionByName(runtime *plugin.Runtime, field *plugin.TValue[*mqlGcpProjectBigqueryServiceConnection], fallbackProjectId, ref string) (*mqlGcpProjectBigqueryServiceConnection, error) {
	notFound := func() (*mqlGcpProjectBigqueryServiceConnection, error) {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	wantLocation, wantID, ok := bigqueryConnectionKey(ref)
	if !ok || fallbackProjectId == "" {
		return notFound()
	}
	// The reference comes from API data. Only a connection of the scanned
	// project is resolved; a reference may name that project by ID or number.
	if refProject := bigqueryConnectionProject(ref); refProject != "" {
		inProject, err := inScannedProject(runtime, fallbackProjectId, refProject)
		if err != nil {
			return nil, err
		}
		if !inProject {
			return notFound()
		}
	}
	projectId := fallbackProjectId

	obj, err := CreateResource(runtime, "gcp.project.bigqueryService", map[string]*llx.RawData{
		"projectId": llx.StringData(projectId),
	})
	if err != nil {
		return nil, err
	}
	conns := obj.(*mqlGcpProjectBigqueryService).GetConnections()
	if conns.Error != nil {
		return nil, conns.Error
	}
	for _, c := range conns.Data {
		conn, ok := c.(*mqlGcpProjectBigqueryServiceConnection)
		if !ok || conn.Name.Error != nil {
			continue
		}
		gotLocation, gotID, ok := bigqueryConnectionKey(conn.Name.Data)
		if !ok {
			continue
		}
		if strings.EqualFold(gotLocation, wantLocation) && gotID == wantID {
			return conn, nil
		}
	}
	return notFound()
}

// bigqueryConnectionProject returns the project segment of a connection
// reference in either spelling, or "" when it has none.
func bigqueryConnectionProject(ref string) string {
	if strings.Contains(ref, "/") {
		return projectFromResourceName(ref)
	}
	parts := strings.Split(ref, ".")
	if len(parts) == 3 {
		return parts[0]
	}
	return ""
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
