// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/option"
	translate "google.golang.org/api/translate/v3"
	"google.golang.org/grpc/codes"
)

const service_translate = "translate.googleapis.com"

type mqlGcpProjectTranslationServiceInternal struct {
	serviceGate
	locationsOnce sync.Once
	locations     []string
	locationsErr  error
}

func (g *mqlGcpProject) translation() (*mqlGcpProjectTranslationService, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	res, err := CreateResource(g.MqlRuntime, "gcp.project.translationService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.Id.Data),
	})
	if err != nil {
		return nil, err
	}
	serviceEnabled, err := g.isServiceEnabled(service_translate)
	if err != nil {
		return nil, err
	}
	svc := res.(*mqlGcpProjectTranslationService)
	svc.recordEnabled(serviceEnabled)
	if !serviceEnabled {
		log.Debug().Str("service", service_translate).Msg("gcp service is not enabled, skipping")
	}
	return svc, nil
}

func initGcpProjectTranslationService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	conn, ok := runtime.Connection.(*connection.GcpConnection)
	if !ok {
		return nil, nil, errors.New("invalid connection provided, it is not a GCP connection")
	}
	return map[string]*llx.RawData{"projectId": llx.StringData(conn.ResourceID())}, nil, nil
}

func (g *mqlGcpProjectTranslationService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/translationService", g.ProjectId.Data), nil
}

func (g *mqlGcpProjectTranslationService) isEnabled() (bool, error) {
	return g.resolveEnabled(g.MqlRuntime, g.ProjectId, service_translate)
}

func (g *mqlGcpProjectTranslationService) httpClient() (*http.Client, error) {
	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	return conn.Client(translate.CloudPlatformScope)
}

// listLocations returns the locations the Translation API reports for the
// project, read once per service resource.
func (g *mqlGcpProjectTranslationService) listLocations() ([]string, error) {
	g.locationsOnce.Do(func() {
		client, err := g.httpClient()
		if err != nil {
			g.locationsErr = err
			return
		}
		ctx := context.Background()
		svc, err := translate.NewService(ctx, option.WithHTTPClient(client))
		if err != nil {
			g.locationsErr = err
			return
		}
		g.locationsErr = svc.Projects.Locations.List("projects/"+g.ProjectId.Data).Pages(ctx, func(page *translate.ListLocationsResponse) error {
			for _, l := range page.Locations {
				if l != nil && l.Name != "" {
					g.locations = append(g.locations, l.Name)
				}
			}
			return nil
		})
	})
	return g.locations, g.locationsErr
}

// prepareListing is the shared start of every collection on the service once
// the API is known to be enabled: the location listing and the HTTP client. A
// nil client with a nil error means there is nothing to list (the location
// listing was refused and structured errors are off).
func (g *mqlGcpProjectTranslationService) prepareListing() ([]string, *http.Client, error) {
	locations, err := g.listLocations()
	if err != nil {
		_, err = listRefusal(err, "cannot list translation locations", "cloudtranslate.locations.list")
		return nil, nil, err
	}
	client, err := g.httpClient()
	if err != nil {
		return nil, nil, err
	}
	return locations, client, nil
}

// translationLocationResult reads a location that does not offer the
// resource (a 404, a disabled API, or a 400/InvalidArgument/FailedPrecondition
// for a location the feature is not available in) as holding none of it. A
// refusal is kept, so listAcrossAgentLocations logs and skips that location
// and reports it when every location was refused.
func translationLocationResult(items []any, err error) ([]any, error) {
	if err == nil {
		return items, nil
	}
	if isServiceDisabled(err) {
		return nil, nil
	}
	if gerr, ok := googleAPIError(err); ok && gerr.Code == http.StatusBadRequest {
		return nil, nil
	}
	if s, ok := grpcStatusOf(err); ok {
		switch s.Code() {
		case codes.InvalidArgument, codes.FailedPrecondition:
			return nil, nil
		}
	}
	return items, err
}

// translationGlossaryType names the kind of glossary from which of its two
// language settings is present.
func translationGlossaryType(g *translate.Glossary) string {
	switch {
	case g.LanguagePair != nil:
		return "UNIDIRECTIONAL"
	case g.LanguageCodesSet != nil:
		return "EQUIVALENT_TERMS_SET"
	default:
		return ""
	}
}

// translationGlossaryInputUri returns the Cloud Storage URI the glossary was
// built from, or "" when none is reported.
func translationGlossaryInputUri(g *translate.Glossary) string {
	if g.InputConfig == nil || g.InputConfig.GcsSource == nil {
		return ""
	}
	return g.InputConfig.GcsSource.InputUri
}

func translationLanguagePair(g *translate.Glossary) (string, string) {
	if g.LanguagePair == nil {
		return "", ""
	}
	return g.LanguagePair.SourceLanguageCode, g.LanguagePair.TargetLanguageCode
}

func translationLanguageCodes(g *translate.Glossary) []any {
	res := []any{}
	if g.LanguageCodesSet == nil {
		return res
	}
	for _, c := range g.LanguageCodesSet.LanguageCodes {
		res = append(res, c)
	}
	return res
}

func (g *mqlGcpProjectTranslationService) glossaries() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	locations, client, err := g.prepareListing()
	if err != nil || client == nil {
		return nil, err
	}
	ctx := context.Background()
	svc, err := translate.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}
	res, err := listAcrossAgentLocations("glossaries", locations, func(location string) ([]any, error) {
		var items []any
		err := svc.Projects.Locations.Glossaries.List(location).Pages(ctx, func(page *translate.ListGlossariesResponse) error {
			for _, gl := range page.Glossaries {
				if gl == nil {
					continue
				}
				source, target := translationLanguagePair(gl)
				r, err := CreateResource(g.MqlRuntime, "gcp.project.translationService.glossary", map[string]*llx.RawData{
					"name":               llx.StringData(gl.Name),
					"location":           llx.StringData(parseLocationFromPath(gl.Name)),
					"displayName":        llx.StringData(gl.DisplayName),
					"glossaryType":       llx.StringData(translationGlossaryType(gl)),
					"sourceLanguageCode": llx.StringData(source),
					"targetLanguageCode": llx.StringData(target),
					"languageCodes":      llx.ArrayData(translationLanguageCodes(gl), types.String),
					"entryCount":         llx.IntData(gl.EntryCount),
					"inputUri":           llx.StringData(translationGlossaryInputUri(gl)),
					"submittedAt":        llx.TimeDataPtr(parseTime(gl.SubmitTime)),
					"completedAt":        llx.TimeDataPtr(parseTime(gl.EndTime)),
				})
				if err != nil {
					return err
				}
				items = append(items, r)
			}
			return nil
		})
		return translationLocationResult(items, err)
	})
	if err != nil {
		return listRefusal(err, "cannot list translation glossaries", "cloudtranslate.glossaries.list")
	}
	return res, nil
}

func (g *mqlGcpProjectTranslationServiceGlossary) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectTranslationServiceGlossary) inputBucket() (*mqlGcpProjectStorageServiceBucket, error) {
	if g.InputUri.Error != nil {
		return nil, g.InputUri.Error
	}
	return resolveGcsBucketFromURI(g.MqlRuntime, g.InputUri.Data, &g.InputBucket)
}

func (g *mqlGcpProjectTranslationService) datasets() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	locations, client, err := g.prepareListing()
	if err != nil || client == nil {
		return nil, err
	}
	ctx := context.Background()
	svc, err := translate.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}
	res, err := listAcrossAgentLocations("datasets", locations, func(location string) ([]any, error) {
		var items []any
		err := svc.Projects.Locations.Datasets.List(location).Pages(ctx, func(page *translate.ListDatasetsResponse) error {
			for _, d := range page.Datasets {
				if d == nil {
					continue
				}
				r, err := CreateResource(g.MqlRuntime, "gcp.project.translationService.dataset", map[string]*llx.RawData{
					"name":                 llx.StringData(d.Name),
					"projectId":            llx.StringData(g.ProjectId.Data),
					"location":             llx.StringData(parseLocationFromPath(d.Name)),
					"displayName":          llx.StringData(d.DisplayName),
					"sourceLanguageCode":   llx.StringData(d.SourceLanguageCode),
					"targetLanguageCode":   llx.StringData(d.TargetLanguageCode),
					"exampleCount":         llx.IntData(d.ExampleCount),
					"trainExampleCount":    llx.IntData(d.TrainExampleCount),
					"validateExampleCount": llx.IntData(d.ValidateExampleCount),
					"testExampleCount":     llx.IntData(d.TestExampleCount),
					"createdAt":            llx.TimeDataPtr(parseTime(d.CreateTime)),
					"updatedAt":            llx.TimeDataPtr(parseTime(d.UpdateTime)),
				})
				if err != nil {
					return err
				}
				items = append(items, r)
			}
			return nil
		})
		return translationLocationResult(items, err)
	})
	if err != nil {
		return listRefusal(err, "cannot list translation datasets", "cloudtranslate.datasets.list")
	}
	return res, nil
}

func (g *mqlGcpProjectTranslationServiceDataset) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// models lists the custom models trained from this dataset.
func (g *mqlGcpProjectTranslationServiceDataset) models() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	obj, err := CreateResource(g.MqlRuntime, "gcp.project.translationService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.ProjectId.Data),
	})
	if err != nil {
		return nil, err
	}
	all := obj.(*mqlGcpProjectTranslationService).GetModels()
	if all.Error != nil {
		return nil, all.Error
	}
	projectNumber := projectNumberOf(g.MqlRuntime, g.ProjectId.Data)
	res := []any{}
	for _, m := range all.Data {
		model := m.(*mqlGcpProjectTranslationServiceModel)
		if sameLocationScopedName(model.cacheDatasetName, g.Name.Data, g.ProjectId.Data, projectNumber) {
			res = append(res, model)
		}
	}
	return res, nil
}

type mqlGcpProjectTranslationServiceModelInternal struct {
	cacheDatasetName string
	cacheProjectId   string
}

func (g *mqlGcpProjectTranslationService) models() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	locations, client, err := g.prepareListing()
	if err != nil || client == nil {
		return nil, err
	}
	ctx := context.Background()
	svc, err := translate.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}
	res, err := listAcrossAgentLocations("models", locations, func(location string) ([]any, error) {
		var items []any
		err := svc.Projects.Locations.Models.List(location).Pages(ctx, func(page *translate.ListModelsResponse) error {
			for _, m := range page.Models {
				if m == nil {
					continue
				}
				r, err := CreateResource(g.MqlRuntime, "gcp.project.translationService.model", map[string]*llx.RawData{
					"name":                 llx.StringData(m.Name),
					"location":             llx.StringData(parseLocationFromPath(m.Name)),
					"displayName":          llx.StringData(m.DisplayName),
					"sourceLanguageCode":   llx.StringData(m.SourceLanguageCode),
					"targetLanguageCode":   llx.StringData(m.TargetLanguageCode),
					"trainExampleCount":    llx.IntData(m.TrainExampleCount),
					"validateExampleCount": llx.IntData(m.ValidateExampleCount),
					"testExampleCount":     llx.IntData(m.TestExampleCount),
					"createdAt":            llx.TimeDataPtr(parseTime(m.CreateTime)),
					"updatedAt":            llx.TimeDataPtr(parseTime(m.UpdateTime)),
				})
				if err != nil {
					return err
				}
				model := r.(*mqlGcpProjectTranslationServiceModel)
				model.cacheDatasetName = m.Dataset
				model.cacheProjectId = g.ProjectId.Data
				items = append(items, model)
			}
			return nil
		})
		return translationLocationResult(items, err)
	})
	if err != nil {
		return listRefusal(err, "cannot list translation models", "cloudtranslate.customModels.list")
	}
	return res, nil
}

func (g *mqlGcpProjectTranslationServiceModel) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// dataset resolves the dataset the model was trained from against the
// datasets listed for its project. A dataset that was deleted after training,
// or one in another project, reads as null.
func (g *mqlGcpProjectTranslationServiceModel) dataset() (*mqlGcpProjectTranslationServiceDataset, error) {
	ds, err := getTranslationDatasetByName(g.MqlRuntime, g.cacheDatasetName, g.cacheProjectId)
	if err != nil {
		return nil, err
	}
	if ds == nil {
		g.Dataset.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return ds, nil
}

// getTranslationDatasetByName resolves a dataset resource name
// (projects/{project}/locations/{location}/datasets/{dataset}) against the
// datasets listed for its project. Returns nil when the name is empty,
// malformed, names another project by number, or no listed dataset matches.
func getTranslationDatasetByName(runtime *plugin.Runtime, name, defaultProject string) (*mqlGcpProjectTranslationServiceDataset, error) {
	if name == "" {
		return nil, nil
	}
	projectNumber := projectNumberOf(runtime, defaultProject)
	project := projectOfResourceName(name, "datasets", defaultProject, projectNumber)
	if project == "" {
		return nil, nil
	}
	obj, err := CreateResource(runtime, "gcp.project.translationService", map[string]*llx.RawData{
		"projectId": llx.StringData(project),
	})
	if err != nil {
		return nil, err
	}
	datasets := obj.(*mqlGcpProjectTranslationService).GetDatasets()
	if datasets.Error != nil {
		return nil, datasets.Error
	}
	for _, d := range datasets.Data {
		ds := d.(*mqlGcpProjectTranslationServiceDataset)
		if sameLocationScopedName(ds.Name.Data, name, defaultProject, projectNumber) {
			return ds, nil
		}
	}
	return nil, nil
}

func (g *mqlGcpProjectTranslationService) adaptiveMtDatasets() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	locations, client, err := g.prepareListing()
	if err != nil || client == nil {
		return nil, err
	}
	ctx := context.Background()
	svc, err := translate.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}
	res, err := listAcrossAgentLocations("adaptiveMtDatasets", locations, func(location string) ([]any, error) {
		var items []any
		err := svc.Projects.Locations.AdaptiveMtDatasets.List(location).Pages(ctx, func(page *translate.ListAdaptiveMtDatasetsResponse) error {
			for _, d := range page.AdaptiveMtDatasets {
				if d == nil {
					continue
				}
				r, err := CreateResource(g.MqlRuntime, "gcp.project.translationService.adaptiveMtDataset", map[string]*llx.RawData{
					"name":               llx.StringData(d.Name),
					"location":           llx.StringData(parseLocationFromPath(d.Name)),
					"displayName":        llx.StringData(d.DisplayName),
					"sourceLanguageCode": llx.StringData(d.SourceLanguageCode),
					"targetLanguageCode": llx.StringData(d.TargetLanguageCode),
					"exampleCount":       llx.IntData(d.ExampleCount),
					"createdAt":          llx.TimeDataPtr(parseTime(d.CreateTime)),
					"updatedAt":          llx.TimeDataPtr(parseTime(d.UpdateTime)),
				})
				if err != nil {
					return err
				}
				items = append(items, r)
			}
			return nil
		})
		return translationLocationResult(items, err)
	})
	if err != nil {
		return listRefusal(err, "cannot list translation adaptiveMtDatasets", "cloudtranslate.adaptiveMtDatasets.list")
	}
	return res, nil
}

func (g *mqlGcpProjectTranslationServiceAdaptiveMtDataset) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// files lists the files imported into the adaptive translation dataset. Only
// file metadata is read, never the sentence pairs.
func (g *mqlGcpProjectTranslationServiceAdaptiveMtDataset) files() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	client, err := conn.Client(translate.CloudPlatformScope)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	svc, err := translate.NewService(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}
	items := []any{}
	err = svc.Projects.Locations.AdaptiveMtDatasets.AdaptiveMtFiles.List(g.Name.Data).Pages(ctx, func(page *translate.ListAdaptiveMtFilesResponse) error {
		for _, f := range page.AdaptiveMtFiles {
			if f == nil {
				continue
			}
			r, err := CreateResource(g.MqlRuntime, "gcp.project.translationService.adaptiveMtDataset.file", map[string]*llx.RawData{
				"name":        llx.StringData(f.Name),
				"displayName": llx.StringData(f.DisplayName),
				"entryCount":  llx.IntData(f.EntryCount),
				"createdAt":   llx.TimeDataPtr(parseTime(f.CreateTime)),
				"updatedAt":   llx.TimeDataPtr(parseTime(f.UpdateTime)),
			})
			if err != nil {
				return err
			}
			items = append(items, r)
		}
		return nil
	})
	if err != nil {
		return listRefusal(err, "cannot list adaptive translation files", "cloudtranslate.adaptiveMtFiles.list")
	}
	return items, nil
}

func (g *mqlGcpProjectTranslationServiceAdaptiveMtDatasetFile) id() (string, error) {
	return g.Name.Data, g.Name.Error
}
