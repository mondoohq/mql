// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"sync"

	"cloud.google.com/go/iam/apiv1/iampb"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	ccai "google.golang.org/api/contactcenterinsights/v1"
	"google.golang.org/api/option"
	"google.golang.org/genproto/googleapis/type/expr"
	"google.golang.org/grpc/codes"
)

const service_contactcenterinsights = "contactcenterinsights.googleapis.com"

// contactCenterInsightsLocations lists the locations Conversational Insights
// serves. The API has no locations listing, so the set is fixed.
// See https://docs.cloud.google.com/contact-center/insights/docs/regionalization
// Last updated: 2026-12.
var contactCenterInsightsLocations = []string{
	"us-central1", "us-east1", "us-west1", "northamerica-northeast1", "us",
	"europe-west1", "europe-west2", "europe-west3", "europe-west4", "europe-west6", "eu",
	"asia-northeast1", "asia-northeast3", "asia-south1", "asia-southeast1", "asia-southeast2",
	"australia-southeast1",
}

// contactCenterInsightsEndpoint returns the API endpoint that serves a
// location. us-central1 is served by the global endpoint; every other
// location only by its regional endpoint. The location comes from resource
// names the API returned, so only the documented locations are accepted:
// anything else would put an arbitrary string into the host the scanner's
// credentials are sent to.
func contactCenterInsightsEndpoint(location string) (string, error) {
	if !slices.Contains(contactCenterInsightsLocations, location) {
		return "", fmt.Errorf("unsupported contact center insights location %q", location)
	}
	if location == "us-central1" {
		return "https://contactcenterinsights.googleapis.com/", nil
	}
	return fmt.Sprintf("https://%s-contactcenterinsights.googleapis.com/", location), nil
}

// contactCenterInsightsInProject reports whether a resource name
// (projects/{project}/...) belongs to the scanned project, given by ID or by
// number. References into other projects are not followed.
func contactCenterInsightsInProject(runtime *plugin.Runtime, name, projectId string) bool {
	project := projectFromResourceName(name)
	if project == "" || projectId == "" {
		return false
	}
	if project == projectId {
		return true
	}
	if !isProjectNumber(project) {
		return false
	}
	n := projectNumberOf(runtime, projectId)()
	return n != "" && n == project
}

type mqlGcpProjectContactCenterInsightsServiceInternal struct {
	serviceGate
}

func (g *mqlGcpProject) contactCenterInsights() (*mqlGcpProjectContactCenterInsightsService, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	res, err := CreateResource(g.MqlRuntime, "gcp.project.contactCenterInsightsService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.Id.Data),
	})
	if err != nil {
		return nil, err
	}
	serviceEnabled, err := g.isServiceEnabled(service_contactcenterinsights)
	if err != nil {
		return nil, err
	}
	svc := res.(*mqlGcpProjectContactCenterInsightsService)
	svc.recordEnabled(serviceEnabled)
	if !serviceEnabled {
		log.Debug().Str("service", service_contactcenterinsights).Msg("gcp service is not enabled, skipping")
	}
	return svc, nil
}

func initGcpProjectContactCenterInsightsService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	conn, ok := runtime.Connection.(*connection.GcpConnection)
	if !ok {
		return nil, nil, errors.New("invalid connection provided, it is not a GCP connection")
	}
	return map[string]*llx.RawData{"projectId": llx.StringData(conn.ResourceID())}, nil, nil
}

func (g *mqlGcpProjectContactCenterInsightsService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/contactCenterInsightsService", g.ProjectId.Data), nil
}

func (g *mqlGcpProjectContactCenterInsightsService) isEnabled() (bool, error) {
	return g.resolveEnabled(g.MqlRuntime, g.ProjectId, service_contactcenterinsights)
}

// contactCenterInsightsClientOptions returns the options for a client that
// talks to the endpoint serving location.
func contactCenterInsightsClientOptions(runtime *plugin.Runtime, location string) ([]option.ClientOption, error) {
	endpoint, err := contactCenterInsightsEndpoint(location)
	if err != nil {
		return nil, err
	}
	conn := runtime.Connection.(*connection.GcpConnection)
	client, err := conn.Client(ccai.CloudPlatformScope)
	if err != nil {
		return nil, err
	}
	return []option.ClientOption{
		option.WithHTTPClient(client),
		option.WithEndpoint(endpoint),
	}, nil
}

// contactCenterInsightsLocationResult reads a location that does not hold
// the resource (a 404, a disabled API, a 400, InvalidArgument or
// FailedPrecondition for a location Insights is not set up in) as holding
// none of it. A refusal is kept, so the fan-out logs and skips that location
// and reports it when every location was refused.
func contactCenterInsightsLocationResult(items []any, err error) ([]any, error) {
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

// perLocation runs fn for every Insights location. Callers consult the
// service gate first. A location that fails is logged and skipped; a failure
// in every location is returned, classified when it is a refusal.
func (g *mqlGcpProjectContactCenterInsightsService) perLocation(kind, permission string, fn func(ctx context.Context, parent string, opts []option.ClientOption) ([]any, error)) ([]any, error) {
	ctx := context.Background()
	res, err := listAcrossAgentLocations(kind, contactCenterInsightsLocations, func(location string) ([]any, error) {
		opts, err := contactCenterInsightsClientOptions(g.MqlRuntime, location)
		if err != nil {
			return nil, err
		}
		parent := fmt.Sprintf("projects/%s/locations/%s", g.ProjectId.Data, location)
		return contactCenterInsightsLocationResult(fn(ctx, parent, opts))
	})
	if err != nil {
		return listRefusal(err, "cannot list contact center insights "+kind, permission)
	}
	return res, nil
}

// googleDurationSeconds converts a google-duration string ("86400s") into
// whole seconds. Empty or unparseable values yield nil.
func googleDurationSeconds(d string) *int64 {
	ms := googleDurationMillis(d)
	if ms == nil {
		return nil
	}
	s := *ms / 1000
	return &s
}

// contactCenterInsightsAnnotators names the annotators an annotator selector
// turns on, sorted.
func contactCenterInsightsAnnotators(s *ccai.GoogleCloudContactcenterinsightsV1AnnotatorSelector) []string {
	res := []string{}
	if s == nil {
		return res
	}
	for name, on := range map[string]bool{
		"AUTO_LABELING":  s.RunAutoLabelingAnnotator,
		"ENTITY":         s.RunEntityAnnotator,
		"INTENT":         s.RunIntentAnnotator,
		"INTERRUPTION":   s.RunInterruptionAnnotator,
		"ISSUE_MODEL":    s.RunIssueModelAnnotator,
		"PHRASE_MATCHER": s.RunPhraseMatcherAnnotator,
		"QA":             s.RunQaAnnotator,
		"SENTIMENT":      s.RunSentimentAnnotator,
		"SILENCE":        s.RunSilenceAnnotator,
		"SUMMARIZATION":  s.RunSummarizationAnnotator,
	} {
		if on {
			res = append(res, name)
		}
	}
	sort.Strings(res)
	return res
}

type mqlGcpProjectContactCenterInsightsServiceAnnotatorSelectorInternal struct {
	cacheProjectId      string
	cacheIssueModels    []string
	cachePhraseMatchers []string
}

// newContactCenterInsightsAnnotatorSelector builds the annotator selector of
// a parent resource. A parent without one gets a null field.
func newContactCenterInsightsAnnotatorSelector(runtime *plugin.Runtime, parentName, projectId string, s *ccai.GoogleCloudContactcenterinsightsV1AnnotatorSelector) (*llx.RawData, error) {
	if s == nil {
		return llx.NilData, nil
	}
	summarizationModel, conversationProfile, generator := "", "", ""
	if c := s.SummarizationConfig; c != nil {
		summarizationModel = c.SummarizationModel
		conversationProfile = c.ConversationProfile
		generator = c.Generator
	}
	r, err := CreateResource(runtime, "gcp.project.contactCenterInsightsService.annotatorSelector", map[string]*llx.RawData{
		"__id":                             llx.StringData(parentName + "/annotatorSelector"),
		"annotators":                       llx.ArrayData(convert.SliceAnyToInterface(contactCenterInsightsAnnotators(s)), types.String),
		"summarizationModel":               llx.StringData(summarizationModel),
		"summarizationConversationProfile": llx.StringData(conversationProfile),
		"summarizationGenerator":           llx.StringData(generator),
	})
	if err != nil {
		return nil, err
	}
	sel := r.(*mqlGcpProjectContactCenterInsightsServiceAnnotatorSelector)
	sel.cacheProjectId = projectId
	sel.cacheIssueModels = s.IssueModels
	sel.cachePhraseMatchers = s.PhraseMatchers
	return llx.ResourceData(sel, "gcp.project.contactCenterInsightsService.annotatorSelector"), nil
}

// contactCenterInsightsByNames picks the resources of a listed collection
// whose names appear in names, in the order of names. Names that match no
// listed resource are dropped.
func contactCenterInsightsByNames(runtime *plugin.Runtime, projectId string, names []string, listed []any, nameOf func(any) string) []any {
	res := []any{}
	if len(names) == 0 {
		return res
	}
	projectNumber := projectNumberOf(runtime, projectId)
	for _, n := range names {
		for _, item := range listed {
			if sameLocationScopedName(nameOf(item), n, projectId, projectNumber) {
				res = append(res, item)
				break
			}
		}
	}
	return res
}

func contactCenterInsightsService(runtime *plugin.Runtime, projectId string) (*mqlGcpProjectContactCenterInsightsService, error) {
	obj, err := CreateResource(runtime, "gcp.project.contactCenterInsightsService", map[string]*llx.RawData{
		"projectId": llx.StringData(projectId),
	})
	if err != nil {
		return nil, err
	}
	return obj.(*mqlGcpProjectContactCenterInsightsService), nil
}

func (g *mqlGcpProjectContactCenterInsightsServiceAnnotatorSelector) issueModels() ([]any, error) {
	if len(g.cacheIssueModels) == 0 {
		return []any{}, nil
	}
	svc, err := contactCenterInsightsService(g.MqlRuntime, g.cacheProjectId)
	if err != nil {
		return nil, err
	}
	listed := svc.GetIssueModels()
	if listed.Error != nil {
		return nil, listed.Error
	}
	return contactCenterInsightsByNames(g.MqlRuntime, g.cacheProjectId, g.cacheIssueModels, listed.Data, func(a any) string {
		return a.(*mqlGcpProjectContactCenterInsightsServiceIssueModel).Name.Data
	}), nil
}

func (g *mqlGcpProjectContactCenterInsightsServiceAnnotatorSelector) phraseMatchers() ([]any, error) {
	if len(g.cachePhraseMatchers) == 0 {
		return []any{}, nil
	}
	svc, err := contactCenterInsightsService(g.MqlRuntime, g.cacheProjectId)
	if err != nil {
		return nil, err
	}
	listed := svc.GetPhraseMatchers()
	if listed.Error != nil {
		return nil, listed.Error
	}
	return contactCenterInsightsByNames(g.MqlRuntime, g.cacheProjectId, g.cachePhraseMatchers, listed.Data, func(a any) string {
		return a.(*mqlGcpProjectContactCenterInsightsServicePhraseMatcher).Name.Data
	}), nil
}

// ---------------------------------------------------------------------------
// Settings

type mqlGcpProjectContactCenterInsightsServiceSettingsInternal struct {
	cacheProjectId          string
	cachePubsubTopics       []string
	cacheInspectTemplate    string
	cacheDeidentifyTemplate string
	encryptionOnce          sync.Once
	encryptionKmsKey        string
	encryptionErr           error
}

// contactCenterInsightsPubsubTopics returns the distinct topics of the
// notification settings, sorted.
func contactCenterInsightsPubsubTopics(settings map[string]string) []string {
	seen := map[string]bool{}
	res := []string{}
	for _, t := range settings {
		if t != "" && !seen[t] {
			seen[t] = true
			res = append(res, t)
		}
	}
	sort.Strings(res)
	return res
}

func (g *mqlGcpProjectContactCenterInsightsService) settings() ([]any, error) {
	if enabled, err := g.isEnabled(); err != nil || !enabled {
		return nil, err
	}
	return g.perLocation("settings", "contactcenterinsights.settings.get", func(ctx context.Context, parent string, opts []option.ClientOption) ([]any, error) {
		svc, err := ccai.NewService(ctx, opts...)
		if err != nil {
			return nil, err
		}
		s, err := svc.Projects.Locations.GetSettings(parent + "/settings").Context(ctx).Do()
		if err != nil {
			return nil, err
		}
		if s == nil {
			return nil, nil
		}
		r, err := newContactCenterInsightsSettings(g.MqlRuntime, g.ProjectId.Data, s)
		if err != nil {
			return nil, err
		}
		return []any{r}, nil
	})
}

func newContactCenterInsightsSettings(runtime *plugin.Runtime, projectId string, s *ccai.GoogleCloudContactcenterinsightsV1Settings) (*mqlGcpProjectContactCenterInsightsServiceSettings, error) {
	var analysisSelector *ccai.GoogleCloudContactcenterinsightsV1AnnotatorSelector
	runtimeIntegrationPct, uploadPct := llx.NilData, llx.NilData
	if a := s.AnalysisConfig; a != nil {
		analysisSelector = a.AnnotatorSelector
		runtimeIntegrationPct = llx.FloatData(a.RuntimeIntegrationAnalysisPercentage)
		uploadPct = llx.FloatData(a.UploadConversationAnalysisPercentage)
	}
	selector, err := newContactCenterInsightsAnnotatorSelector(runtime, s.Name, projectId, analysisSelector)
	if err != nil {
		return nil, err
	}
	speechRecognizer := ""
	disableWordTimeOffsets := false
	if sc := s.SpeechConfig; sc != nil {
		speechRecognizer = sc.SpeechRecognizer
		disableWordTimeOffsets = sc.DisableWordTimeOffsets
	}
	pubsub := make(map[string]any, len(s.PubsubNotificationSettings))
	for k, v := range s.PubsubNotificationSettings {
		pubsub[k] = v
	}
	r, err := CreateResource(runtime, "gcp.project.contactCenterInsightsService.settings", map[string]*llx.RawData{
		"name":                                 llx.StringData(s.Name),
		"location":                             llx.StringData(parseLocationFromPath(s.Name)),
		"languageCode":                         llx.StringData(s.LanguageCode),
		"timeZone":                             llx.StringData(s.TimeZone),
		"conversationTtlSeconds":               llx.IntDataPtr(googleDurationSeconds(s.ConversationTtl)),
		"pubsubNotificationSettings":           llx.MapData(pubsub, types.String),
		"screenRecordingBucketUri":             llx.StringData(s.ScreenRecordingBucketUri),
		"speechRecognizer":                     llx.StringData(speechRecognizer),
		"disableWordTimeOffsets":               llx.BoolData(disableWordTimeOffsets),
		"runtimeIntegrationAnalysisPercentage": runtimeIntegrationPct,
		"uploadConversationAnalysisPercentage": uploadPct,
		"analysisAnnotatorSelector":            selector,
		"satisfiesPzs":                         llx.BoolData(s.SatisfiesPzs),
		"satisfiesPzi":                         llx.BoolData(s.SatisfiesPzi),
		"createdAt":                            llx.TimeDataPtr(parseTime(s.CreateTime)),
		"updatedAt":                            llx.TimeDataPtr(parseTime(s.UpdateTime)),
	})
	if err != nil {
		return nil, err
	}
	res := r.(*mqlGcpProjectContactCenterInsightsServiceSettings)
	res.cacheProjectId = projectId
	res.cachePubsubTopics = contactCenterInsightsPubsubTopics(s.PubsubNotificationSettings)
	if rc := s.RedactionConfig; rc != nil {
		res.cacheInspectTemplate = rc.InspectTemplate
		res.cacheDeidentifyTemplate = rc.DeidentifyTemplate
	}
	return res, nil
}

func (g *mqlGcpProjectContactCenterInsightsServiceSettings) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectContactCenterInsightsServiceSettings) pubsubNotificationTopics() ([]any, error) {
	res := []any{}
	for _, t := range g.cachePubsubTopics {
		if !contactCenterInsightsInProject(g.MqlRuntime, t, g.cacheProjectId) {
			log.Debug().Str("topic", t).Msg("Pub/Sub topic is outside the scanned project, not resolving it")
			continue
		}
		topic, err := resolvePubsubTopicRef(g.MqlRuntime, t, g.cacheProjectId)
		if err != nil {
			log.Debug().Err(err).Str("topic", t).Msg("could not resolve Pub/Sub topic")
			continue
		}
		if topic != nil {
			res = append(res, topic)
		}
	}
	return res, nil
}

func (g *mqlGcpProjectContactCenterInsightsServiceSettings) screenRecordingBucket() (*mqlGcpProjectStorageServiceBucket, error) {
	if g.ScreenRecordingBucketUri.Error != nil {
		return nil, g.ScreenRecordingBucketUri.Error
	}
	return resolveGcsBucketFromURI(g.MqlRuntime, g.ScreenRecordingBucketUri.Data, &g.ScreenRecordingBucket)
}

func (g *mqlGcpProjectContactCenterInsightsServiceSettings) redactionInspectTemplate() (*mqlGcpProjectDlpServiceInspectTemplate, error) {
	if g.cacheInspectTemplate == "" || !contactCenterInsightsInProject(g.MqlRuntime, g.cacheInspectTemplate, g.cacheProjectId) {
		g.RedactionInspectTemplate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	t, err := getDlpInspectTemplateByName(g.MqlRuntime, g.cacheInspectTemplate)
	if err != nil {
		return nil, err
	}
	if t == nil {
		g.RedactionInspectTemplate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

func (g *mqlGcpProjectContactCenterInsightsServiceSettings) redactionDeidentifyTemplate() (*mqlGcpProjectDlpServiceDeidentifyTemplate, error) {
	if g.cacheDeidentifyTemplate == "" || !contactCenterInsightsInProject(g.MqlRuntime, g.cacheDeidentifyTemplate, g.cacheProjectId) {
		g.RedactionDeidentifyTemplate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	t, err := getDlpDeidentifyTemplateByName(g.MqlRuntime, g.cacheDeidentifyTemplate)
	if err != nil {
		return nil, err
	}
	if t == nil {
		g.RedactionDeidentifyTemplate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

// encryptionSpec reads the location's CMEK specification once.
func (g *mqlGcpProjectContactCenterInsightsServiceSettings) encryptionSpec() (string, error) {
	g.encryptionOnce.Do(func() {
		location := parseLocationFromPath(g.Name.Data)
		parent := fmt.Sprintf("projects/%s/locations/%s", g.cacheProjectId, location)
		opts, err := contactCenterInsightsClientOptions(g.MqlRuntime, location)
		if err != nil {
			g.encryptionErr = err
			return
		}
		ctx := context.Background()
		svc, err := ccai.NewService(ctx, opts...)
		if err != nil {
			g.encryptionErr = err
			return
		}
		spec, err := svc.Projects.Locations.GetEncryptionSpec(parent + "/encryptionSpec").Context(ctx).Do()
		if err != nil {
			g.encryptionErr = err
			return
		}
		if spec != nil {
			g.encryptionKmsKey = spec.KmsKey
		}
	})
	return g.encryptionKmsKey, g.encryptionErr
}

func (g *mqlGcpProjectContactCenterInsightsServiceSettings) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	key, err := g.encryptionSpec()
	if err != nil {
		// A location without an encryption spec answers 404: Google-managed keys.
		if isServiceDisabled(err) {
			g.KmsKey.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		if rerr := classifyRefusal(err, "contactcenterinsights.encryptionSpecs.get"); rerr != nil {
			return nil, rerr
		}
		return nil, err
	}
	return newKmsCryptoKeyRef(g.MqlRuntime, &g.KmsKey, key)
}

// ---------------------------------------------------------------------------
// Issue models and issues

type mqlGcpProjectContactCenterInsightsServiceIssueModelInternal struct {
	cacheLocation string
}

func (g *mqlGcpProjectContactCenterInsightsService) issueModels() ([]any, error) {
	if enabled, err := g.isEnabled(); err != nil || !enabled {
		return nil, err
	}
	return g.perLocation("issueModels", "contactcenterinsights.issueModels.list", func(ctx context.Context, parent string, opts []option.ClientOption) ([]any, error) {
		svc, err := ccai.NewService(ctx, opts...)
		if err != nil {
			return nil, err
		}
		// ListIssueModels is not paginated.
		resp, err := svc.Projects.Locations.IssueModels.List(parent).Context(ctx).Do()
		if err != nil {
			return nil, err
		}
		var items []any
		for _, m := range resp.IssueModels {
			if m == nil {
				continue
			}
			trainingFilter, trainingMedium := "", ""
			trainingCount := int64(0)
			if c := m.InputDataConfig; c != nil {
				trainingFilter = c.Filter
				trainingMedium = c.Medium
				trainingCount = c.TrainingConversationsCount
			}
			analyzed, unclassified := llx.NilData, llx.NilData
			if s := m.TrainingStats; s != nil {
				analyzed = llx.IntData(s.AnalyzedConversationsCount)
				unclassified = llx.IntData(s.UnclassifiedConversationsCount)
			}
			r, err := CreateResource(g.MqlRuntime, "gcp.project.contactCenterInsightsService.issueModel", map[string]*llx.RawData{
				"name":                                   llx.StringData(m.Name),
				"location":                               llx.StringData(parseLocationFromPath(m.Name)),
				"displayName":                            llx.StringData(m.DisplayName),
				"languageCode":                           llx.StringData(m.LanguageCode),
				"modelType":                              llx.StringData(m.ModelType),
				"state":                                  llx.StringData(m.State),
				"issueCount":                             llx.IntData(m.IssueCount),
				"trainingFilter":                         llx.StringData(trainingFilter),
				"trainingMedium":                         llx.StringData(trainingMedium),
				"trainingConversationsCount":             llx.IntData(trainingCount),
				"trainingAnalyzedConversationsCount":     analyzed,
				"trainingUnclassifiedConversationsCount": unclassified,
				"createdAt":                              llx.TimeDataPtr(parseTime(m.CreateTime)),
				"updatedAt":                              llx.TimeDataPtr(parseTime(m.UpdateTime)),
			})
			if err != nil {
				return nil, err
			}
			model := r.(*mqlGcpProjectContactCenterInsightsServiceIssueModel)
			model.cacheLocation = parseLocationFromPath(m.Name)
			items = append(items, model)
		}
		return items, nil
	})
}

func (g *mqlGcpProjectContactCenterInsightsServiceIssueModel) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectContactCenterInsightsServiceIssueModel) issues() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	opts, err := contactCenterInsightsClientOptions(g.MqlRuntime, g.cacheLocation)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	svc, err := ccai.NewService(ctx, opts...)
	if err != nil {
		return nil, err
	}
	// ListIssues is not paginated.
	resp, err := svc.Projects.Locations.IssueModels.Issues.List(g.Name.Data).Context(ctx).Do()
	if err != nil {
		return listRefusal(err, "cannot list contact center insights issues", "contactcenterinsights.issues.list")
	}
	items := []any{}
	for _, is := range resp.Issues {
		if is == nil {
			continue
		}
		r, err := CreateResource(g.MqlRuntime, "gcp.project.contactCenterInsightsService.issueModel.issue", map[string]*llx.RawData{
			"name":               llx.StringData(is.Name),
			"displayName":        llx.StringData(is.DisplayName),
			"displayDescription": llx.StringData(is.DisplayDescription),
			"createdAt":          llx.TimeDataPtr(parseTime(is.CreateTime)),
			"updatedAt":          llx.TimeDataPtr(parseTime(is.UpdateTime)),
		})
		if err != nil {
			return nil, err
		}
		items = append(items, r)
	}
	return items, nil
}

func (g *mqlGcpProjectContactCenterInsightsServiceIssueModelIssue) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// ---------------------------------------------------------------------------
// Phrase matchers

func (g *mqlGcpProjectContactCenterInsightsService) phraseMatchers() ([]any, error) {
	if enabled, err := g.isEnabled(); err != nil || !enabled {
		return nil, err
	}
	return g.perLocation("phraseMatchers", "contactcenterinsights.phraseMatchers.list", func(ctx context.Context, parent string, opts []option.ClientOption) ([]any, error) {
		svc, err := ccai.NewService(ctx, opts...)
		if err != nil {
			return nil, err
		}
		var items []any
		err = svc.Projects.Locations.PhraseMatchers.List(parent).Pages(ctx, func(page *ccai.GoogleCloudContactcenterinsightsV1ListPhraseMatchersResponse) error {
			for _, m := range page.PhraseMatchers {
				if m == nil {
					continue
				}
				r, err := CreateResource(g.MqlRuntime, "gcp.project.contactCenterInsightsService.phraseMatcher", map[string]*llx.RawData{
					"name":                llx.StringData(m.Name),
					"location":            llx.StringData(parseLocationFromPath(m.Name)),
					"displayName":         llx.StringData(m.DisplayName),
					"type":                llx.StringData(m.Type),
					"active":              llx.BoolData(m.Active),
					"roleMatch":           llx.StringData(m.RoleMatch),
					"versionTag":          llx.StringData(m.VersionTag),
					"revisionId":          llx.StringData(m.RevisionId),
					"ruleGroupCount":      llx.IntData(int64(len(m.PhraseMatchRuleGroups))),
					"activationUpdatedAt": llx.TimeDataPtr(parseTime(m.ActivationUpdateTime)),
					"revisionCreatedAt":   llx.TimeDataPtr(parseTime(m.RevisionCreateTime)),
					"updatedAt":           llx.TimeDataPtr(parseTime(m.UpdateTime)),
				})
				if err != nil {
					return err
				}
				items = append(items, r)
			}
			return nil
		})
		return items, err
	})
}

func (g *mqlGcpProjectContactCenterInsightsServicePhraseMatcher) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// ---------------------------------------------------------------------------
// Views

func (g *mqlGcpProjectContactCenterInsightsService) views() ([]any, error) {
	if enabled, err := g.isEnabled(); err != nil || !enabled {
		return nil, err
	}
	return g.perLocation("views", "contactcenterinsights.views.list", func(ctx context.Context, parent string, opts []option.ClientOption) ([]any, error) {
		svc, err := ccai.NewService(ctx, opts...)
		if err != nil {
			return nil, err
		}
		var items []any
		err = svc.Projects.Locations.Views.List(parent).Pages(ctx, func(page *ccai.GoogleCloudContactcenterinsightsV1ListViewsResponse) error {
			for _, v := range page.Views {
				if v == nil {
					continue
				}
				r, err := CreateResource(g.MqlRuntime, "gcp.project.contactCenterInsightsService.view", map[string]*llx.RawData{
					"name":        llx.StringData(v.Name),
					"location":    llx.StringData(parseLocationFromPath(v.Name)),
					"displayName": llx.StringData(v.DisplayName),
					"filter":      llx.StringData(v.Value),
					"createdAt":   llx.TimeDataPtr(parseTime(v.CreateTime)),
					"updatedAt":   llx.TimeDataPtr(parseTime(v.UpdateTime)),
				})
				if err != nil {
					return err
				}
				items = append(items, r)
			}
			return nil
		})
		return items, err
	})
}

func (g *mqlGcpProjectContactCenterInsightsServiceView) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// ---------------------------------------------------------------------------
// Analysis and assessment rules

func (g *mqlGcpProjectContactCenterInsightsService) analysisRules() ([]any, error) {
	if enabled, err := g.isEnabled(); err != nil || !enabled {
		return nil, err
	}
	return g.perLocation("analysisRules", "contactcenterinsights.analysisRules.list", func(ctx context.Context, parent string, opts []option.ClientOption) ([]any, error) {
		svc, err := ccai.NewService(ctx, opts...)
		if err != nil {
			return nil, err
		}
		var items []any
		err = svc.Projects.Locations.AnalysisRules.List(parent).Pages(ctx, func(page *ccai.GoogleCloudContactcenterinsightsV1ListAnalysisRulesResponse) error {
			for _, a := range page.AnalysisRules {
				if a == nil {
					continue
				}
				selector, err := newContactCenterInsightsAnnotatorSelector(g.MqlRuntime, a.Name, g.ProjectId.Data, a.AnnotatorSelector)
				if err != nil {
					return err
				}
				r, err := CreateResource(g.MqlRuntime, "gcp.project.contactCenterInsightsService.analysisRule", map[string]*llx.RawData{
					"name":               llx.StringData(a.Name),
					"location":           llx.StringData(parseLocationFromPath(a.Name)),
					"displayName":        llx.StringData(a.DisplayName),
					"active":             llx.BoolData(a.Active),
					"analysisPercentage": llx.FloatData(a.AnalysisPercentage),
					"conversationFilter": llx.StringData(a.ConversationFilter),
					"annotatorSelector":  selector,
					"satisfiesPzs":       llx.BoolData(a.SatisfiesPzs),
					"satisfiesPzi":       llx.BoolData(a.SatisfiesPzi),
					"createdAt":          llx.TimeDataPtr(parseTime(a.CreateTime)),
					"updatedAt":          llx.TimeDataPtr(parseTime(a.UpdateTime)),
				})
				if err != nil {
					return err
				}
				items = append(items, r)
			}
			return nil
		})
		return items, err
	})
}

func (g *mqlGcpProjectContactCenterInsightsServiceAnalysisRule) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectContactCenterInsightsService) assessmentRules() ([]any, error) {
	if enabled, err := g.isEnabled(); err != nil || !enabled {
		return nil, err
	}
	return g.perLocation("assessmentRules", "contactcenterinsights.assessmentRules.list", func(ctx context.Context, parent string, opts []option.ClientOption) ([]any, error) {
		svc, err := ccai.NewService(ctx, opts...)
		if err != nil {
			return nil, err
		}
		var items []any
		err = svc.Projects.Locations.AssessmentRules.List(parent).Pages(ctx, func(page *ccai.GoogleCloudContactcenterinsightsV1ListAssessmentRulesResponse) error {
			for _, a := range page.AssessmentRules {
				if a == nil {
					continue
				}
				args := map[string]*llx.RawData{
					"name":                     llx.StringData(a.Name),
					"location":                 llx.StringData(parseLocationFromPath(a.Name)),
					"displayName":              llx.StringData(a.DisplayName),
					"active":                   llx.BoolData(a.Active),
					"sampleConversationFilter": llx.StringData(""),
					"sampleDimension":          llx.StringData(""),
					"samplePercentage":         llx.NilData,
					"sampleRowCount":           llx.NilData,
					"schedule":                 llx.StringData(""),
					"scheduleTimeZone":         llx.StringData(""),
					"scheduleStartsAt":         llx.NilData,
					"scheduleEndsAt":           llx.NilData,
					"satisfiesPzs":             llx.BoolData(a.SatisfiesPzs),
					"satisfiesPzi":             llx.BoolData(a.SatisfiesPzi),
					"createdAt":                llx.TimeDataPtr(parseTime(a.CreateTime)),
					"updatedAt":                llx.TimeDataPtr(parseTime(a.UpdateTime)),
				}
				if s := a.SampleRule; s != nil {
					args["sampleConversationFilter"] = llx.StringData(s.ConversationFilter)
					args["sampleDimension"] = llx.StringData(s.Dimension)
					args["samplePercentage"] = llx.FloatData(s.SamplePercentage)
					args["sampleRowCount"] = llx.IntData(s.SampleRow)
				}
				if s := a.ScheduleInfo; s != nil {
					args["schedule"] = llx.StringData(s.Schedule)
					args["scheduleTimeZone"] = llx.StringData(s.TimeZone)
					args["scheduleStartsAt"] = llx.TimeDataPtr(parseTime(s.StartTime))
					args["scheduleEndsAt"] = llx.TimeDataPtr(parseTime(s.EndTime))
				}
				r, err := CreateResource(g.MqlRuntime, "gcp.project.contactCenterInsightsService.assessmentRule", args)
				if err != nil {
					return err
				}
				items = append(items, r)
			}
			return nil
		})
		return items, err
	})
}

func (g *mqlGcpProjectContactCenterInsightsServiceAssessmentRule) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// ---------------------------------------------------------------------------
// Authorized view sets and authorized views

type mqlGcpProjectContactCenterInsightsServiceAuthorizedViewSetInternal struct {
	cacheLocation string
}

type mqlGcpProjectContactCenterInsightsServiceAuthorizedViewInternal struct {
	cacheLocation string
}

func (g *mqlGcpProjectContactCenterInsightsService) authorizedViewSets() ([]any, error) {
	if enabled, err := g.isEnabled(); err != nil || !enabled {
		return nil, err
	}
	return g.perLocation("authorizedViewSets", "contactcenterinsights.authorizedViewSets.list", func(ctx context.Context, parent string, opts []option.ClientOption) ([]any, error) {
		svc, err := ccai.NewService(ctx, opts...)
		if err != nil {
			return nil, err
		}
		var items []any
		err = svc.Projects.Locations.AuthorizedViewSets.List(parent).Pages(ctx, func(page *ccai.GoogleCloudContactcenterinsightsV1ListAuthorizedViewSetsResponse) error {
			for _, s := range page.AuthorizedViewSets {
				if s == nil {
					continue
				}
				r, err := CreateResource(g.MqlRuntime, "gcp.project.contactCenterInsightsService.authorizedViewSet", map[string]*llx.RawData{
					"name":         llx.StringData(s.Name),
					"location":     llx.StringData(parseLocationFromPath(s.Name)),
					"displayName":  llx.StringData(s.DisplayName),
					"satisfiesPzs": llx.BoolData(s.SatisfiesPzs),
					"satisfiesPzi": llx.BoolData(s.SatisfiesPzi),
					"createdAt":    llx.TimeDataPtr(parseTime(s.CreateTime)),
					"updatedAt":    llx.TimeDataPtr(parseTime(s.UpdateTime)),
				})
				if err != nil {
					return err
				}
				set := r.(*mqlGcpProjectContactCenterInsightsServiceAuthorizedViewSet)
				set.cacheLocation = parseLocationFromPath(s.Name)
				items = append(items, set)
			}
			return nil
		})
		return items, err
	})
}

func (g *mqlGcpProjectContactCenterInsightsServiceAuthorizedViewSet) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectContactCenterInsightsServiceAuthorizedViewSet) authorizedViews() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	opts, err := contactCenterInsightsClientOptions(g.MqlRuntime, g.cacheLocation)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	svc, err := ccai.NewService(ctx, opts...)
	if err != nil {
		return nil, err
	}
	items := []any{}
	err = svc.Projects.Locations.AuthorizedViewSets.AuthorizedViews.List(g.Name.Data).Pages(ctx, func(page *ccai.GoogleCloudContactcenterinsightsV1ListAuthorizedViewsResponse) error {
		for _, v := range page.AuthorizedViews {
			if v == nil {
				continue
			}
			r, err := CreateResource(g.MqlRuntime, "gcp.project.contactCenterInsightsService.authorizedView", map[string]*llx.RawData{
				"name":               llx.StringData(v.Name),
				"displayName":        llx.StringData(v.DisplayName),
				"conversationFilter": llx.StringData(v.ConversationFilter),
				"satisfiesPzs":       llx.BoolData(v.SatisfiesPzs),
				"satisfiesPzi":       llx.BoolData(v.SatisfiesPzi),
				"createdAt":          llx.TimeDataPtr(parseTime(v.CreateTime)),
				"updatedAt":          llx.TimeDataPtr(parseTime(v.UpdateTime)),
			})
			if err != nil {
				return err
			}
			view := r.(*mqlGcpProjectContactCenterInsightsServiceAuthorizedView)
			view.cacheLocation = g.cacheLocation
			items = append(items, view)
		}
		return nil
	})
	if err != nil {
		return listRefusal(err, "cannot list contact center insights authorized views", "contactcenterinsights.authorizedViews.list")
	}
	return items, nil
}

func (g *mqlGcpProjectContactCenterInsightsServiceAuthorizedView) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectContactCenterInsightsServiceAuthorizedView) iamPolicy() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	name := g.Name.Data
	opts, err := contactCenterInsightsClientOptions(g.MqlRuntime, g.cacheLocation)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	svc, err := ccai.NewService(ctx, opts...)
	if err != nil {
		return nil, err
	}
	policy, err := svc.Projects.Locations.AuthorizedViewSets.AuthorizedViews.GetIamPolicy(name).
		OptionsRequestedPolicyVersion(3).Context(ctx).Do()
	if err != nil {
		return listRefusal(err, "cannot read contact center insights authorized view IAM policy", "contactcenterinsights.authorizedViews.getIamPolicy")
	}
	return iampbBindingsToMql(g.MqlRuntime, name, contactCenterInsightsBindingsToIampb(policy.Bindings))
}

// contactCenterInsightsBindingsToIampb converts the Insights REST bindings to
// the iampb shape the shared binding mapper takes.
func contactCenterInsightsBindingsToIampb(bindings []*ccai.GoogleIamV1Binding) []*iampb.Binding {
	res := make([]*iampb.Binding, 0, len(bindings))
	for _, b := range bindings {
		if b == nil {
			continue
		}
		ib := &iampb.Binding{Role: b.Role, Members: b.Members}
		if c := b.Condition; c != nil {
			ib.Condition = &expr.Expr{Title: c.Title, Expression: c.Expression, Description: c.Description}
		}
		res = append(res, ib)
	}
	return res
}

// ---------------------------------------------------------------------------
// Datasets

func (g *mqlGcpProjectContactCenterInsightsService) datasets() ([]any, error) {
	if enabled, err := g.isEnabled(); err != nil || !enabled {
		return nil, err
	}
	return g.perLocation("datasets", "contactcenterinsights.datasets.list", func(ctx context.Context, parent string, opts []option.ClientOption) ([]any, error) {
		svc, err := ccai.NewService(ctx, opts...)
		if err != nil {
			return nil, err
		}
		var items []any
		err = svc.Projects.Locations.Datasets.List(parent).Pages(ctx, func(page *ccai.GoogleCloudContactcenterinsightsV1ListDatasetsResponse) error {
			for _, d := range page.Datasets {
				if d == nil {
					continue
				}
				r, err := CreateResource(g.MqlRuntime, "gcp.project.contactCenterInsightsService.dataset", map[string]*llx.RawData{
					"name":         llx.StringData(d.Name),
					"location":     llx.StringData(parseLocationFromPath(d.Name)),
					"displayName":  llx.StringData(d.DisplayName),
					"description":  llx.StringData(d.Description),
					"type":         llx.StringData(d.Type),
					"ttlSeconds":   llx.IntDataPtr(googleDurationSeconds(d.Ttl)),
					"satisfiesPzs": llx.BoolData(d.SatisfiesPzs),
					"satisfiesPzi": llx.BoolData(d.SatisfiesPzi),
					"createdAt":    llx.TimeDataPtr(parseTime(d.CreateTime)),
					"updatedAt":    llx.TimeDataPtr(parseTime(d.UpdateTime)),
				})
				if err != nil {
					return err
				}
				items = append(items, r)
			}
			return nil
		})
		return items, err
	})
}

func (g *mqlGcpProjectContactCenterInsightsServiceDataset) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// ---------------------------------------------------------------------------
// QA scorecards, revisions and question tags

type mqlGcpProjectContactCenterInsightsServiceQaScorecardInternal struct {
	cacheLocation string
}

func (g *mqlGcpProjectContactCenterInsightsService) qaScorecards() ([]any, error) {
	if enabled, err := g.isEnabled(); err != nil || !enabled {
		return nil, err
	}
	return g.perLocation("qaScorecards", "contactcenterinsights.qaScorecards.list", func(ctx context.Context, parent string, opts []option.ClientOption) ([]any, error) {
		svc, err := ccai.NewService(ctx, opts...)
		if err != nil {
			return nil, err
		}
		var items []any
		err = svc.Projects.Locations.QaScorecards.List(parent).Pages(ctx, func(page *ccai.GoogleCloudContactcenterinsightsV1ListQaScorecardsResponse) error {
			for _, s := range page.QaScorecards {
				if s == nil {
					continue
				}
				r, err := CreateResource(g.MqlRuntime, "gcp.project.contactCenterInsightsService.qaScorecard", map[string]*llx.RawData{
					"name":         llx.StringData(s.Name),
					"location":     llx.StringData(parseLocationFromPath(s.Name)),
					"displayName":  llx.StringData(s.DisplayName),
					"description":  llx.StringData(s.Description),
					"isDefault":    llx.BoolData(s.IsDefault),
					"source":       llx.StringData(s.Source),
					"satisfiesPzs": llx.BoolData(s.SatisfiesPzs),
					"satisfiesPzi": llx.BoolData(s.SatisfiesPzi),
					"createdAt":    llx.TimeDataPtr(parseTime(s.CreateTime)),
					"updatedAt":    llx.TimeDataPtr(parseTime(s.UpdateTime)),
				})
				if err != nil {
					return err
				}
				sc := r.(*mqlGcpProjectContactCenterInsightsServiceQaScorecard)
				sc.cacheLocation = parseLocationFromPath(s.Name)
				items = append(items, sc)
			}
			return nil
		})
		return items, err
	})
}

func (g *mqlGcpProjectContactCenterInsightsServiceQaScorecard) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectContactCenterInsightsServiceQaScorecard) revisions() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	opts, err := contactCenterInsightsClientOptions(g.MqlRuntime, g.cacheLocation)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	svc, err := ccai.NewService(ctx, opts...)
	if err != nil {
		return nil, err
	}
	items := []any{}
	err = svc.Projects.Locations.QaScorecards.Revisions.List(g.Name.Data).Pages(ctx, func(page *ccai.GoogleCloudContactcenterinsightsV1ListQaScorecardRevisionsResponse) error {
		for _, rev := range page.QaScorecardRevisions {
			if rev == nil {
				continue
			}
			r, err := CreateResource(g.MqlRuntime, "gcp.project.contactCenterInsightsService.qaScorecard.revision", map[string]*llx.RawData{
				"name":         llx.StringData(rev.Name),
				"state":        llx.StringData(rev.State),
				"alternateIds": llx.ArrayData(convert.SliceAnyToInterface(rev.AlternateIds), types.String),
				"satisfiesPzs": llx.BoolData(rev.SatisfiesPzs),
				"satisfiesPzi": llx.BoolData(rev.SatisfiesPzi),
				"createdAt":    llx.TimeDataPtr(parseTime(rev.CreateTime)),
			})
			if err != nil {
				return err
			}
			items = append(items, r)
		}
		return nil
	})
	if err != nil {
		return listRefusal(err, "cannot list contact center insights scorecard revisions", "contactcenterinsights.qaScorecardRevisions.list")
	}
	return items, nil
}

func (g *mqlGcpProjectContactCenterInsightsServiceQaScorecardRevision) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectContactCenterInsightsService) qaQuestionTags() ([]any, error) {
	if enabled, err := g.isEnabled(); err != nil || !enabled {
		return nil, err
	}
	return g.perLocation("qaQuestionTags", "contactcenterinsights.qaQuestionTags.list", func(ctx context.Context, parent string, opts []option.ClientOption) ([]any, error) {
		svc, err := ccai.NewService(ctx, opts...)
		if err != nil {
			return nil, err
		}
		// ListQaQuestionTags is not paginated.
		resp, err := svc.Projects.Locations.QaQuestionTags.List(parent).Context(ctx).Do()
		if err != nil {
			return nil, err
		}
		var items []any
		for _, t := range resp.QaQuestionTags {
			if t == nil {
				continue
			}
			r, err := CreateResource(g.MqlRuntime, "gcp.project.contactCenterInsightsService.qaQuestionTag", map[string]*llx.RawData{
				"name":          llx.StringData(t.Name),
				"location":      llx.StringData(parseLocationFromPath(t.Name)),
				"displayName":   llx.StringData(t.DisplayName),
				"qaQuestionIds": llx.ArrayData(convert.SliceAnyToInterface(t.QaQuestionIds), types.String),
				"satisfiesPzs":  llx.BoolData(t.SatisfiesPzs),
				"satisfiesPzi":  llx.BoolData(t.SatisfiesPzi),
				"createdAt":     llx.TimeDataPtr(parseTime(t.CreateTime)),
				"updatedAt":     llx.TimeDataPtr(parseTime(t.UpdateTime)),
			})
			if err != nil {
				return nil, err
			}
			items = append(items, r)
		}
		return items, nil
	})
}

func (g *mqlGcpProjectContactCenterInsightsServiceQaQuestionTag) id() (string, error) {
	return g.Name.Data, g.Name.Error
}
