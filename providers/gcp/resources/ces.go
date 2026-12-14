// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	ces "google.golang.org/api/ces/v1"
	"google.golang.org/api/option"
	"google.golang.org/grpc/codes"
)

const service_ces = "ces.googleapis.com"

// cesLocationPattern is the shape of a CES location ID: a multi-region such
// as us or eu, or a region such as us-central1.
var cesLocationPattern = regexp.MustCompile(`^[a-z]+(-[a-z]+)*[0-9]*$`)

// cesEndpoint returns the API endpoint that serves a location. The us and eu
// multi-regions have regional endpoints; every other location is served by
// the global endpoint. The location comes from API data, so anything that is
// not shaped like a location ID is rejected.
func cesEndpoint(location string) (string, error) {
	if !cesLocationPattern.MatchString(location) {
		return "", fmt.Errorf("invalid customer engagement suite location %q", location)
	}
	switch location {
	case "us", "eu":
		return fmt.Sprintf("https://ces.%s.rep.googleapis.com/", location), nil
	default:
		return "https://ces.googleapis.com/", nil
	}
}

// cesInProject reports whether a resource name (projects/{project}/...)
// belongs to the scanned project, given by ID or by number. References into
// other projects are not followed.
func cesInProject(runtime *plugin.Runtime, name, projectId string) bool {
	return cesProjectIsScanned(runtime, projectFromResourceName(name), projectId)
}

// cesProjectIsScanned reports whether project, an ID or a number, is the
// scanned project.
func cesProjectIsScanned(runtime *plugin.Runtime, project, projectId string) bool {
	if project == "" || projectId == "" {
		return false
	}
	if project == projectId {
		return true
	}
	if !isProjectNumber(project) || runtime == nil {
		return false
	}
	n := projectNumberOf(runtime, projectId)()
	return n != "" && n == project
}

// cesServiceAccountInProject reports whether a service account email is a
// user-managed account of the scanned project.
func cesServiceAccountInProject(email, projectId string) bool {
	return projectId != "" && strings.HasSuffix(email, "@"+projectId+".iam.gserviceaccount.com")
}

type mqlGcpProjectCesServiceInternal struct {
	serviceGate
	locationsOnce sync.Once
	locations     []string
	locationsErr  error
}

func (g *mqlGcpProject) ces() (*mqlGcpProjectCesService, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	res, err := CreateResource(g.MqlRuntime, "gcp.project.cesService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.Id.Data),
	})
	if err != nil {
		return nil, err
	}
	serviceEnabled, err := g.isServiceEnabled(service_ces)
	if err != nil {
		return nil, err
	}
	svc := res.(*mqlGcpProjectCesService)
	svc.recordEnabled(serviceEnabled)
	if !serviceEnabled {
		log.Debug().Str("service", service_ces).Msg("gcp service is not enabled, skipping")
	}
	return svc, nil
}

func initGcpProjectCesService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	conn, ok := runtime.Connection.(*connection.GcpConnection)
	if !ok {
		return nil, nil, errors.New("invalid connection provided, it is not a GCP connection")
	}
	return map[string]*llx.RawData{"projectId": llx.StringData(conn.ResourceID())}, nil, nil
}

func (g *mqlGcpProjectCesService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/cesService", g.ProjectId.Data), nil
}

func (g *mqlGcpProjectCesService) isEnabled() (bool, error) {
	return g.resolveEnabled(g.MqlRuntime, g.ProjectId, service_ces)
}

func cesHTTPClient(runtime *plugin.Runtime) (*http.Client, error) {
	conn := runtime.Connection.(*connection.GcpConnection)
	return conn.Client(ces.CloudPlatformScope)
}

// listLocations returns the IDs of the locations the API reports for the
// project, read once per service resource.
func (g *mqlGcpProjectCesService) listLocations() ([]string, error) {
	g.locationsOnce.Do(func() {
		client, err := cesHTTPClient(g.MqlRuntime)
		if err != nil {
			g.locationsErr = err
			return
		}
		ctx := context.Background()
		svc, err := ces.NewService(ctx, option.WithHTTPClient(client))
		if err != nil {
			g.locationsErr = err
			return
		}
		g.locationsErr = svc.Projects.Locations.List("projects/"+g.ProjectId.Data).Pages(ctx, func(page *ces.ListLocationsResponse) error {
			for _, l := range page.Locations {
				if l != nil && l.LocationId != "" {
					g.locations = append(g.locations, l.LocationId)
				}
			}
			return nil
		})
	})
	return g.locations, g.locationsErr
}

// cesLocationResult reads a location that does not hold apps (a 404, a
// disabled API, a 400, InvalidArgument or FailedPrecondition) as holding
// none. A refusal is kept, so the fan-out logs and skips that location and
// reports it when every location was refused.
func cesLocationResult(items []any, err error) ([]any, error) {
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

// cesDurationSeconds converts a google-duration string ("30s") into whole
// seconds. Empty or unparseable values yield nil.
func cesDurationSeconds(d string) *int64 {
	ms := googleDurationMillis(d)
	if ms == nil {
		return nil
	}
	s := *ms / 1000
	return &s
}

// cesAuth is the decoded authentication of a tool, toolset or remote agent.
type cesAuth struct {
	authType       string
	serviceAccount string
	secretVersion  string
	oauthEndpoint  string
	oauthGrantType string
}

// cesAuthOf names the authentication a tool uses and the identities and
// secrets it relies on. The bearer token itself is never read; only that one
// is used.
func cesAuthOf(a *ces.ApiAuthentication) cesAuth {
	switch {
	case a == nil:
		return cesAuth{}
	case a.ServiceAccountAuthConfig != nil:
		return cesAuth{authType: "SERVICE_ACCOUNT", serviceAccount: a.ServiceAccountAuthConfig.ServiceAccount}
	case a.ServiceAgentIdTokenAuthConfig != nil:
		return cesAuth{authType: "SERVICE_AGENT_ID_TOKEN"}
	case a.OauthConfig != nil:
		return cesAuth{
			authType:       "OAUTH",
			secretVersion:  a.OauthConfig.ClientSecretVersion,
			oauthEndpoint:  a.OauthConfig.TokenEndpoint,
			oauthGrantType: a.OauthConfig.OauthGrantType,
		}
	case a.ApiKeyConfig != nil:
		return cesAuth{authType: "API_KEY", secretVersion: a.ApiKeyConfig.ApiKeySecretVersion}
	case a.BearerTokenConfig != nil:
		return cesAuth{authType: "BEARER_TOKEN"}
	default:
		return cesAuth{}
	}
}

// cesAuthArgs maps a decoded authentication onto the auth* fields.
func cesAuthArgs(a cesAuth, args map[string]*llx.RawData) {
	args["authType"] = llx.StringData(a.authType)
	args["authSecretVersion"] = llx.StringData(parseSecretVersionName(a.secretVersion).version)
	args["oauthTokenEndpoint"] = llx.StringData(a.oauthEndpoint)
	args["oauthGrantType"] = llx.StringData(a.oauthGrantType)
}

// cesSecret resolves the Secret Manager secret a secret version name belongs
// to, marking the field null when none is set or it is in another project.
func cesSecret(runtime *plugin.Runtime, field *plugin.TValue[*mqlGcpProjectSecretmanagerServiceSecret], versionName, projectId string) (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	ref := parseSecretVersionName(versionName)
	if ref.project == "" || ref.secret == "" || !cesProjectIsScanned(runtime, ref.project, projectId) {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	args := map[string]*llx.RawData{
		"name":      llx.StringData(ref.secret),
		"projectId": llx.StringData(ref.project),
	}
	if ref.location != "" {
		args["location"] = llx.StringData(ref.location)
	}
	res, err := NewResource(runtime, "gcp.project.secretmanagerService.secret", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectSecretmanagerServiceSecret), nil
}

// cesServiceAccount resolves a service account email, marking the field null
// when none is set or it belongs to another project.
func cesServiceAccount(runtime *plugin.Runtime, field *plugin.TValue[*mqlGcpProjectIamServiceServiceAccount], email, projectId string) (*mqlGcpProjectIamServiceServiceAccount, error) {
	if !cesServiceAccountInProject(email, projectId) {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	sa, err := resolveServiceAccountRef(runtime, email, projectId)
	if err != nil {
		return nil, err
	}
	if sa == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return sa, nil
}

func cesServiceDirectory(c *ces.ServiceDirectoryConfig) string {
	if c == nil {
		return ""
	}
	return c.Service
}

func cesCaCertCount(c *ces.TlsConfig) int64 {
	if c == nil {
		return 0
	}
	return int64(len(c.CaCerts))
}

func cesModel(m *ces.ModelSettings) (string, *llx.RawData) {
	if m == nil {
		return "", llx.NilData
	}
	return m.Model, llx.FloatData(m.Temperature)
}

// ---------------------------------------------------------------------------
// Apps

type mqlGcpProjectCesServiceAppInternal struct {
	cacheProjectId          string
	cacheLocation           string
	cacheRootAgent          string
	cacheGuardrails         []string
	cacheInspectTemplate    string
	cacheDeidentifyTemplate string
	cacheAudioBucket        string
	cacheUnredactedBucket   string
	cacheBqProject          string
	cacheBqDataset          string
	cacheUnredactedBqProj   string
	cacheUnredactedBqDs     string
	cacheCertPrivateKey     string
	cacheCertPassphrase     string
	cacheEngines            []string
}

func (g *mqlGcpProjectCesService) apps() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	locations, err := g.listLocations()
	if err != nil {
		return listRefusal(err, "cannot list customer engagement suite locations", "ces.locations.list")
	}
	client, err := cesHTTPClient(g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	res, err := listAcrossAgentLocations("apps", locations, func(location string) ([]any, error) {
		endpoint, err := cesEndpoint(location)
		if err != nil {
			return nil, err
		}
		svc, err := ces.NewService(ctx, option.WithHTTPClient(client), option.WithEndpoint(endpoint))
		if err != nil {
			return nil, err
		}
		var items []any
		parent := fmt.Sprintf("projects/%s/locations/%s", g.ProjectId.Data, location)
		err = svc.Projects.Locations.Apps.List(parent).Pages(ctx, func(page *ces.ListAppsResponse) error {
			for _, a := range page.Apps {
				if a == nil {
					continue
				}
				app, err := newMqlCesApp(g.MqlRuntime, g.ProjectId.Data, location, a)
				if err != nil {
					return err
				}
				items = append(items, app)
			}
			return nil
		})
		return cesLocationResult(items, err)
	})
	if err != nil {
		return listRefusal(err, "cannot list customer engagement suite apps", "ces.apps.list")
	}
	return res, nil
}

func newMqlCesApp(runtime *plugin.Runtime, projectId, location string, a *ces.App) (*mqlGcpProjectCesServiceApp, error) {
	model, temperature := cesModel(a.ModelSettings)
	defaultLanguage, multilingual := "", false
	supportedLanguages := []any{}
	if l := a.LanguageSettings; l != nil {
		defaultLanguage = l.DefaultLanguageCode
		multilingual = l.EnableMultilingualSupport
		supportedLanguages = convert.SliceAnyToInterface(l.SupportedLanguageCodes)
	}
	timeZone := ""
	if a.TimeZoneSettings != nil {
		timeZone = a.TimeZoneSettings.TimeZone
	}
	allowedOrigins := []any{}
	if a.VpcScSettings != nil {
		allowedOrigins = convert.SliceAnyToInterface(a.VpcScSettings.AllowedOrigins)
	}
	args := map[string]*llx.RawData{
		"name":                            llx.StringData(a.Name),
		"location":                        llx.StringData(location),
		"displayName":                     llx.StringData(a.DisplayName),
		"description":                     llx.StringData(a.Description),
		"locked":                          llx.BoolData(a.Locked),
		"deploymentCount":                 llx.IntData(a.DeploymentCount),
		"toolExecutionMode":               llx.StringData(a.ToolExecutionMode),
		"model":                           llx.StringData(model),
		"temperature":                     temperature,
		"defaultLanguageCode":             llx.StringData(defaultLanguage),
		"supportedLanguageCodes":          llx.ArrayData(supportedLanguages, types.String),
		"multilingualSupport":             llx.BoolData(multilingual),
		"timeZone":                        llx.StringData(timeZone),
		"vpcScAllowedOrigins":             llx.ArrayData(allowedOrigins, types.String),
		"cloudLoggingEnabled":             llx.BoolData(false),
		"conversationLoggingDisabled":     llx.BoolData(false),
		"conversationRetentionSeconds":    llx.NilData,
		"redactionEnabled":                llx.BoolData(false),
		"audioRecordingUri":               llx.StringData(""),
		"unredactedAudioRecordingUri":     llx.StringData(""),
		"bigqueryExportEnabled":           llx.BoolData(false),
		"unredactedBigqueryExportEnabled": llx.BoolData(false),
		"requiredRecordingConsent":        llx.BoolData(false),
		"llmMetricsOptedOut":              llx.BoolData(false),
		"clientCertificateConfigured":     llx.BoolData(a.ClientCertificateSettings != nil),
		"pinned":                          llx.BoolData(a.Pinned),
		"metadata":                        llx.MapData(cesMetadata(a.Metadata), types.String),
		"errorHandlingStrategy":           llx.StringData(cesErrorHandlingStrategy(a.ErrorHandlingSettings)),
		"defaultChannelType":              llx.StringData(cesChannelType(a.DefaultChannelProfile)),
		"validationErrors":                llx.ArrayData(convert.SliceAnyToInterface(a.ValidationErrors), types.String),
		"createdAt":                       llx.TimeDataPtr(parseTime(a.CreateTime)),
		"updatedAt":                       llx.TimeDataPtr(parseTime(a.UpdateTime)),
	}
	internal := mqlGcpProjectCesServiceAppInternal{
		cacheProjectId:  projectId,
		cacheLocation:   location,
		cacheRootAgent:  a.RootAgent,
		cacheGuardrails: a.Guardrails,
		cacheEngines:    cesDataStoreEngines(a.DataStoreSettings),
	}
	if l := a.LoggingSettings; l != nil {
		if l.CloudLoggingSettings != nil {
			args["cloudLoggingEnabled"] = llx.BoolData(l.CloudLoggingSettings.EnableCloudLogging)
		}
		if c := l.ConversationLoggingSettings; c != nil {
			args["conversationLoggingDisabled"] = llx.BoolData(c.DisableConversationLogging)
			args["conversationRetentionSeconds"] = llx.IntDataPtr(cesDurationSeconds(c.RetentionWindow))
		}
		if r := l.RedactionConfig; r != nil {
			args["redactionEnabled"] = llx.BoolData(r.EnableRedaction)
			internal.cacheInspectTemplate = r.InspectTemplate
			internal.cacheDeidentifyTemplate = r.DeidentifyTemplate
		}
		if r := l.AudioRecordingConfig; r != nil {
			args["audioRecordingUri"] = llx.StringData(cesGcsUri(r))
			internal.cacheAudioBucket = r.GcsBucket
		}
		if r := l.UnredactedAudioRecordingConfig; r != nil {
			args["unredactedAudioRecordingUri"] = llx.StringData(cesGcsUri(r))
			internal.cacheUnredactedBucket = r.GcsBucket
		}
		if b := l.BigqueryExportSettings; b != nil {
			args["bigqueryExportEnabled"] = llx.BoolData(b.Enabled)
			internal.cacheBqProject, internal.cacheBqDataset = b.Project, b.Dataset
		}
		if b := l.UnredactedBigqueryExportSettings; b != nil {
			args["unredactedBigqueryExportEnabled"] = llx.BoolData(b.Enabled)
			internal.cacheUnredactedBqProj, internal.cacheUnredactedBqDs = b.Project, b.Dataset
		}
		args["requiredRecordingConsent"] = llx.BoolData(l.RequiredRecordingConsent)
		if m := l.MetricAnalysisSettings; m != nil {
			args["llmMetricsOptedOut"] = llx.BoolData(m.LlmMetricsOptedOut)
		}
	}
	if c := a.ClientCertificateSettings; c != nil {
		internal.cacheCertPrivateKey = c.PrivateKey
		internal.cacheCertPassphrase = c.Passphrase
	}
	r, err := CreateResource(runtime, "gcp.project.cesService.app", args)
	if err != nil {
		return nil, err
	}
	app := r.(*mqlGcpProjectCesServiceApp)
	app.mqlGcpProjectCesServiceAppInternal = internal
	return app, nil
}

func cesMetadata(m map[string]string) map[string]any {
	res := make(map[string]any, len(m))
	for k, v := range m {
		res[k] = v
	}
	return res
}

func cesErrorHandlingStrategy(e *ces.ErrorHandlingSettings) string {
	if e == nil {
		return ""
	}
	return e.ErrorHandlingStrategy
}

func cesChannelType(cp *ces.ChannelProfile) string {
	if cp == nil {
		return ""
	}
	return cp.ChannelType
}

// cesDataStoreEngines names the engines an app's data stores are connected
// to.
func cesDataStoreEngines(d *ces.DataStoreSettings) []string {
	if d == nil {
		return nil
	}
	res := []string{}
	for _, e := range d.Engines {
		if e != nil && e.Name != "" {
			res = append(res, e.Name)
		}
	}
	return res
}

// dataStoreEngines resolves the app's engines against the engines listed for
// the scanned project. Engines in other projects are not followed.
func (g *mqlGcpProjectCesServiceApp) dataStoreEngines() ([]any, error) {
	names := []string{}
	for _, n := range g.cacheEngines {
		if cesInProject(g.MqlRuntime, n, g.cacheProjectId) {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return []any{}, nil
	}
	svc, err := discoveryEngineServiceFor(g.MqlRuntime, g.cacheProjectId)
	if err != nil {
		return nil, err
	}
	return cesNamed(svc.GetEngines(), names, g.MqlRuntime, g.cacheProjectId, func(a any) string {
		return a.(*mqlGcpProjectDiscoveryEngineServiceEngine).Name.Data
	})
}

// cesGcsUri joins a recording bucket and prefix into a gs:// URI. A bucket
// already given as a URI is kept as is.
func cesGcsUri(r *ces.AudioRecordingConfig) string {
	if r == nil || r.GcsBucket == "" {
		return ""
	}
	uri := r.GcsBucket
	if !strings.HasPrefix(uri, "gs://") {
		uri = "gs://" + uri
	}
	if p := strings.Trim(r.GcsPathPrefix, "/"); p != "" {
		uri = strings.TrimSuffix(uri, "/") + "/" + p
	}
	return uri
}

func (g *mqlGcpProjectCesServiceApp) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// clientOptions returns the options for a client that talks to the endpoint
// serving the app's location.
func (g *mqlGcpProjectCesServiceApp) clientOptions() ([]option.ClientOption, error) {
	client, err := cesHTTPClient(g.MqlRuntime)
	if err != nil {
		return nil, err
	}
	endpoint, err := cesEndpoint(g.cacheLocation)
	if err != nil {
		return nil, err
	}
	return []option.ClientOption{option.WithHTTPClient(client), option.WithEndpoint(endpoint)}, nil
}

func (g *mqlGcpProjectCesServiceApp) rootAgent() (*mqlGcpProjectCesServiceAgent, error) {
	agents, err := cesNamed(g.GetAgents(), []string{g.cacheRootAgent}, g.MqlRuntime, g.cacheProjectId, func(a any) string {
		return a.(*mqlGcpProjectCesServiceAgent).Name.Data
	})
	if err != nil {
		return nil, err
	}
	if len(agents) == 0 {
		g.RootAgent.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return agents[0].(*mqlGcpProjectCesServiceAgent), nil
}

func (g *mqlGcpProjectCesServiceApp) appliedGuardrails() ([]any, error) {
	return cesNamed(g.GetGuardrails(), g.cacheGuardrails, g.MqlRuntime, g.cacheProjectId, func(a any) string {
		return a.(*mqlGcpProjectCesServiceGuardrail).Name.Data
	})
}

// cesNamed picks the resources of a listed collection whose names appear in
// names, in the order of names. Names that match no listed resource are
// dropped.
func cesNamed(listed *plugin.TValue[[]any], names []string, runtime *plugin.Runtime, projectId string, nameOf func(any) string) ([]any, error) {
	if listed.Error != nil {
		return nil, listed.Error
	}
	res := []any{}
	var projectNumber func() string
	for _, n := range names {
		if n == "" {
			continue
		}
		if projectNumber == nil {
			projectNumber = projectNumberOf(runtime, projectId)
		}
		for _, item := range listed.Data {
			if cesSameName(nameOf(item), n, projectId, projectNumber) {
				res = append(res, item)
				break
			}
		}
	}
	return res, nil
}

// cesSameName compares two app-scoped names
// (projects/{p}/locations/{l}/apps/{app}/{kind}/{id}), reading the number of
// projectId as the same project.
func cesSameName(a, b, projectId string, projectNumber func() string) bool {
	return cesCanonicalName(a, projectId, projectNumber) == cesCanonicalName(b, projectId, projectNumber)
}

func cesCanonicalName(name, projectId string, projectNumber func() string) string {
	parts := strings.Split(name, "/")
	if len(parts) < 2 || parts[0] != "projects" {
		return name
	}
	if isProjectNumber(parts[1]) && projectNumber != nil {
		if n := projectNumber(); n != "" && n == parts[1] {
			parts[1] = projectId
		}
	}
	return strings.Join(parts, "/")
}

func (g *mqlGcpProjectCesServiceApp) redactionInspectTemplate() (*mqlGcpProjectDlpServiceInspectTemplate, error) {
	if g.cacheInspectTemplate == "" || !cesInProject(g.MqlRuntime, g.cacheInspectTemplate, g.cacheProjectId) {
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

func (g *mqlGcpProjectCesServiceApp) redactionDeidentifyTemplate() (*mqlGcpProjectDlpServiceDeidentifyTemplate, error) {
	if g.cacheDeidentifyTemplate == "" || !cesInProject(g.MqlRuntime, g.cacheDeidentifyTemplate, g.cacheProjectId) {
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

func (g *mqlGcpProjectCesServiceApp) audioRecordingBucket() (*mqlGcpProjectStorageServiceBucket, error) {
	return resolveGcsBucketFromURI(g.MqlRuntime, g.cacheAudioBucket, &g.AudioRecordingBucket)
}

func (g *mqlGcpProjectCesServiceApp) unredactedAudioRecordingBucket() (*mqlGcpProjectStorageServiceBucket, error) {
	return resolveGcsBucketFromURI(g.MqlRuntime, g.cacheUnredactedBucket, &g.UnredactedAudioRecordingBucket)
}

func (g *mqlGcpProjectCesServiceApp) bigqueryExportDataset() (*mqlGcpProjectBigqueryServiceDataset, error) {
	return cesBigqueryDataset(g.MqlRuntime, &g.BigqueryExportDataset, g.cacheBqProject, g.cacheBqDataset, g.cacheProjectId)
}

func (g *mqlGcpProjectCesServiceApp) unredactedBigqueryExportDataset() (*mqlGcpProjectBigqueryServiceDataset, error) {
	return cesBigqueryDataset(g.MqlRuntime, &g.UnredactedBigqueryExportDataset, g.cacheUnredactedBqProj, g.cacheUnredactedBqDs, g.cacheProjectId)
}

// cesBigqueryDataset resolves an export dataset against the datasets listed
// for the app's project. A dataset in another project, or one that is not
// listed, reads as null.
func cesBigqueryDataset(runtime *plugin.Runtime, field *plugin.TValue[*mqlGcpProjectBigqueryServiceDataset], project, dataset, defaultProject string) (*mqlGcpProjectBigqueryServiceDataset, error) {
	if project == "" {
		project = defaultProject
	}
	if dataset == "" || !cesProjectIsScanned(runtime, project, defaultProject) {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	obj, err := CreateResource(runtime, "gcp.project.bigqueryService", map[string]*llx.RawData{
		"projectId": llx.StringData(defaultProject),
	})
	if err != nil {
		return nil, err
	}
	datasets := obj.(*mqlGcpProjectBigqueryService).GetDatasets()
	if datasets.Error != nil {
		return nil, datasets.Error
	}
	for _, d := range datasets.Data {
		ds, ok := d.(*mqlGcpProjectBigqueryServiceDataset)
		if ok && ds.Id.Error == nil && ds.Id.Data == dataset {
			return ds, nil
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (g *mqlGcpProjectCesServiceApp) clientCertificatePrivateKeySecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return cesSecret(g.MqlRuntime, &g.ClientCertificatePrivateKeySecret, g.cacheCertPrivateKey, g.cacheProjectId)
}

func (g *mqlGcpProjectCesServiceApp) clientCertificatePassphraseSecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return cesSecret(g.MqlRuntime, &g.ClientCertificatePassphraseSecret, g.cacheCertPassphrase, g.cacheProjectId)
}

// ---------------------------------------------------------------------------
// Agents

type mqlGcpProjectCesServiceAgentInternal struct {
	cacheProjectId     string
	cacheApp           *mqlGcpProjectCesServiceApp
	cacheChildAgents   []string
	cacheTools         []string
	cacheToolsets      []string
	cacheGuardrails    []string
	cacheRegistryAgent string
	cacheA2aAuth       cesAuth
}

// cesAgentType names the kind of agent from which of its kind settings is
// present. An agent with none of them is an LLM agent, the default.
func cesAgentType(a *ces.Agent) string {
	switch {
	case a.RemoteA2aAgent != nil:
		return "REMOTE_A2A_AGENT"
	case a.RemoteDialogflowAgent != nil:
		return "REMOTE_DIALOGFLOW_AGENT"
	default:
		return "LLM_AGENT"
	}
}

// cesEnabledCallbacks counts the callbacks of an agent that are not disabled.
func cesEnabledCallbacks(a *ces.Agent) int64 {
	n := int64(0)
	for _, list := range [][]*ces.Callback{
		a.BeforeAgentCallbacks, a.AfterAgentCallbacks,
		a.BeforeModelCallbacks, a.AfterModelCallbacks,
		a.BeforeToolCallbacks, a.AfterToolCallbacks,
	} {
		for _, c := range list {
			if c != nil && !c.Disabled {
				n++
			}
		}
	}
	return n
}

func (g *mqlGcpProjectCesServiceApp) agents() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	ctx := context.Background()
	opts, err := g.clientOptions()
	if err != nil {
		return nil, err
	}
	svc, err := ces.NewService(ctx, opts...)
	if err != nil {
		return nil, err
	}
	items := []any{}
	err = svc.Projects.Locations.Apps.Agents.List(g.Name.Data).Pages(ctx, func(page *ces.ListAgentsResponse) error {
		for _, a := range page.Agents {
			if a == nil {
				continue
			}
			model, temperature := cesModel(a.ModelSettings)
			dialogflowAgent, dialogflowEnvironment := "", ""
			if d := a.RemoteDialogflowAgent; d != nil {
				dialogflowAgent, dialogflowEnvironment = d.Agent, d.EnvironmentId
			}
			internal := mqlGcpProjectCesServiceAgentInternal{
				cacheProjectId:   g.cacheProjectId,
				cacheApp:         g,
				cacheChildAgents: a.ChildAgents,
				cacheTools:       a.Tools,
				cacheGuardrails:  a.Guardrails,
			}
			for _, ts := range a.Toolsets {
				if ts != nil {
					internal.cacheToolsets = append(internal.cacheToolsets, ts.Toolset)
				}
			}
			a2aStreaming := false
			if r := a.RemoteA2aAgent; r != nil && r.A2aConfig != nil {
				internal.cacheRegistryAgent = r.A2aConfig.AgentRegistry
				internal.cacheA2aAuth = cesAuthOf(r.A2aConfig.ApiAuthentication)
				a2aStreaming = r.A2aConfig.StreamingEnabled
			}
			r, err := CreateResource(g.MqlRuntime, "gcp.project.cesService.agent", map[string]*llx.RawData{
				"name":                        llx.StringData(a.Name),
				"displayName":                 llx.StringData(a.DisplayName),
				"description":                 llx.StringData(a.Description),
				"agentType":                   llx.StringData(cesAgentType(a)),
				"model":                       llx.StringData(model),
				"temperature":                 temperature,
				"remoteDialogflowAgent":       llx.StringData(dialogflowAgent),
				"remoteDialogflowEnvironment": llx.StringData(dialogflowEnvironment),
				"remoteA2aAuthType":           llx.StringData(internal.cacheA2aAuth.authType),
				"remoteA2aStreamingEnabled":   llx.BoolData(a2aStreaming),
				"enabledCallbackCount":        llx.IntData(cesEnabledCallbacks(a)),
				"transferRuleCount":           llx.IntData(int64(len(a.TransferRules))),
				"validationErrors":            llx.ArrayData(convert.SliceAnyToInterface(a.ValidationErrors), types.String),
				"createdAt":                   llx.TimeDataPtr(parseTime(a.CreateTime)),
				"updatedAt":                   llx.TimeDataPtr(parseTime(a.UpdateTime)),
			})
			if err != nil {
				return err
			}
			agent := r.(*mqlGcpProjectCesServiceAgent)
			agent.mqlGcpProjectCesServiceAgentInternal = internal
			items = append(items, agent)
		}
		return nil
	})
	if err != nil {
		return listRefusal(err, "cannot list customer engagement suite agents", "ces.agents.list")
	}
	return items, nil
}

func (g *mqlGcpProjectCesServiceAgent) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectCesServiceAgent) childAgents() ([]any, error) {
	return cesNamed(g.cacheApp.GetAgents(), g.cacheChildAgents, g.MqlRuntime, g.cacheProjectId, func(a any) string {
		return a.(*mqlGcpProjectCesServiceAgent).Name.Data
	})
}

func (g *mqlGcpProjectCesServiceAgent) tools() ([]any, error) {
	return cesNamed(g.cacheApp.GetTools(), g.cacheTools, g.MqlRuntime, g.cacheProjectId, func(a any) string {
		return a.(*mqlGcpProjectCesServiceTool).Name.Data
	})
}

func (g *mqlGcpProjectCesServiceAgent) toolsets() ([]any, error) {
	return cesNamed(g.cacheApp.GetToolsets(), g.cacheToolsets, g.MqlRuntime, g.cacheProjectId, func(a any) string {
		return a.(*mqlGcpProjectCesServiceToolset).Name.Data
	})
}

func (g *mqlGcpProjectCesServiceAgent) guardrails() ([]any, error) {
	return cesNamed(g.cacheApp.GetGuardrails(), g.cacheGuardrails, g.MqlRuntime, g.cacheProjectId, func(a any) string {
		return a.(*mqlGcpProjectCesServiceGuardrail).Name.Data
	})
}

// remoteA2aRegistryAgent resolves the Agent Registry agent a remote A2A agent
// points at against the agents listed for its project.
func (g *mqlGcpProjectCesServiceAgent) remoteA2aRegistryAgent() (*mqlGcpProjectAgentRegistryServiceAgent, error) {
	name := g.cacheRegistryAgent
	if name == "" || !cesInProject(g.MqlRuntime, name, g.cacheProjectId) {
		g.RemoteA2aRegistryAgent.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	obj, err := CreateResource(g.MqlRuntime, "gcp.project.agentRegistryService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.cacheProjectId),
	})
	if err != nil {
		return nil, err
	}
	agents, err := cesNamed(obj.(*mqlGcpProjectAgentRegistryService).GetAgents(), []string{name}, g.MqlRuntime, g.cacheProjectId, func(a any) string {
		return a.(*mqlGcpProjectAgentRegistryServiceAgent).Name.Data
	})
	if err != nil {
		return nil, err
	}
	if len(agents) == 0 {
		g.RemoteA2aRegistryAgent.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return agents[0].(*mqlGcpProjectAgentRegistryServiceAgent), nil
}

func (g *mqlGcpProjectCesServiceAgent) remoteA2aServiceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	return cesServiceAccount(g.MqlRuntime, &g.RemoteA2aServiceAccount, g.cacheA2aAuth.serviceAccount, g.cacheProjectId)
}

func (g *mqlGcpProjectCesServiceAgent) remoteA2aSecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return cesSecret(g.MqlRuntime, &g.RemoteA2aSecret, g.cacheA2aAuth.secretVersion, g.cacheProjectId)
}

// ---------------------------------------------------------------------------
// Tools and toolsets

type mqlGcpProjectCesServiceToolInternal struct {
	cacheProjectId string
	cacheAuth      cesAuth
}

// cesToolDetails is the decoded kind of a tool: its type, the address it
// calls, and the connection settings that apply to it.
type cesToolDetails struct {
	toolType         string
	endpoint         string
	auth             cesAuth
	serviceDirectory string
	caCertCount      int64
	connection       string
}

func cesToolDetailsOf(t *ces.Tool) cesToolDetails {
	switch {
	case t.OpenApiTool != nil:
		o := t.OpenApiTool
		return cesToolDetails{toolType: "OPEN_API", endpoint: o.Url, auth: cesAuthOf(o.ApiAuthentication),
			serviceDirectory: cesServiceDirectory(o.ServiceDirectoryConfig), caCertCount: cesCaCertCount(o.TlsConfig)}
	case t.McpTool != nil:
		m := t.McpTool
		return cesToolDetails{toolType: "MCP", endpoint: m.ServerAddress, auth: cesAuthOf(m.ApiAuthentication),
			serviceDirectory: cesServiceDirectory(m.ServiceDirectoryConfig), caCertCount: cesCaCertCount(m.TlsConfig)}
	case t.RemoteAgentTool != nil:
		return cesToolDetails{toolType: "REMOTE_AGENT", auth: cesAuthOf(t.RemoteAgentTool.ApiAuthentication)}
	case t.ConnectorTool != nil:
		return cesToolDetails{toolType: "CONNECTOR", connection: t.ConnectorTool.Connection}
	case t.PythonFunction != nil:
		return cesToolDetails{toolType: "PYTHON_FUNCTION", serviceDirectory: cesServiceDirectory(t.PythonFunction.ServiceDirectoryConfig)}
	case t.DataStoreTool != nil:
		return cesToolDetails{toolType: "DATA_STORE"}
	case t.FileSearchTool != nil:
		return cesToolDetails{toolType: "FILE_SEARCH"}
	case t.GoogleSearchTool != nil:
		return cesToolDetails{toolType: "GOOGLE_SEARCH"}
	case t.ClientFunction != nil:
		return cesToolDetails{toolType: "CLIENT_FUNCTION"}
	case t.AgentTool != nil:
		return cesToolDetails{toolType: "AGENT"}
	case t.SystemTool != nil:
		return cesToolDetails{toolType: "SYSTEM"}
	case t.WidgetTool != nil:
		return cesToolDetails{toolType: "WIDGET"}
	default:
		return cesToolDetails{}
	}
}

func (g *mqlGcpProjectCesServiceApp) tools() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	ctx := context.Background()
	opts, err := g.clientOptions()
	if err != nil {
		return nil, err
	}
	svc, err := ces.NewService(ctx, opts...)
	if err != nil {
		return nil, err
	}
	items := []any{}
	err = svc.Projects.Locations.Apps.Tools.List(g.Name.Data).Pages(ctx, func(page *ces.ListToolsResponse) error {
		for _, t := range page.Tools {
			if t == nil {
				continue
			}
			d := cesToolDetailsOf(t)
			args := map[string]*llx.RawData{
				"name":                    llx.StringData(t.Name),
				"displayName":             llx.StringData(t.DisplayName),
				"toolType":                llx.StringData(d.toolType),
				"executionType":           llx.StringData(t.ExecutionType),
				"timeoutSeconds":          llx.IntDataPtr(cesDurationSeconds(t.Timeout)),
				"readOnly":                llx.BoolData(t.ReadOnly),
				"endpoint":                llx.StringData(d.endpoint),
				"serviceDirectoryService": llx.StringData(d.serviceDirectory),
				"customCaCertCount":       llx.IntData(d.caCertCount),
				"connectorConnection":     llx.StringData(d.connection),
				"createdAt":               llx.TimeDataPtr(parseTime(t.CreateTime)),
				"updatedAt":               llx.TimeDataPtr(parseTime(t.UpdateTime)),
			}
			cesAuthArgs(d.auth, args)
			r, err := CreateResource(g.MqlRuntime, "gcp.project.cesService.tool", args)
			if err != nil {
				return err
			}
			tool := r.(*mqlGcpProjectCesServiceTool)
			tool.cacheProjectId = g.cacheProjectId
			tool.cacheAuth = d.auth
			items = append(items, tool)
		}
		return nil
	})
	if err != nil {
		return listRefusal(err, "cannot list customer engagement suite tools", "ces.tools.list")
	}
	return items, nil
}

func (g *mqlGcpProjectCesServiceTool) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectCesServiceTool) authServiceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	return cesServiceAccount(g.MqlRuntime, &g.AuthServiceAccount, g.cacheAuth.serviceAccount, g.cacheProjectId)
}

func (g *mqlGcpProjectCesServiceTool) authSecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return cesSecret(g.MqlRuntime, &g.AuthSecret, g.cacheAuth.secretVersion, g.cacheProjectId)
}

type mqlGcpProjectCesServiceToolsetInternal struct {
	cacheProjectId string
	cacheAuth      cesAuth
}

func cesToolsetDetailsOf(t *ces.Toolset) cesToolDetails {
	switch {
	case t.McpToolset != nil:
		m := t.McpToolset
		return cesToolDetails{toolType: "MCP", endpoint: m.ServerAddress, auth: cesAuthOf(m.ApiAuthentication),
			serviceDirectory: cesServiceDirectory(m.ServiceDirectoryConfig), caCertCount: cesCaCertCount(m.TlsConfig)}
	case t.OpenApiToolset != nil:
		o := t.OpenApiToolset
		return cesToolDetails{toolType: "OPEN_API", endpoint: o.Url, auth: cesAuthOf(o.ApiAuthentication),
			serviceDirectory: cesServiceDirectory(o.ServiceDirectoryConfig), caCertCount: cesCaCertCount(o.TlsConfig)}
	case t.ConnectorToolset != nil:
		return cesToolDetails{toolType: "CONNECTOR", connection: t.ConnectorToolset.Connection}
	default:
		return cesToolDetails{}
	}
}

func (g *mqlGcpProjectCesServiceApp) toolsets() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	ctx := context.Background()
	opts, err := g.clientOptions()
	if err != nil {
		return nil, err
	}
	svc, err := ces.NewService(ctx, opts...)
	if err != nil {
		return nil, err
	}
	items := []any{}
	err = svc.Projects.Locations.Apps.Toolsets.List(g.Name.Data).Pages(ctx, func(page *ces.ListToolsetsResponse) error {
		for _, t := range page.Toolsets {
			if t == nil {
				continue
			}
			d := cesToolsetDetailsOf(t)
			args := map[string]*llx.RawData{
				"name":                    llx.StringData(t.Name),
				"displayName":             llx.StringData(t.DisplayName),
				"description":             llx.StringData(t.Description),
				"toolsetType":             llx.StringData(d.toolType),
				"executionType":           llx.StringData(t.ExecutionType),
				"timeoutSeconds":          llx.IntDataPtr(cesDurationSeconds(t.Timeout)),
				"endpoint":                llx.StringData(d.endpoint),
				"serviceDirectoryService": llx.StringData(d.serviceDirectory),
				"customCaCertCount":       llx.IntData(d.caCertCount),
				"connectorConnection":     llx.StringData(d.connection),
				"createdAt":               llx.TimeDataPtr(parseTime(t.CreateTime)),
				"updatedAt":               llx.TimeDataPtr(parseTime(t.UpdateTime)),
			}
			cesAuthArgs(d.auth, args)
			r, err := CreateResource(g.MqlRuntime, "gcp.project.cesService.toolset", args)
			if err != nil {
				return err
			}
			ts := r.(*mqlGcpProjectCesServiceToolset)
			ts.cacheProjectId = g.cacheProjectId
			ts.cacheAuth = d.auth
			items = append(items, ts)
		}
		return nil
	})
	if err != nil {
		return listRefusal(err, "cannot list customer engagement suite toolsets", "ces.toolsets.list")
	}
	return items, nil
}

func (g *mqlGcpProjectCesServiceToolset) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectCesServiceToolset) authServiceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	return cesServiceAccount(g.MqlRuntime, &g.AuthServiceAccount, g.cacheAuth.serviceAccount, g.cacheProjectId)
}

func (g *mqlGcpProjectCesServiceToolset) authSecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return cesSecret(g.MqlRuntime, &g.AuthSecret, g.cacheAuth.secretVersion, g.cacheProjectId)
}

// ---------------------------------------------------------------------------
// Guardrails

// cesGuardrailType names the kind of check a guardrail runs.
func cesGuardrailType(gr *ces.Guardrail) string {
	switch {
	case gr.ContentFilter != nil:
		return "CONTENT_FILTER"
	case gr.LlmPromptSecurity != nil:
		return "LLM_PROMPT_SECURITY"
	case gr.LlmPolicy != nil:
		return "LLM_POLICY"
	case gr.ModelSafety != nil:
		return "MODEL_SAFETY"
	case gr.CodeCallback != nil:
		return "CODE_CALLBACK"
	case gr.Supervisor != nil:
		return "SUPERVISOR"
	default:
		return ""
	}
}

// cesGuardrailFailOpen reports whether an LLM-backed guardrail lets the
// conversation through when its check errors. It is null for the kinds that
// have no such setting.
func cesGuardrailFailOpen(gr *ces.Guardrail) *bool {
	switch {
	case gr.LlmPromptSecurity != nil:
		v := gr.LlmPromptSecurity.FailOpen
		if p := gr.LlmPromptSecurity.CustomPolicy; p != nil {
			v = v || p.FailOpen
		}
		return &v
	case gr.LlmPolicy != nil:
		v := gr.LlmPolicy.FailOpen
		return &v
	default:
		return nil
	}
}

// cesTriggerActionType names what a triggered guardrail does.
func cesTriggerActionType(a *ces.TriggerAction) string {
	switch {
	case a == nil:
		return ""
	case a.RespondImmediately != nil:
		return "RESPOND_IMMEDIATELY"
	case a.TransferAgent != nil:
		return "TRANSFER_AGENT"
	case a.GenerativeAnswer != nil:
		return "GENERATIVE_ANSWER"
	default:
		return ""
	}
}

// cesSafetySettings maps each harm category of a model safety guardrail to its
// block threshold.
func cesSafetySettings(m *ces.GuardrailModelSafety) map[string]any {
	res := map[string]any{}
	if m == nil {
		return res
	}
	for _, s := range m.SafetySettings {
		if s != nil && s.Category != "" {
			res[s.Category] = s.Threshold
		}
	}
	return res
}

func (g *mqlGcpProjectCesServiceApp) guardrails() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	ctx := context.Background()
	opts, err := g.clientOptions()
	if err != nil {
		return nil, err
	}
	svc, err := ces.NewService(ctx, opts...)
	if err != nil {
		return nil, err
	}
	items := []any{}
	err = svc.Projects.Locations.Apps.Guardrails.List(g.Name.Data).Pages(ctx, func(page *ces.ListGuardrailsResponse) error {
		for _, gr := range page.Guardrails {
			if gr == nil {
				continue
			}
			policyScope := ""
			if gr.LlmPolicy != nil {
				policyScope = gr.LlmPolicy.PolicyScope
			}
			matchType, banned := "", int64(0)
			if c := gr.ContentFilter; c != nil {
				matchType = c.MatchType
				banned = int64(len(c.BannedContents) + len(c.BannedContentsInAgentResponse) + len(c.BannedContentsInUserInput))
			}
			r, err := CreateResource(g.MqlRuntime, "gcp.project.cesService.guardrail", map[string]*llx.RawData{
				"name":                   llx.StringData(gr.Name),
				"displayName":            llx.StringData(gr.DisplayName),
				"description":            llx.StringData(gr.Description),
				"enabled":                llx.BoolData(gr.Enabled),
				"guardrailType":          llx.StringData(cesGuardrailType(gr)),
				"failOpen":               llx.BoolDataPtr(cesGuardrailFailOpen(gr)),
				"policyScope":            llx.StringData(policyScope),
				"contentFilterMatchType": llx.StringData(matchType),
				"bannedContentCount":     llx.IntData(banned),
				"safetySettings":         llx.MapData(cesSafetySettings(gr.ModelSafety), types.String),
				"actionType":             llx.StringData(cesTriggerActionType(gr.Action)),
				"createdAt":              llx.TimeDataPtr(parseTime(gr.CreateTime)),
				"updatedAt":              llx.TimeDataPtr(parseTime(gr.UpdateTime)),
			})
			if err != nil {
				return err
			}
			items = append(items, r)
		}
		return nil
	})
	if err != nil {
		return listRefusal(err, "cannot list customer engagement suite guardrails", "ces.guardrails.list")
	}
	return items, nil
}

func (g *mqlGcpProjectCesServiceGuardrail) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// ---------------------------------------------------------------------------
// Deployments and versions

type mqlGcpProjectCesServiceDeploymentInternal struct {
	cacheProjectId  string
	cacheApp        *mqlGcpProjectCesServiceApp
	cacheAppVersion string
}

func (g *mqlGcpProjectCesServiceApp) deployments() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	ctx := context.Background()
	opts, err := g.clientOptions()
	if err != nil {
		return nil, err
	}
	svc, err := ces.NewService(ctx, opts...)
	if err != nil {
		return nil, err
	}
	items := []any{}
	err = svc.Projects.Locations.Apps.Deployments.List(g.Name.Data).Pages(ctx, func(page *ces.ListDeploymentsResponse) error {
		for _, d := range page.Deployments {
			if d == nil {
				continue
			}
			args := map[string]*llx.RawData{
				"name":                     llx.StringData(d.Name),
				"displayName":              llx.StringData(d.DisplayName),
				"modality":                 llx.StringData(d.Modality),
				"channelType":              llx.StringData(""),
				"webWidgetPublicAccess":    llx.NilData,
				"webWidgetOriginCheck":     llx.NilData,
				"webWidgetRecaptcha":       llx.NilData,
				"webWidgetAllowedOrigins":  llx.ArrayData([]any{}, types.String),
				"agentRegistryServiceName": llx.StringData(""),
				"model":                    llx.StringData(""),
				"createdAt":                llx.TimeDataPtr(parseTime(d.CreateTime)),
				"updatedAt":                llx.TimeDataPtr(parseTime(d.UpdateTime)),
			}
			if cp := d.ChannelProfile; cp != nil {
				args["channelType"] = llx.StringData(cp.ChannelType)
				if w := cp.WebWidgetConfig; w != nil && w.SecuritySettings != nil {
					s := w.SecuritySettings
					args["webWidgetPublicAccess"] = llx.BoolData(s.EnablePublicAccess)
					args["webWidgetOriginCheck"] = llx.BoolData(s.EnableOriginCheck)
					args["webWidgetRecaptcha"] = llx.BoolData(s.EnableRecaptcha)
					args["webWidgetAllowedOrigins"] = llx.ArrayData(convert.SliceAnyToInterface(s.AllowedOrigins), types.String)
				}
			}
			if d.ModelSettings != nil {
				args["model"] = llx.StringData(d.ModelSettings.Model)
			}
			if ar := d.AgentRegistryDeployment; ar != nil {
				args["agentRegistryServiceName"] = llx.StringData(ar.AgentRegistryServiceName)
			}
			r, err := CreateResource(g.MqlRuntime, "gcp.project.cesService.deployment", args)
			if err != nil {
				return err
			}
			dep := r.(*mqlGcpProjectCesServiceDeployment)
			dep.cacheProjectId = g.cacheProjectId
			dep.cacheApp = g
			dep.cacheAppVersion = d.AppVersion
			items = append(items, dep)
		}
		return nil
	})
	if err != nil {
		return listRefusal(err, "cannot list customer engagement suite deployments", "ces.deployments.list")
	}
	return items, nil
}

func (g *mqlGcpProjectCesServiceDeployment) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectCesServiceDeployment) appVersion() (*mqlGcpProjectCesServiceVersion, error) {
	versions, err := cesNamed(g.cacheApp.GetVersions(), []string{g.cacheAppVersion}, g.MqlRuntime, g.cacheProjectId, func(a any) string {
		return a.(*mqlGcpProjectCesServiceVersion).Name.Data
	})
	if err != nil {
		return nil, err
	}
	if len(versions) == 0 {
		g.AppVersion.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return versions[0].(*mqlGcpProjectCesServiceVersion), nil
}

func (g *mqlGcpProjectCesServiceApp) versions() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	ctx := context.Background()
	opts, err := g.clientOptions()
	if err != nil {
		return nil, err
	}
	svc, err := ces.NewService(ctx, opts...)
	if err != nil {
		return nil, err
	}
	items := []any{}
	err = svc.Projects.Locations.Apps.Versions.List(g.Name.Data).Pages(ctx, func(page *ces.ListAppVersionsResponse) error {
		for _, v := range page.AppVersions {
			if v == nil {
				continue
			}
			r, err := CreateResource(g.MqlRuntime, "gcp.project.cesService.version", map[string]*llx.RawData{
				"name":        llx.StringData(v.Name),
				"displayName": llx.StringData(v.DisplayName),
				"description": llx.StringData(v.Description),
				"creator":     llx.StringData(v.Creator),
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
	if err != nil {
		return listRefusal(err, "cannot list customer engagement suite app versions", "ces.appVersions.list")
	}
	return items, nil
}

func (g *mqlGcpProjectCesServiceVersion) id() (string, error) {
	return g.Name.Data, g.Name.Error
}
