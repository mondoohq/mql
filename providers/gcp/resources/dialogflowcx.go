// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	cx "cloud.google.com/go/dialogflow/cx/apiv3"
	"cloud.google.com/go/dialogflow/cx/apiv3/cxpb"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	locationpb "google.golang.org/genproto/googleapis/cloud/location"
	"google.golang.org/grpc/codes"
)

const service_dialogflow = "dialogflow.googleapis.com"

// dialogflowCxLocations is the location list used when ListLocations cannot be
// read. See https://cloud.google.com/dialogflow/cx/docs/concept/region
var dialogflowCxLocations = []string{
	"global",
	"asia-northeast1",
	"asia-south1",
	"asia-southeast1",
	"australia-southeast1",
	"europe-west1",
	"europe-west2",
	"europe-west3",
	"northamerica-northeast1",
	"us-central1",
	"us-east1",
	"us-west1",
}

// isDialogflowCxLocation reports whether a location ID is safe to place in
// an endpoint host. Locations come from the API and from resource names.
func isDialogflowCxLocation(location string) bool {
	return checkEndpointLocation("Dialogflow CX", location) == nil
}

// dialogflowCxEndpoint returns the API endpoint serving a location. Every
// location other than global has its own regional endpoint, and the global
// endpoint does not serve regional resources. A location that is not a valid
// location ID is an error.
func dialogflowCxEndpoint(location string) (string, error) {
	if err := checkEndpointLocation("Dialogflow CX", location); err != nil {
		return "", err
	}
	if location == "global" {
		return "dialogflow.googleapis.com:443", nil
	}
	return location + "-dialogflow.googleapis.com:443", nil
}

// dialogflowCxOwnName returns a resource name with its project in ID form
// when it names a resource of the scanned project in a valid location, and
// false for anything else. References read from the API go through it so a
// scan never reads another project's resources.
func dialogflowCxOwnName(name, projectId string, projectNumber func() string) (string, bool) {
	if name == "" || projectId == "" {
		return "", false
	}
	canonical := canonicalDialogflowCxName(name, projectId, projectNumber)
	parts := strings.Split(canonical, "/")
	if len(parts) < 3 || parts[0] != "projects" || parts[1] != projectId {
		return "", false
	}
	for i := 2; i+1 < len(parts); i++ {
		if parts[i] == "locations" && !isDialogflowCxLocation(parts[i+1]) {
			return "", false
		}
	}
	return canonical, true
}

// dialogflowCxLocationsOrDefault returns the sorted, de-duplicated location
// IDs, or the built-in list when none were read. IDs that are not a valid
// location are dropped.
func dialogflowCxLocationsOrDefault(ids []string) []string {
	seen := map[string]bool{}
	var res []string
	for _, id := range ids {
		if !isDialogflowCxLocation(id) || seen[id] {
			continue
		}
		seen[id] = true
		res = append(res, id)
	}
	if len(res) == 0 {
		return dialogflowCxLocations
	}
	sort.Strings(res)
	return res
}

// canonicalDialogflowCxName rewrites the project segment of a resource name
// of the form projects/{project}/... from the project number to its ID, since
// Dialogflow reports references under whichever form they were configured
// with. Any other name is returned as it is.
func canonicalDialogflowCxName(name, projectId string, projectNumber func() string) string {
	parts := strings.Split(name, "/")
	if len(parts) < 2 || parts[0] != "projects" || !isProjectNumber(parts[1]) || projectId == "" || projectNumber == nil {
		return name
	}
	if n := projectNumber(); n != "" && n == parts[1] {
		parts[1] = projectId
	}
	return strings.Join(parts, "/")
}

// sameDialogflowCxName compares two resource names, treating projectId and
// its number as the same project.
func sameDialogflowCxName(a, b, projectId string, projectNumber func() string) bool {
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	return canonicalDialogflowCxName(a, projectId, projectNumber) == canonicalDialogflowCxName(b, projectId, projectNumber)
}

// derCertificatesToPem encodes DER certificates as PEM blocks, leaving out
// empty entries.
func derCertificatesToPem(ders [][]byte) []string {
	res := make([]string, 0, len(ders))
	for _, der := range ders {
		if len(der) == 0 {
			continue
		}
		res = append(res, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
	}
	return res
}

// collectDialogflowCxPages drains a paginated iterator through its Next
// method.
func collectDialogflowCxPages[T any](next func() (T, error)) ([]T, error) {
	var res []T
	for {
		item, err := next()
		if errors.Is(err, iterator.Done) {
			return res, nil
		}
		if err != nil {
			return nil, err
		}
		res = append(res, item)
	}
}

func dialogflowCxClientOptions(runtime *plugin.Runtime, location string) ([]option.ClientOption, error) {
	conn, ok := runtime.Connection.(*connection.GcpConnection)
	if !ok {
		return nil, errors.New("invalid connection provided, it is not a GCP connection")
	}
	endpoint, err := dialogflowCxEndpoint(location)
	if err != nil {
		return nil, err
	}
	creds, err := conn.Credentials(cx.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}
	return []option.ClientOption{
		option.WithCredentials(creds),
		connection.GRPCClientTraceOption(),
		option.WithEndpoint(endpoint),
	}, nil
}

// dialogflowCxListError is the return path of a list accessor whose call
// failed. A refusal is classified, a location or parent the call does not
// apply to reads as empty, and anything else is returned as is.
func dialogflowCxListError(err error, what string, permission string) ([]any, error) {
	if classifyRefusal(err, permission) == nil && isInapplicable(err) {
		return []any{}, nil
	}
	return listRefusal(err, "cannot list dialogflow cx "+what, permission)
}

// ---------------------------------------------------------------
// Service
// ---------------------------------------------------------------

func (g *mqlGcpProject) dialogflowCx() (*mqlGcpProjectDialogflowCxService, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	res, err := CreateResource(g.MqlRuntime, "gcp.project.dialogflowCxService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.Id.Data),
	})
	if err != nil {
		return nil, err
	}

	serviceEnabled, err := g.isServiceEnabled(service_dialogflow)
	if err != nil {
		return nil, err
	}

	svc := res.(*mqlGcpProjectDialogflowCxService)
	svc.recordEnabled(serviceEnabled)
	if !serviceEnabled {
		log.Debug().Str("service", service_dialogflow).Msg("gcp service is not enabled, skipping")
	}
	return svc, nil
}

type mqlGcpProjectDialogflowCxServiceInternal struct {
	serviceGate
	locationsOnce sync.Once
	locations     []string
}

func (g *mqlGcpProjectDialogflowCxService) isEnabled() (bool, error) {
	return g.resolveEnabled(g.MqlRuntime, g.ProjectId, service_dialogflow)
}

func initGcpProjectDialogflowCxService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}
	conn, ok := runtime.Connection.(*connection.GcpConnection)
	if !ok {
		return nil, nil, errors.New("invalid connection provided, it is not a GCP connection")
	}
	args["projectId"] = llx.StringData(conn.ResourceID())
	return args, nil, nil
}

func (g *mqlGcpProjectDialogflowCxService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/dialogflowCxService", g.ProjectId.Data), nil
}

// cxLocations returns the project's Dialogflow CX locations from ListLocations
// on the global endpoint, read once, or the built-in list when that call fails.
func (g *mqlGcpProjectDialogflowCxService) cxLocations() []string {
	g.locationsOnce.Do(func() {
		g.locations = dialogflowCxLocationsOrDefault(g.listLocationIds())
	})
	return g.locations
}

// listLocationIds lists the Dialogflow CX locations of the project. A failed
// listing is logged and yields what was read before it failed.
func (g *mqlGcpProjectDialogflowCxService) listLocationIds() []string {
	ctx := context.Background()
	opts, err := dialogflowCxClientOptions(g.MqlRuntime, "global")
	if err != nil {
		log.Debug().Err(err).Msg("dialogflow cx: could not create client, using the built-in location list")
		return nil
	}
	client, err := cx.NewAgentsClient(ctx, opts...)
	if err != nil {
		log.Debug().Err(err).Msg("dialogflow cx: could not create client, using the built-in location list")
		return nil
	}
	defer client.Close()
	locs, err := collectDialogflowCxPages(client.ListLocations(ctx, &locationpb.ListLocationsRequest{Name: "projects/" + g.ProjectId.Data}).Next)
	if err != nil {
		log.Debug().Err(err).Msg("dialogflow cx: could not list locations, using the built-in location list")
		return nil
	}
	ids := make([]string, 0, len(locs))
	for _, l := range locs {
		ids = append(ids, l.GetLocationId())
	}
	return ids
}

// acrossLocations runs fn for every location and merges the results. A
// location that fails is logged and skipped so the other locations are still
// reported; the first error is returned only when every location failed.
func (g *mqlGcpProjectDialogflowCxService) acrossLocations(kind string, fn func(location string) ([]any, error)) ([]any, error) {
	locations := g.cxLocations()
	var (
		items    = []any{}
		firstErr error
		failed   int
	)
	for i, r := range fanOut(locations, fn) {
		location, locationItems, err := locations[i], r.items, r.err
		if err != nil {
			if classifyRefusal(err) == nil && isInapplicable(err) {
				continue
			}
			failed++
			if firstErr == nil {
				firstErr = err
			}
			log.Warn().Err(err).Str("kind", kind).Str("location", location).
				Msg("dialogflow cx location listing failed, continuing with the remaining locations")
			continue
		}
		items = append(items, locationItems...)
	}
	if len(locations) > 0 && failed == len(locations) {
		return nil, firstErr
	}
	return items, nil
}

func (g *mqlGcpProjectDialogflowCxService) agents() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	projectId := g.ProjectId.Data
	res, err := g.acrossLocations("agents", func(location string) ([]any, error) {
		ctx := context.Background()
		opts, err := dialogflowCxClientOptions(g.MqlRuntime, location)
		if err != nil {
			return nil, err
		}
		client, err := cx.NewAgentsClient(ctx, opts...)
		if err != nil {
			return nil, err
		}
		defer client.Close()
		agents, err := collectDialogflowCxPages(client.ListAgents(ctx, &cxpb.ListAgentsRequest{Parent: fmt.Sprintf("projects/%s/locations/%s", projectId, location)}).Next)
		if err != nil {
			return nil, err
		}
		items := make([]any, 0, len(agents))
		for _, a := range agents {
			r, err := newMqlDialogflowCxAgent(g.MqlRuntime, projectId, a)
			if err != nil {
				return nil, err
			}
			items = append(items, r)
		}
		return items, nil
	})
	if err != nil {
		return listRefusal(err, "cannot list dialogflow cx agents", "dialogflow.agents.list")
	}
	return res, nil
}

func (g *mqlGcpProjectDialogflowCxService) securitySettings() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	projectId := g.ProjectId.Data
	res, err := g.acrossLocations("securitySettings", func(location string) ([]any, error) {
		ctx := context.Background()
		opts, err := dialogflowCxClientOptions(g.MqlRuntime, location)
		if err != nil {
			return nil, err
		}
		client, err := cx.NewSecuritySettingsClient(ctx, opts...)
		if err != nil {
			return nil, err
		}
		defer client.Close()
		settings, err := collectDialogflowCxPages(client.ListSecuritySettings(ctx, &cxpb.ListSecuritySettingsRequest{Parent: fmt.Sprintf("projects/%s/locations/%s", projectId, location)}).Next)
		if err != nil {
			return nil, err
		}
		items := make([]any, 0, len(settings))
		for _, s := range settings {
			r, err := newMqlDialogflowCxSecuritySetting(g.MqlRuntime, projectId, s)
			if err != nil {
				return nil, err
			}
			items = append(items, r)
		}
		return items, nil
	})
	if err != nil {
		return listRefusal(err, "cannot list dialogflow cx security settings", "dialogflow.securitySettings.list")
	}
	return res, nil
}

// dialogflowCxServiceOf returns the Dialogflow CX service of a project.
func dialogflowCxServiceOf(runtime *plugin.Runtime, projectId string) (*mqlGcpProjectDialogflowCxService, error) {
	res, err := NewResource(runtime, "gcp.project.dialogflowCxService", map[string]*llx.RawData{
		"projectId": llx.StringData(projectId),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectDialogflowCxService), nil
}

// ---------------------------------------------------------------
// Agent
// ---------------------------------------------------------------

type mqlGcpProjectDialogflowCxServiceAgentInternal struct {
	cacheProjectId            string
	cacheSecuritySettings     string
	cacheStartFlow            string
	cacheStartPlaybook        string
	cacheClientCertificatePem string
	cachePrivateKeySecretName string
	cachePassphraseSecretName string
	cacheGenAppBuilderEngine  string
	generativeOnce            sync.Once
	generative                dialogflowCxGenerativePosture
	generativeErr             error
	projectNumber             func() string
}

// dialogflowCxStackdriverLogging reports whether an agent logs to Cloud
// Logging. The top-level flag is deprecated in favor of the logging settings,
// but agents created before those existed may carry only the flag, so either
// one counts.
func dialogflowCxStackdriverLogging(a *cxpb.Agent) bool {
	return a.GetAdvancedSettings().GetLoggingSettings().GetEnableStackdriverLogging() || a.GetEnableStackdriverLogging() //nolint:staticcheck
}

type dialogflowCxGit struct {
	provider       string
	repositoryUri  string
	trackingBranch string
	branches       []any
}

// dialogflowCxGitOf reads the Git integration of an agent. The access token is
// never read.
func dialogflowCxGitOf(a *cxpb.Agent) dialogflowCxGit {
	res := dialogflowCxGit{branches: []any{}}
	gh := a.GetGitIntegrationSettings().GetGithubSettings()
	if gh == nil {
		return res
	}
	res.provider = "github"
	res.repositoryUri = gh.GetRepositoryUri()
	res.trackingBranch = gh.GetTrackingBranch()
	for _, b := range gh.GetBranches() {
		res.branches = append(res.branches, b)
	}
	return res
}

// dialogflowCxPersonalizationKeys returns the sorted keys of an agent's
// default end-user metadata. The values are never read.
func dialogflowCxPersonalizationKeys(a *cxpb.Agent) []any {
	fields := a.GetPersonalizationSettings().GetDefaultEndUserMetadata().GetFields()
	keys := make([]string, 0, len(fields))
	for k := range fields {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	res := make([]any, 0, len(keys))
	for _, k := range keys {
		res = append(res, k)
	}
	return res
}

func newMqlDialogflowCxAgent(runtime *plugin.Runtime, projectId string, a *cxpb.Agent) (*mqlGcpProjectDialogflowCxServiceAgent, error) {
	logging := a.GetAdvancedSettings().GetLoggingSettings()
	git := dialogflowCxGitOf(a)
	res, err := CreateResource(runtime, "gcp.project.dialogflowCxService.agent", map[string]*llx.RawData{
		"name":                         llx.StringData(a.GetName()),
		"displayName":                  llx.StringData(a.GetDisplayName()),
		"location":                     llx.StringData(parseLocationFromPath(a.GetName())),
		"description":                  llx.StringData(a.GetDescription()),
		"defaultLanguageCode":          llx.StringData(a.GetDefaultLanguageCode()),
		"supportedLanguageCodes":       llx.ArrayData(stringsToAny(a.GetSupportedLanguageCodes()), types.String),
		"timeZone":                     llx.StringData(a.GetTimeZone()),
		"stackdriverLoggingEnabled":    llx.BoolData(dialogflowCxStackdriverLogging(a)),
		"interactionLoggingEnabled":    llx.BoolData(logging.GetEnableInteractionLogging()),
		"consentBasedRedactionEnabled": llx.BoolData(logging.GetEnableConsentBasedRedaction()),
		"audioExportUri":               llx.StringData(a.GetAdvancedSettings().GetAudioExportGcsDestination().GetUri()),
		"speechAdaptationEnabled":      llx.BoolData(a.GetSpeechToTextSettings().GetEnableSpeechAdaptation()),
		"spellCorrectionEnabled":       llx.BoolData(a.GetEnableSpellCorrection()),
		"multiLanguageTrainingEnabled": llx.BoolData(a.GetEnableMultiLanguageTraining()),
		"locked":                       llx.BoolData(a.GetLocked()),
		"answerFeedbackEnabled":        llx.BoolData(a.GetAnswerFeedbackSettings().GetEnableAnswerFeedback()),
		"gitIntegrationProvider":       llx.StringData(git.provider),
		"gitRepositoryUri":             llx.StringData(git.repositoryUri),
		"gitTrackingBranch":            llx.StringData(git.trackingBranch),
		"gitBranches":                  llx.ArrayData(git.branches, types.String),
		"personalizationMetadataKeys":  llx.ArrayData(dialogflowCxPersonalizationKeys(a), types.String),
		"satisfiesPzs":                 llx.BoolDataPtr(a.SatisfiesPzs),
		"satisfiesPzi":                 llx.BoolDataPtr(a.SatisfiesPzi),
	})
	if err != nil {
		return nil, err
	}
	r := res.(*mqlGcpProjectDialogflowCxServiceAgent)
	r.cacheProjectId = projectId
	r.cacheSecuritySettings = a.GetSecuritySettings()
	r.cacheStartFlow = a.GetStartFlow()
	r.cacheStartPlaybook = a.GetStartPlaybook()
	cert := a.GetClientCertificateSettings()
	r.cacheClientCertificatePem = cert.GetSslCertificate()
	r.cachePrivateKeySecretName = cert.GetPrivateKey()
	r.cachePassphraseSecretName = cert.GetPassphrase()
	r.cacheGenAppBuilderEngine = a.GetGenAppBuilderSettings().GetEngine()
	r.projectNumber = projectNumberOf(runtime, projectId)
	return r, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) id() (string, error) {
	return a.Name.Data, a.Name.Error
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) same(x, y string) bool {
	return sameDialogflowCxName(x, y, a.cacheProjectId, a.projectNumber)
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) securitySettings() (*mqlGcpProjectDialogflowCxServiceSecuritySetting, error) {
	name := a.cacheSecuritySettings
	if name == "" {
		a.SecuritySettings.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	svc, err := dialogflowCxServiceOf(a.MqlRuntime, a.cacheProjectId)
	if err != nil {
		return nil, err
	}
	settings := svc.GetSecuritySettings()
	if settings.Error != nil {
		return nil, settings.Error
	}
	for _, s := range settings.Data {
		ss := s.(*mqlGcpProjectDialogflowCxServiceSecuritySetting)
		if a.same(ss.Name.Data, name) {
			return ss, nil
		}
	}
	a.SecuritySettings.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) audioExportBucket() (*mqlGcpProjectStorageServiceBucket, error) {
	if a.AudioExportUri.Error != nil {
		return nil, a.AudioExportUri.Error
	}
	return dialogflowCxBucketRef(a.MqlRuntime, a.cacheProjectId, &a.AudioExportBucket, a.AudioExportUri.Data)
}

// dialogflowCxBucketRef resolves the Cloud Storage bucket a URI or bucket
// name points at through the bucket listing of the scanned project. A bucket
// of another project, or one that no longer exists, is null.
func dialogflowCxBucketRef(runtime *plugin.Runtime, projectId string, field *plugin.TValue[*mqlGcpProjectStorageServiceBucket], uri string) (*mqlGcpProjectStorageServiceBucket, error) {
	bucket := gcsBucketFromURI(uri)
	if bucket == "" || projectId == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	svc, err := NewResource(runtime, "gcp.project.storageService", map[string]*llx.RawData{
		"projectId": llx.StringData(projectId),
	})
	if err != nil {
		return nil, err
	}
	buckets := svc.(*mqlGcpProjectStorageService).GetBuckets()
	if buckets.Error != nil {
		return nil, buckets.Error
	}
	for _, b := range buckets.Data {
		if mb := b.(*mqlGcpProjectStorageServiceBucket); mb.Name.Data == bucket {
			return mb, nil
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) startFlow() (*mqlGcpProjectDialogflowCxServiceAgentFlow, error) {
	f, err := a.flowByName(a.cacheStartFlow)
	if err != nil {
		return nil, err
	}
	if f == nil {
		a.StartFlow.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return f, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) startPlaybook() (*mqlGcpProjectDialogflowCxServiceAgentPlaybook, error) {
	p, err := a.playbookByName(a.cacheStartPlaybook)
	if err != nil {
		return nil, err
	}
	if p == nil {
		a.StartPlaybook.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) flowByName(name string) (*mqlGcpProjectDialogflowCxServiceAgentFlow, error) {
	if name == "" {
		return nil, nil
	}
	flows := a.GetFlows()
	if flows.Error != nil {
		return nil, flows.Error
	}
	for _, f := range flows.Data {
		flow := f.(*mqlGcpProjectDialogflowCxServiceAgentFlow)
		if a.same(flow.Name.Data, name) {
			return flow, nil
		}
	}
	return nil, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) playbookByName(name string) (*mqlGcpProjectDialogflowCxServiceAgentPlaybook, error) {
	if name == "" {
		return nil, nil
	}
	playbooks := a.GetPlaybooks()
	if playbooks.Error != nil {
		return nil, playbooks.Error
	}
	for _, p := range playbooks.Data {
		pb := p.(*mqlGcpProjectDialogflowCxServiceAgentPlaybook)
		if a.same(pb.Name.Data, name) {
			return pb, nil
		}
	}
	return nil, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) toolByName(name string) (*mqlGcpProjectDialogflowCxServiceAgentTool, error) {
	if name == "" {
		return nil, nil
	}
	tools := a.GetTools()
	if tools.Error != nil {
		return nil, tools.Error
	}
	for _, t := range tools.Data {
		tool := t.(*mqlGcpProjectDialogflowCxServiceAgentTool)
		if a.same(tool.Name.Data, name) {
			return tool, nil
		}
	}
	return nil, nil
}

// flowVersionByName resolves a flow version through the versions of the flow
// that owns it.
func (a *mqlGcpProjectDialogflowCxServiceAgent) flowVersionByName(name string) (*mqlGcpProjectDialogflowCxServiceAgentFlowVersion, error) {
	flowName, _, ok := strings.Cut(name, "/versions/")
	if !ok {
		return nil, nil
	}
	flow, err := a.flowByName(flowName)
	if err != nil || flow == nil {
		return nil, err
	}
	versions := flow.GetVersions()
	if versions.Error != nil {
		return nil, versions.Error
	}
	for _, v := range versions.Data {
		version := v.(*mqlGcpProjectDialogflowCxServiceAgentFlowVersion)
		if a.same(version.Name.Data, name) {
			return version, nil
		}
	}
	return nil, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) clientCertificates() ([]any, error) {
	return certificatesFromPem(a.MqlRuntime, a.cacheClientCertificatePem)
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) clientCertificatePrivateKeySecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return dialogflowCxSecretRef(a.MqlRuntime, a.cacheProjectId, a.projectNumber, &a.ClientCertificatePrivateKeySecret, a.cachePrivateKeySecretName)
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) clientCertificatePassphraseSecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return dialogflowCxSecretRef(a.MqlRuntime, a.cacheProjectId, a.projectNumber, &a.ClientCertificatePassphraseSecret, a.cachePassphraseSecretName)
}

// dialogflowCxOwnSecret parses a secret version name and returns the secret
// it belongs to when that secret is in the scanned project, with the project
// in ID form. Anything else is the zero value.
func dialogflowCxOwnSecret(versionName, projectId string, projectNumber func() string) secretVersionRef {
	canonical, ok := dialogflowCxOwnName(versionName, projectId, projectNumber)
	if !ok {
		return secretVersionRef{}
	}
	ref := parseSecretVersionName(canonical)
	if ref.secret == "" {
		return secretVersionRef{}
	}
	return ref
}

// resolveDialogflowCxSecret resolves the Secret Manager secret that owns a
// secret version name. It returns nil for a name that is not a secret
// version of the scanned project.
func resolveDialogflowCxSecret(runtime *plugin.Runtime, projectId string, projectNumber func() string, versionName string) (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	ref := dialogflowCxOwnSecret(versionName, projectId, projectNumber)
	if ref.secret == "" {
		return nil, nil
	}
	args := map[string]*llx.RawData{
		"name":      llx.StringData(ref.secret),
		"projectId": llx.StringData(ref.project),
	}
	if ref.location != "" && ref.location != "global" {
		args["location"] = llx.StringData(ref.location)
	}
	res, err := NewResource(runtime, "gcp.project.secretmanagerService.secret", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectSecretmanagerServiceSecret), nil
}

func dialogflowCxSecretRef(runtime *plugin.Runtime, projectId string, projectNumber func() string, field *plugin.TValue[*mqlGcpProjectSecretmanagerServiceSecret], versionName string) (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	s, err := resolveDialogflowCxSecret(runtime, projectId, projectNumber, versionName)
	if err != nil {
		return nil, err
	}
	if s == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return s, nil
}

// dialogflowCxSecrets resolves the secrets behind a list of secret version
// names, once per secret.
func dialogflowCxSecrets(runtime *plugin.Runtime, projectId string, projectNumber func() string, versionNames []string) ([]any, error) {
	res := []any{}
	seen := map[string]bool{}
	for _, name := range versionNames {
		s, err := resolveDialogflowCxSecret(runtime, projectId, projectNumber, name)
		if err != nil {
			return nil, err
		}
		if s == nil || seen[s.MqlID()] {
			continue
		}
		seen[s.MqlID()] = true
		res = append(res, s)
	}
	return res, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) genAppBuilderEngine() (*mqlGcpProjectDiscoveryEngineServiceEngine, error) {
	name, ok := dialogflowCxOwnName(a.cacheGenAppBuilderEngine, a.cacheProjectId, a.projectNumber)
	if !ok {
		a.GenAppBuilderEngine.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, "gcp.project.discoveryEngineService", map[string]*llx.RawData{
		"projectId": llx.StringData(a.cacheProjectId),
	})
	if err != nil {
		return nil, err
	}
	engines := res.(*mqlGcpProjectDiscoveryEngineService).GetEngines()
	if engines.Error != nil {
		return nil, engines.Error
	}
	for _, e := range engines.Data {
		engine := e.(*mqlGcpProjectDiscoveryEngineServiceEngine)
		if a.same(engine.Name.Data, name) {
			return engine, nil
		}
	}
	a.GenAppBuilderEngine.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// resolveDialogflowCxDataStores resolves Vertex AI Search data store names
// through the data stores listing of the scanned project. A data store of
// another project, or one that is not listed, is left out.
func resolveDialogflowCxDataStores(runtime *plugin.Runtime, projectId string, projectNumber func() string, names []string) ([]any, error) {
	res := []any{}
	var own []string
	for _, name := range names {
		if canonical, ok := dialogflowCxOwnName(name, projectId, projectNumber); ok {
			own = append(own, canonical)
		}
	}
	if len(own) == 0 {
		return res, nil
	}
	svc, err := NewResource(runtime, "gcp.project.discoveryEngineService", map[string]*llx.RawData{
		"projectId": llx.StringData(projectId),
	})
	if err != nil {
		return nil, err
	}
	stores := svc.(*mqlGcpProjectDiscoveryEngineService).GetDataStores()
	if stores.Error != nil {
		return nil, stores.Error
	}
	for _, name := range own {
		for _, s := range stores.Data {
			ds := s.(*mqlGcpProjectDiscoveryEngineServiceDataStore)
			if sameDialogflowCxName(ds.Name.Data, name, projectId, projectNumber) {
				res = append(res, ds)
				break
			}
		}
	}
	return res, nil
}

type dialogflowCxGenerativePosture struct {
	promptSecurityEnabled     bool
	bannedPhrases             []any
	bannedPhraseMatchStrategy string
	raiFilterLevels           map[string]any
	generativeModel           string
	dataStoreFallbackDisabled bool
}

// dialogflowCxGenerativePostureOf reads the safety and model settings of an
// agent's generative settings. Nil settings read as nothing configured.
func dialogflowCxGenerativePostureOf(gen *cxpb.GenerativeSettings) dialogflowCxGenerativePosture {
	safety := gen.GetGenerativeSafetySettings()
	res := dialogflowCxGenerativePosture{
		promptSecurityEnabled:     safety.GetPromptSecuritySettings().GetEnablePromptSecurity(),
		bannedPhrases:             []any{},
		bannedPhraseMatchStrategy: enumString(safety.GetDefaultBannedPhraseMatchStrategy()),
		raiFilterLevels:           map[string]any{},
		generativeModel:           gen.GetLlmModelSettings().GetModel(),
		dataStoreFallbackDisabled: gen.GetKnowledgeConnectorSettings().GetDisableDataStoreFallback(),
	}
	for _, p := range safety.GetBannedPhrases() {
		res.bannedPhrases = append(res.bannedPhrases, p.GetText())
	}
	for _, f := range safety.GetRaiSettings().GetCategoryFilters() {
		category := enumString(f.GetCategory())
		if category == "" {
			continue
		}
		res.raiFilterLevels[category] = enumString(f.GetFilterLevel())
	}
	return res
}

// generativeSettings reads the agent's generative settings for its default
// language, once.
func (a *mqlGcpProjectDialogflowCxServiceAgent) generativeSettings() (dialogflowCxGenerativePosture, error) {
	a.generativeOnce.Do(func() {
		ctx := context.Background()
		opts, err := dialogflowCxClientOptions(a.MqlRuntime, a.Location.Data)
		if err != nil {
			a.generativeErr = err
			return
		}
		client, err := cx.NewAgentsClient(ctx, opts...)
		if err != nil {
			a.generativeErr = err
			return
		}
		defer client.Close()
		gen, err := client.GetGenerativeSettings(ctx, &cxpb.GetGenerativeSettingsRequest{
			Name:         a.Name.Data + "/generativeSettings",
			LanguageCode: a.DefaultLanguageCode.Data,
		})
		if err != nil {
			if s, ok := grpcStatusOf(err); ok && s.Code() == codes.NotFound {
				a.generative = dialogflowCxGenerativePostureOf(nil)
				return
			}
			if rerr := classifyRefusal(err, "dialogflow.agents.get"); rerr != nil {
				a.generativeErr = rerr
				return
			}
			a.generativeErr = err
			return
		}
		a.generative = dialogflowCxGenerativePostureOf(gen)
	})
	return a.generative, a.generativeErr
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) promptSecurityEnabled() (bool, error) {
	g, err := a.generativeSettings()
	return g.promptSecurityEnabled, err
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) bannedPhrases() ([]any, error) {
	g, err := a.generativeSettings()
	if err != nil {
		return nil, err
	}
	return g.bannedPhrases, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) bannedPhraseMatchStrategy() (string, error) {
	g, err := a.generativeSettings()
	return g.bannedPhraseMatchStrategy, err
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) raiFilterLevels() (map[string]any, error) {
	g, err := a.generativeSettings()
	if err != nil {
		return nil, err
	}
	return g.raiFilterLevels, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) generativeModel() (string, error) {
	g, err := a.generativeSettings()
	return g.generativeModel, err
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) dataStoreFallbackDisabled() (bool, error) {
	g, err := a.generativeSettings()
	return g.dataStoreFallbackDisabled, err
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) webhooks() ([]any, error) {
	ctx := context.Background()
	opts, err := dialogflowCxClientOptions(a.MqlRuntime, a.Location.Data)
	if err != nil {
		return nil, err
	}
	client, err := cx.NewWebhooksClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	webhooks, err := collectDialogflowCxPages(client.ListWebhooks(ctx, &cxpb.ListWebhooksRequest{Parent: a.Name.Data}).Next)
	if err != nil {
		return dialogflowCxListError(err, "webhooks", "dialogflow.webhooks.list")
	}
	res := make([]any, 0, len(webhooks))
	for _, w := range webhooks {
		r, err := newMqlDialogflowCxWebhook(a.MqlRuntime, w.GetName(), a, w)
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) flows() ([]any, error) {
	ctx := context.Background()
	opts, err := dialogflowCxClientOptions(a.MqlRuntime, a.Location.Data)
	if err != nil {
		return nil, err
	}
	client, err := cx.NewFlowsClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	flows, err := collectDialogflowCxPages(client.ListFlows(ctx, &cxpb.ListFlowsRequest{Parent: a.Name.Data}).Next)
	if err != nil {
		return dialogflowCxListError(err, "flows", "dialogflow.flows.list")
	}
	res := make([]any, 0, len(flows))
	for _, f := range flows {
		r, err := newMqlDialogflowCxFlow(a, f)
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) environments() ([]any, error) {
	ctx := context.Background()
	opts, err := dialogflowCxClientOptions(a.MqlRuntime, a.Location.Data)
	if err != nil {
		return nil, err
	}
	client, err := cx.NewEnvironmentsClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	envs, err := collectDialogflowCxPages(client.ListEnvironments(ctx, &cxpb.ListEnvironmentsRequest{Parent: a.Name.Data}).Next)
	if err != nil {
		return dialogflowCxListError(err, "environments", "dialogflow.environments.list")
	}
	res := make([]any, 0, len(envs))
	for _, e := range envs {
		r, err := CreateResource(a.MqlRuntime, "gcp.project.dialogflowCxService.agent.environment", map[string]*llx.RawData{
			"name":                        llx.StringData(e.GetName()),
			"displayName":                 llx.StringData(e.GetDisplayName()),
			"description":                 llx.StringData(e.GetDescription()),
			"updatedAt":                   llx.TimeDataPtr(timestampAsTimePtr(e.GetUpdateTime())),
			"continuousTestRunEnabled":    llx.BoolData(e.GetTestCasesConfig().GetEnableContinuousRun()),
			"predeploymentTestRunEnabled": llx.BoolData(e.GetTestCasesConfig().GetEnablePredeploymentRun()),
		})
		if err != nil {
			return nil, err
		}
		env := r.(*mqlGcpProjectDialogflowCxServiceAgentEnvironment)
		env.agent = a
		for _, vc := range e.GetVersionConfigs() {
			env.cacheVersions = append(env.cacheVersions, vc.GetVersion())
		}
		env.cacheWebhookOverrides = e.GetWebhookConfig().GetWebhookOverrides()
		res = append(res, env)
	}
	return res, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) playbooks() ([]any, error) {
	ctx := context.Background()
	opts, err := dialogflowCxClientOptions(a.MqlRuntime, a.Location.Data)
	if err != nil {
		return nil, err
	}
	client, err := cx.NewPlaybooksClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	playbooks, err := collectDialogflowCxPages(client.ListPlaybooks(ctx, &cxpb.ListPlaybooksRequest{Parent: a.Name.Data}).Next)
	if err != nil {
		return dialogflowCxListError(err, "playbooks", "dialogflow.playbooks.list")
	}
	res := make([]any, 0, len(playbooks))
	for _, p := range playbooks {
		r, err := CreateResource(a.MqlRuntime, "gcp.project.dialogflowCxService.agent.playbook", map[string]*llx.RawData{
			"name":            llx.StringData(p.GetName()),
			"displayName":     llx.StringData(p.GetDisplayName()),
			"goal":            llx.StringData(p.GetGoal()),
			"playbookType":    llx.StringData(enumString(p.GetPlaybookType())),
			"generativeModel": llx.StringData(p.GetLlmModelSettings().GetModel()),
			"tokenCount":      llx.IntData(p.GetTokenCount()),
			"createdAt":       llx.TimeDataPtr(timestampAsTimePtr(p.GetCreateTime())),
			"updatedAt":       llx.TimeDataPtr(timestampAsTimePtr(p.GetUpdateTime())),
		})
		if err != nil {
			return nil, err
		}
		pb := r.(*mqlGcpProjectDialogflowCxServiceAgentPlaybook)
		pb.agent = a
		pb.cacheTools = p.GetReferencedTools()
		pb.cacheFlows = p.GetReferencedFlows()
		pb.cachePlaybooks = p.GetReferencedPlaybooks()
		res = append(res, pb)
	}
	return res, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) tools() ([]any, error) {
	ctx := context.Background()
	opts, err := dialogflowCxClientOptions(a.MqlRuntime, a.Location.Data)
	if err != nil {
		return nil, err
	}
	client, err := cx.NewToolsClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	tools, err := collectDialogflowCxPages(client.ListTools(ctx, &cxpb.ListToolsRequest{Parent: a.Name.Data}).Next)
	if err != nil {
		return dialogflowCxListError(err, "tools", "dialogflow.tools.list")
	}
	res := make([]any, 0, len(tools))
	for _, t := range tools {
		p := dialogflowCxToolOf(t)
		r, err := CreateResource(a.MqlRuntime, "gcp.project.dialogflowCxService.agent.tool", map[string]*llx.RawData{
			"name":                    llx.StringData(t.GetName()),
			"displayName":             llx.StringData(t.GetDisplayName()),
			"description":             llx.StringData(t.GetDescription()),
			"toolType":                llx.StringData(enumString(t.GetToolType())),
			"specType":                llx.StringData(p.specType),
			"authType":                llx.StringData(p.authType),
			"apiKeyName":              llx.StringData(p.apiKeyName),
			"apiKeyRequestLocation":   llx.StringData(p.apiKeyRequestLocation),
			"oauthGrantType":          llx.StringData(p.oauthGrantType),
			"oauthClientId":           llx.StringData(p.oauthClientId),
			"oauthTokenEndpoint":      llx.StringData(p.oauthTokenEndpoint),
			"oauthScopes":             llx.ArrayData(stringsToAny(p.oauthScopes), types.String),
			"serviceAgentAuth":        llx.StringData(p.serviceAgentAuth),
			"inlineCredential":        llx.BoolData(p.inlineCredential),
			"serviceDirectoryService": llx.StringData(p.serviceDirectoryService),
		})
		if err != nil {
			return nil, err
		}
		tool := r.(*mqlGcpProjectDialogflowCxServiceAgentTool)
		tool.agent = a
		tool.posture = p
		res = append(res, tool)
	}
	return res, nil
}

func (a *mqlGcpProjectDialogflowCxServiceAgent) generators() ([]any, error) {
	ctx := context.Background()
	opts, err := dialogflowCxClientOptions(a.MqlRuntime, a.Location.Data)
	if err != nil {
		return nil, err
	}
	client, err := cx.NewGeneratorsClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	generators, err := collectDialogflowCxPages(client.ListGenerators(ctx, &cxpb.ListGeneratorsRequest{Parent: a.Name.Data}).Next)
	if err != nil {
		return dialogflowCxListError(err, "generators", "dialogflow.generators.list")
	}
	res := make([]any, 0, len(generators))
	for _, g := range generators {
		temperature := llx.NilData
		if t := g.GetModelParameter().Temperature; t != nil {
			temperature = llx.FloatData(float64(*t))
		}
		r, err := CreateResource(a.MqlRuntime, "gcp.project.dialogflowCxService.agent.generator", map[string]*llx.RawData{
			"name":            llx.StringData(g.GetName()),
			"displayName":     llx.StringData(g.GetDisplayName()),
			"generativeModel": llx.StringData(g.GetLlmModelSettings().GetModel()),
			"temperature":     temperature,
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (g *mqlGcpProjectDialogflowCxServiceAgentGenerator) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// ---------------------------------------------------------------
// Security settings
// ---------------------------------------------------------------

type mqlGcpProjectDialogflowCxServiceSecuritySettingInternal struct {
	cacheProjectId          string
	projectNumber           func() string
	cacheInspectTemplate    string
	cacheDeidentifyTemplate string
	cacheAudioExportBucket  string
}

// dialogflowCxRetentionOf reads the data retention of security settings:
// either a retention window in days or a retention strategy, never both.
func dialogflowCxRetentionOf(s *cxpb.SecuritySettings) (*int64, string) {
	switch r := s.GetDataRetention().(type) {
	case *cxpb.SecuritySettings_RetentionWindowDays:
		days := int64(r.RetentionWindowDays)
		return &days, ""
	case *cxpb.SecuritySettings_RetentionStrategy_:
		return nil, enumString(r.RetentionStrategy)
	}
	return nil, ""
}

func newMqlDialogflowCxSecuritySetting(runtime *plugin.Runtime, projectId string, s *cxpb.SecuritySettings) (*mqlGcpProjectDialogflowCxServiceSecuritySetting, error) {
	days, strategy := dialogflowCxRetentionOf(s)
	purge := make([]any, 0, len(s.GetPurgeDataTypes()))
	for _, p := range s.GetPurgeDataTypes() {
		purge = append(purge, p.String())
	}
	audio := s.GetAudioExportSettings()
	res, err := CreateResource(runtime, "gcp.project.dialogflowCxService.securitySetting", map[string]*llx.RawData{
		"name":                  llx.StringData(s.GetName()),
		"displayName":           llx.StringData(s.GetDisplayName()),
		"location":              llx.StringData(parseLocationFromPath(s.GetName())),
		"redactionStrategy":     llx.StringData(s.GetRedactionStrategy().String()),
		"redactionScope":        llx.StringData(enumString(s.GetRedactionScope())),
		"retentionWindowDays":   llx.IntDataPtr(days),
		"retentionStrategy":     llx.StringData(strategy),
		"purgeDataTypes":        llx.ArrayData(purge, types.String),
		"audioExportPattern":    llx.StringData(audio.GetAudioExportPattern()),
		"audioRedactionEnabled": llx.BoolData(audio.GetEnableAudioRedaction()),
		"audioFormat":           llx.StringData(enumString(audio.GetAudioFormat())),
		"storeTtsAudio":         llx.BoolData(audio.GetStoreTtsAudio()),
		"insightsExportEnabled": llx.BoolData(s.GetInsightsExportSettings().GetEnableInsightsExport()),
	})
	if err != nil {
		return nil, err
	}
	r := res.(*mqlGcpProjectDialogflowCxServiceSecuritySetting)
	r.cacheProjectId = projectId
	r.cacheInspectTemplate = s.GetInspectTemplate()
	r.cacheDeidentifyTemplate = s.GetDeidentifyTemplate()
	r.cacheAudioExportBucket = audio.GetGcsBucket()
	r.projectNumber = projectNumberOf(runtime, projectId)
	return r, nil
}

func (s *mqlGcpProjectDialogflowCxServiceSecuritySetting) id() (string, error) {
	return s.Name.Data, s.Name.Error
}

func (s *mqlGcpProjectDialogflowCxServiceSecuritySetting) inspectTemplate() (*mqlGcpProjectDlpServiceInspectTemplate, error) {
	var t *mqlGcpProjectDlpServiceInspectTemplate
	var err error
	if name, ok := dialogflowCxOwnName(s.cacheInspectTemplate, s.cacheProjectId, s.projectNumber); ok {
		t, err = getDlpInspectTemplateByName(s.MqlRuntime, name)
	}
	if err != nil {
		return nil, err
	}
	if t == nil {
		s.InspectTemplate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

func (s *mqlGcpProjectDialogflowCxServiceSecuritySetting) deidentifyTemplate() (*mqlGcpProjectDlpServiceDeidentifyTemplate, error) {
	var t *mqlGcpProjectDlpServiceDeidentifyTemplate
	var err error
	if name, ok := dialogflowCxOwnName(s.cacheDeidentifyTemplate, s.cacheProjectId, s.projectNumber); ok {
		t, err = getDlpDeidentifyTemplateByName(s.MqlRuntime, name)
	}
	if err != nil {
		return nil, err
	}
	if t == nil {
		s.DeidentifyTemplate.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return t, nil
}

func (s *mqlGcpProjectDialogflowCxServiceSecuritySetting) audioExportBucket() (*mqlGcpProjectStorageServiceBucket, error) {
	return dialogflowCxBucketRef(s.MqlRuntime, s.cacheProjectId, &s.AudioExportBucket, s.cacheAudioExportBucket)
}

func (s *mqlGcpProjectDialogflowCxServiceSecuritySetting) agents() ([]any, error) {
	svc, err := dialogflowCxServiceOf(s.MqlRuntime, s.cacheProjectId)
	if err != nil {
		return nil, err
	}
	agents := svc.GetAgents()
	if agents.Error != nil {
		return nil, agents.Error
	}
	res := []any{}
	for _, a := range agents.Data {
		agent := a.(*mqlGcpProjectDialogflowCxServiceAgent)
		if agent.same(agent.cacheSecuritySettings, s.Name.Data) {
			res = append(res, agent)
		}
	}
	return res, nil
}

// ---------------------------------------------------------------
// Webhook
// ---------------------------------------------------------------

type mqlGcpProjectDialogflowCxServiceAgentWebhookInternal struct {
	cacheProjectId      string
	projectNumber       func() string
	cacheServiceAccount string
	cacheSecretVersions []string
	cacheCaCertificates []string
}

type dialogflowCxWebhookPosture struct {
	url                     string
	serviceDirectoryService string
	webhookType             string
	httpMethod              string
	serviceAgentAuth        string
	serviceAccount          string
	oauthClientId           string
	oauthTokenEndpoint      string
	oauthScopes             []string
	basicAuthConfigured     bool
	inlineCredential        bool
	secretVersions          []string
	requestHeaderNames      []string
	secretHeaderNames       []string
	caCertificates          []string
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// dialogflowCxWebhookOf reads where a webhook sends calls and how they
// authenticate. Usernames, passwords, client secrets, and header values are
// never read into the result.
//
// A password or client secret is stored inline when basic authentication or
// OAuth is configured without the Secret Manager version that would hold it.
// Reading it that way does not depend on whether the API returns the secret.
func dialogflowCxWebhookOf(w *cxpb.Webhook) dialogflowCxWebhookPosture {
	gws := w.GetGenericWebService()
	res := dialogflowCxWebhookPosture{}
	if sd := w.GetServiceDirectory(); sd != nil {
		res.serviceDirectoryService = sd.GetService()
		gws = sd.GetGenericWebService()
	}
	res.url = gws.GetUri()
	res.webhookType = enumString(gws.GetWebhookType())
	res.httpMethod = enumString(gws.GetHttpMethod())
	res.serviceAgentAuth = enumString(gws.GetServiceAgentAuth())
	res.serviceAccount = gws.GetServiceAccountAuthConfig().GetServiceAccount()

	// Username and password are deprecated in favor of Secret Manager, which
	// is exactly why an inline value has to be detected.
	if gws.GetUsername() != "" || gws.GetPassword() != "" || gws.GetSecretVersionForUsernamePassword() != "" { //nolint:staticcheck
		res.basicAuthConfigured = true
		if gws.GetSecretVersionForUsernamePassword() == "" {
			res.inlineCredential = true
		} else {
			res.secretVersions = append(res.secretVersions, gws.GetSecretVersionForUsernamePassword())
		}
	}
	if oauth := gws.GetOauthConfig(); oauth != nil {
		res.oauthClientId = oauth.GetClientId()
		res.oauthTokenEndpoint = oauth.GetTokenEndpoint()
		res.oauthScopes = oauth.GetScopes()
		if oauth.GetSecretVersionForClientSecret() == "" {
			if oauth.GetClientId() != "" || oauth.GetClientSecret() != "" {
				res.inlineCredential = true
			}
		} else {
			res.secretVersions = append(res.secretVersions, oauth.GetSecretVersionForClientSecret())
		}
	}
	res.requestHeaderNames = sortedKeys(gws.GetRequestHeaders())
	res.secretHeaderNames = sortedKeys(gws.GetSecretVersionsForRequestHeaders())
	for _, name := range res.secretHeaderNames {
		if v := gws.GetSecretVersionsForRequestHeaders()[name].GetSecretVersion(); v != "" {
			res.secretVersions = append(res.secretVersions, v)
		}
	}
	res.caCertificates = derCertificatesToPem(gws.GetAllowedCaCerts())
	return res
}

// newMqlDialogflowCxWebhook builds a webhook. The id is the webhook name for
// an agent's webhook, and is scoped to the environment for an environment's
// override of it, which carries the same name.
func newMqlDialogflowCxWebhook(runtime *plugin.Runtime, id string, agent *mqlGcpProjectDialogflowCxServiceAgent, w *cxpb.Webhook) (*mqlGcpProjectDialogflowCxServiceAgentWebhook, error) {
	p := dialogflowCxWebhookOf(w)
	var timeout int64
	if t := w.GetTimeout(); t != nil {
		timeout = t.GetSeconds()
	}
	res, err := CreateResource(runtime, "gcp.project.dialogflowCxService.agent.webhook", map[string]*llx.RawData{
		"__id":                     llx.StringData(id),
		"name":                     llx.StringData(w.GetName()),
		"displayName":              llx.StringData(w.GetDisplayName()),
		"disabled":                 llx.BoolData(w.GetDisabled()),
		"timeoutSeconds":           llx.IntData(timeout),
		"url":                      llx.StringData(p.url),
		"serviceDirectoryService":  llx.StringData(p.serviceDirectoryService),
		"webhookType":              llx.StringData(p.webhookType),
		"httpMethod":               llx.StringData(p.httpMethod),
		"serviceAgentAuth":         llx.StringData(p.serviceAgentAuth),
		"oauthClientId":            llx.StringData(p.oauthClientId),
		"oauthTokenEndpoint":       llx.StringData(p.oauthTokenEndpoint),
		"oauthScopes":              llx.ArrayData(stringsToAny(p.oauthScopes), types.String),
		"basicAuthConfigured":      llx.BoolData(p.basicAuthConfigured),
		"inlineCredential":         llx.BoolData(p.inlineCredential),
		"requestHeaderNames":       llx.ArrayData(stringsToAny(p.requestHeaderNames), types.String),
		"secretRequestHeaderNames": llx.ArrayData(stringsToAny(p.secretHeaderNames), types.String),
	})
	if err != nil {
		return nil, err
	}
	r := res.(*mqlGcpProjectDialogflowCxServiceAgentWebhook)
	r.cacheProjectId = agent.cacheProjectId
	r.projectNumber = agent.projectNumber
	r.cacheServiceAccount = p.serviceAccount
	r.cacheSecretVersions = p.secretVersions
	r.cacheCaCertificates = p.caCertificates
	return r, nil
}

func (w *mqlGcpProjectDialogflowCxServiceAgentWebhook) serviceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	return dialogflowCxServiceAccountRef(w.MqlRuntime, &w.ServiceAccount, w.cacheServiceAccount, w.cacheProjectId)
}

// dialogflowCxServiceAccountRef resolves a service account email when the
// account belongs to the scanned project. An account of any other project,
// including Google-managed service agents, is null.
func dialogflowCxServiceAccountRef(runtime *plugin.Runtime, field *plugin.TValue[*mqlGcpProjectIamServiceServiceAccount], email, projectId string) (*mqlGcpProjectIamServiceServiceAccount, error) {
	var sa *mqlGcpProjectIamServiceServiceAccount
	var err error
	if projectId != "" && serviceAccountProjectFromEmail(email) == projectId {
		sa, err = resolveServiceAccountRef(runtime, email, projectId)
	}
	if err != nil {
		return nil, err
	}
	if sa == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return sa, nil
}

func (w *mqlGcpProjectDialogflowCxServiceAgentWebhook) credentialSecrets() ([]any, error) {
	return dialogflowCxSecrets(w.MqlRuntime, w.cacheProjectId, w.projectNumber, w.cacheSecretVersions)
}

func (w *mqlGcpProjectDialogflowCxServiceAgentWebhook) caCertificates() ([]any, error) {
	return certificatesFromPem(w.MqlRuntime, w.cacheCaCertificates...)
}

// ---------------------------------------------------------------
// Flow and version
// ---------------------------------------------------------------

type mqlGcpProjectDialogflowCxServiceAgentFlowInternal struct {
	agent           *mqlGcpProjectDialogflowCxServiceAgent
	cacheDataStores []string
}

// dialogflowCxLoggingOverride reads a flow's override of the agent logging
// settings. Both values are nil when the flow does not override them.
func dialogflowCxLoggingOverride(f *cxpb.Flow) (stackdriver, interaction *bool) {
	l := f.GetAdvancedSettings().GetLoggingSettings()
	if l == nil {
		return nil, nil
	}
	s, i := l.GetEnableStackdriverLogging(), l.GetEnableInteractionLogging()
	return &s, &i
}

func newMqlDialogflowCxFlow(agent *mqlGcpProjectDialogflowCxServiceAgent, f *cxpb.Flow) (*mqlGcpProjectDialogflowCxServiceAgentFlow, error) {
	stackdriver, interaction := dialogflowCxLoggingOverride(f)
	nlu := f.GetNluSettings()
	res, err := CreateResource(agent.MqlRuntime, "gcp.project.dialogflowCxService.agent.flow", map[string]*llx.RawData{
		"name":                           llx.StringData(f.GetName()),
		"displayName":                    llx.StringData(f.GetDisplayName()),
		"description":                    llx.StringData(f.GetDescription()),
		"locked":                         llx.BoolData(f.GetLocked()),
		"nluModelType":                   llx.StringData(enumString(nlu.GetModelType())),
		"nluClassificationThreshold":     llx.FloatData(float64(nlu.GetClassificationThreshold())),
		"nluModelTrainingMode":           llx.StringData(enumString(nlu.GetModelTrainingMode())),
		"stackdriverLoggingEnabled":      llx.BoolDataPtr(stackdriver),
		"interactionLoggingEnabled":      llx.BoolDataPtr(interaction),
		"knowledgeConnectorEnabled":      llx.BoolData(f.GetKnowledgeConnectorSettings().GetEnabled()),
		"multiLanguageDetectionEnabled":  llx.BoolData(f.GetMultiLanguageSettings().GetEnableMultiLanguageDetection()),
		"supportedResponseLanguageCodes": llx.ArrayData(stringsToAny(f.GetMultiLanguageSettings().GetSupportedResponseLanguageCodes()), types.String),
	})
	if err != nil {
		return nil, err
	}
	r := res.(*mqlGcpProjectDialogflowCxServiceAgentFlow)
	r.agent = agent
	for _, c := range f.GetKnowledgeConnectorSettings().GetDataStoreConnections() {
		if c.GetDataStore() != "" {
			r.cacheDataStores = append(r.cacheDataStores, c.GetDataStore())
		}
	}
	return r, nil
}

func (f *mqlGcpProjectDialogflowCxServiceAgentFlow) id() (string, error) {
	return f.Name.Data, f.Name.Error
}

func (f *mqlGcpProjectDialogflowCxServiceAgentFlow) dataStores() ([]any, error) {
	return resolveDialogflowCxDataStores(f.MqlRuntime, f.agent.cacheProjectId, f.agent.projectNumber, f.cacheDataStores)
}

func (f *mqlGcpProjectDialogflowCxServiceAgentFlow) versions() ([]any, error) {
	ctx := context.Background()
	opts, err := dialogflowCxClientOptions(f.MqlRuntime, f.agent.Location.Data)
	if err != nil {
		return nil, err
	}
	client, err := cx.NewVersionsClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	versions, err := collectDialogflowCxPages(client.ListVersions(ctx, &cxpb.ListVersionsRequest{Parent: f.Name.Data}).Next)
	if err != nil {
		return dialogflowCxListError(err, "flow versions", "dialogflow.versions.list")
	}
	res := make([]any, 0, len(versions))
	for _, v := range versions {
		r, err := CreateResource(f.MqlRuntime, "gcp.project.dialogflowCxService.agent.flow.version", map[string]*llx.RawData{
			"name":         llx.StringData(v.GetName()),
			"displayName":  llx.StringData(v.GetDisplayName()),
			"description":  llx.StringData(v.GetDescription()),
			"state":        llx.StringData(enumString(v.GetState())),
			"nluModelType": llx.StringData(enumString(v.GetNluSettings().GetModelType())),
			"createdAt":    llx.TimeDataPtr(timestampAsTimePtr(v.GetCreateTime())),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (v *mqlGcpProjectDialogflowCxServiceAgentFlowVersion) id() (string, error) {
	return v.Name.Data, v.Name.Error
}

// ---------------------------------------------------------------
// Environment, deployment, and experiment
// ---------------------------------------------------------------

type mqlGcpProjectDialogflowCxServiceAgentEnvironmentInternal struct {
	agent                 *mqlGcpProjectDialogflowCxServiceAgent
	cacheVersions         []string
	cacheWebhookOverrides []*cxpb.Webhook
}

func (e *mqlGcpProjectDialogflowCxServiceAgentEnvironment) id() (string, error) {
	return e.Name.Data, e.Name.Error
}

func (e *mqlGcpProjectDialogflowCxServiceAgentEnvironment) versions() ([]any, error) {
	res := []any{}
	for _, name := range e.cacheVersions {
		v, err := e.agent.flowVersionByName(name)
		if err != nil {
			return nil, err
		}
		if v != nil {
			res = append(res, v)
		}
	}
	return res, nil
}

func (e *mqlGcpProjectDialogflowCxServiceAgentEnvironment) webhookOverrides() ([]any, error) {
	res := make([]any, 0, len(e.cacheWebhookOverrides))
	for _, w := range e.cacheWebhookOverrides {
		r, err := newMqlDialogflowCxWebhook(e.MqlRuntime, e.Name.Data+"/webhookOverrides/"+w.GetName(), e.agent, w)
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (e *mqlGcpProjectDialogflowCxServiceAgentEnvironment) deployments() ([]any, error) {
	ctx := context.Background()
	opts, err := dialogflowCxClientOptions(e.MqlRuntime, e.agent.Location.Data)
	if err != nil {
		return nil, err
	}
	client, err := cx.NewDeploymentsClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	deployments, err := collectDialogflowCxPages(client.ListDeployments(ctx, &cxpb.ListDeploymentsRequest{Parent: e.Name.Data}).Next)
	if err != nil {
		return dialogflowCxListError(err, "deployments", "dialogflow.deployments.list")
	}
	res := make([]any, 0, len(deployments))
	for _, d := range deployments {
		r, err := CreateResource(e.MqlRuntime, "gcp.project.dialogflowCxService.agent.environment.deployment", map[string]*llx.RawData{
			"name":      llx.StringData(d.GetName()),
			"state":     llx.StringData(enumString(d.GetState())),
			"startTime": llx.TimeDataPtr(timestampAsTimePtr(d.GetStartTime())),
			"endTime":   llx.TimeDataPtr(timestampAsTimePtr(d.GetEndTime())),
		})
		if err != nil {
			return nil, err
		}
		dep := r.(*mqlGcpProjectDialogflowCxServiceAgentEnvironmentDeployment)
		dep.agent = e.agent
		dep.cacheFlowVersion = d.GetFlowVersion()
		res = append(res, dep)
	}
	return res, nil
}

func (e *mqlGcpProjectDialogflowCxServiceAgentEnvironment) experiments() ([]any, error) {
	ctx := context.Background()
	opts, err := dialogflowCxClientOptions(e.MqlRuntime, e.agent.Location.Data)
	if err != nil {
		return nil, err
	}
	client, err := cx.NewExperimentsClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()
	experiments, err := collectDialogflowCxPages(client.ListExperiments(ctx, &cxpb.ListExperimentsRequest{Parent: e.Name.Data}).Next)
	if err != nil {
		return dialogflowCxListError(err, "experiments", "dialogflow.experiments.list")
	}
	res := make([]any, 0, len(experiments))
	for _, x := range experiments {
		r, err := CreateResource(e.MqlRuntime, "gcp.project.dialogflowCxService.agent.environment.experiment", map[string]*llx.RawData{
			"name":                    llx.StringData(x.GetName()),
			"displayName":             llx.StringData(x.GetDisplayName()),
			"description":             llx.StringData(x.GetDescription()),
			"state":                   llx.StringData(enumString(x.GetState())),
			"condition":               llx.StringData(x.GetDefinition().GetCondition()),
			"rolloutCondition":        llx.StringData(x.GetRolloutConfig().GetRolloutCondition()),
			"rolloutFailureCondition": llx.StringData(x.GetRolloutConfig().GetFailureCondition()),
			"rolloutFailureReason":    llx.StringData(x.GetRolloutFailureReason()),
			"createdAt":               llx.TimeDataPtr(timestampAsTimePtr(x.GetCreateTime())),
			"startTime":               llx.TimeDataPtr(timestampAsTimePtr(x.GetStartTime())),
			"endTime":                 llx.TimeDataPtr(timestampAsTimePtr(x.GetEndTime())),
			"updatedAt":               llx.TimeDataPtr(timestampAsTimePtr(x.GetLastUpdateTime())),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

type mqlGcpProjectDialogflowCxServiceAgentEnvironmentDeploymentInternal struct {
	agent            *mqlGcpProjectDialogflowCxServiceAgent
	cacheFlowVersion string
}

func (d *mqlGcpProjectDialogflowCxServiceAgentEnvironmentDeployment) id() (string, error) {
	return d.Name.Data, d.Name.Error
}

func (d *mqlGcpProjectDialogflowCxServiceAgentEnvironmentDeployment) flowVersion() (*mqlGcpProjectDialogflowCxServiceAgentFlowVersion, error) {
	v, err := d.agent.flowVersionByName(d.cacheFlowVersion)
	if err != nil {
		return nil, err
	}
	if v == nil {
		d.FlowVersion.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (x *mqlGcpProjectDialogflowCxServiceAgentEnvironmentExperiment) id() (string, error) {
	return x.Name.Data, x.Name.Error
}

// ---------------------------------------------------------------
// Playbook
// ---------------------------------------------------------------

type mqlGcpProjectDialogflowCxServiceAgentPlaybookInternal struct {
	agent          *mqlGcpProjectDialogflowCxServiceAgent
	cacheTools     []string
	cacheFlows     []string
	cachePlaybooks []string
}

func (p *mqlGcpProjectDialogflowCxServiceAgentPlaybook) id() (string, error) {
	return p.Name.Data, p.Name.Error
}

func (p *mqlGcpProjectDialogflowCxServiceAgentPlaybook) referencedTools() ([]any, error) {
	res := []any{}
	for _, name := range p.cacheTools {
		t, err := p.agent.toolByName(name)
		if err != nil {
			return nil, err
		}
		if t != nil {
			res = append(res, t)
		}
	}
	return res, nil
}

func (p *mqlGcpProjectDialogflowCxServiceAgentPlaybook) referencedFlows() ([]any, error) {
	res := []any{}
	for _, name := range p.cacheFlows {
		f, err := p.agent.flowByName(name)
		if err != nil {
			return nil, err
		}
		if f != nil {
			res = append(res, f)
		}
	}
	return res, nil
}

func (p *mqlGcpProjectDialogflowCxServiceAgentPlaybook) referencedPlaybooks() ([]any, error) {
	res := []any{}
	for _, name := range p.cachePlaybooks {
		pb, err := p.agent.playbookByName(name)
		if err != nil {
			return nil, err
		}
		if pb != nil {
			res = append(res, pb)
		}
	}
	return res, nil
}

// ---------------------------------------------------------------
// Tool
// ---------------------------------------------------------------

type mqlGcpProjectDialogflowCxServiceAgentToolInternal struct {
	agent   *mqlGcpProjectDialogflowCxServiceAgent
	posture dialogflowCxToolPosture
}

type dialogflowCxToolPosture struct {
	specType                string
	authType                string
	apiKeyName              string
	apiKeyRequestLocation   string
	oauthGrantType          string
	oauthClientId           string
	oauthTokenEndpoint      string
	oauthScopes             []string
	serviceAgentAuth        string
	serviceAccount          string
	inlineCredential        bool
	secretVersion           string
	serviceDirectoryService string
	caCertificates          []string
	dataStores              []string
}

// dialogflowCxToolOf reads what kind of tool this is and, for an OpenAPI
// tool, how its calls authenticate. Credential values are never read into the
// result.
//
// A credential is stored inline when the authentication is configured
// without the Secret Manager version that would hold it. A bearer token that
// names a session parameter ($session.params.x) is supplied at runtime and
// is not stored.
func dialogflowCxToolOf(t *cxpb.Tool) dialogflowCxToolPosture {
	var res dialogflowCxToolPosture
	switch {
	case t.GetOpenApiSpec() != nil:
		res.specType = "openApi"
	case t.GetDataStoreSpec() != nil:
		res.specType = "dataStore"
	case t.GetFunctionSpec() != nil:
		res.specType = "function"
	}

	for _, c := range t.GetDataStoreSpec().GetDataStoreConnections() {
		if c.GetDataStore() != "" {
			res.dataStores = append(res.dataStores, c.GetDataStore())
		}
	}

	spec := t.GetOpenApiSpec()
	res.serviceDirectoryService = spec.GetServiceDirectoryConfig().GetService()
	var ders [][]byte
	for _, c := range spec.GetTlsConfig().GetCaCerts() {
		ders = append(ders, c.GetCert())
	}
	res.caCertificates = derCertificatesToPem(ders)

	auth := spec.GetAuthentication()
	if c := auth.GetApiKeyConfig(); c != nil {
		res.authType = "API_KEY"
		res.apiKeyName = c.GetKeyName()
		res.apiKeyRequestLocation = enumString(c.GetRequestLocation())
		res.secretVersion = c.GetSecretVersionForApiKey()
		res.inlineCredential = res.secretVersion == ""
	} else if c := auth.GetOauthConfig(); c != nil {
		res.authType = "OAUTH"
		res.oauthGrantType = enumString(c.GetOauthGrantType())
		res.oauthClientId = c.GetClientId()
		res.oauthTokenEndpoint = c.GetTokenEndpoint()
		res.oauthScopes = c.GetScopes()
		res.secretVersion = c.GetSecretVersionForClientSecret()
		res.inlineCredential = res.secretVersion == ""
	} else if c := auth.GetServiceAgentAuthConfig(); c != nil {
		res.authType = "SERVICE_AGENT"
		res.serviceAgentAuth = enumString(c.GetServiceAgentAuth())
	} else if c := auth.GetBearerTokenConfig(); c != nil {
		res.authType = "BEARER_TOKEN"
		res.secretVersion = c.GetSecretVersionForToken()
		res.inlineCredential = res.secretVersion == "" && !strings.HasPrefix(c.GetToken(), "$")
	} else if c := auth.GetServiceAccountAuthConfig(); c != nil {
		res.authType = "SERVICE_ACCOUNT"
		res.serviceAccount = c.GetServiceAccount()
	}
	return res
}

func (t *mqlGcpProjectDialogflowCxServiceAgentTool) id() (string, error) {
	return t.Name.Data, t.Name.Error
}

func (t *mqlGcpProjectDialogflowCxServiceAgentTool) serviceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	return dialogflowCxServiceAccountRef(t.MqlRuntime, &t.ServiceAccount, t.posture.serviceAccount, t.agent.cacheProjectId)
}

func (t *mqlGcpProjectDialogflowCxServiceAgentTool) credentialSecret() (*mqlGcpProjectSecretmanagerServiceSecret, error) {
	return dialogflowCxSecretRef(t.MqlRuntime, t.agent.cacheProjectId, t.agent.projectNumber, &t.CredentialSecret, t.posture.secretVersion)
}

func (t *mqlGcpProjectDialogflowCxServiceAgentTool) caCertificates() ([]any, error) {
	return certificatesFromPem(t.MqlRuntime, t.posture.caCertificates...)
}

func (t *mqlGcpProjectDialogflowCxServiceAgentTool) dataStores() ([]any, error) {
	return resolveDialogflowCxDataStores(t.MqlRuntime, t.agent.cacheProjectId, t.agent.projectNumber, t.posture.dataStores)
}
