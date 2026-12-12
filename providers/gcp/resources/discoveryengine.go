// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	discoveryengine "cloud.google.com/go/discoveryengine/apiv1"
	"cloud.google.com/go/discoveryengine/apiv1/discoveryenginepb"
	iampb "cloud.google.com/go/iam/apiv1/iampb"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	googleoauth "golang.org/x/oauth2/google"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	"google.golang.org/grpc/codes"
)

// discoveryEngineLocations lists the Discovery Engine multi-region locations.
// Unlike Vertex AI, Discovery Engine resources live in these three locations
// only. See https://docs.cloud.google.com/generative-ai-app-builder/docs/locations
var discoveryEngineLocations = []string{"global", "us", "eu"}

// defaultDiscoveryEngineCollection is the built-in collection that hosts data
// stores and engines. The API has no method to enumerate collections, so we
// scan the default collection that the console and most deployments use.
const defaultDiscoveryEngineCollection = "default_collection"

// isDiscoveryEngineLocation reports whether location is one of the
// Discovery Engine locations the provider scans.
func isDiscoveryEngineLocation(location string) bool {
	for _, l := range discoveryEngineLocations {
		if l == location {
			return true
		}
	}
	return false
}

// discoveryEngineEndpoint returns the regional API endpoint for a location.
// Any location outside discoveryEngineLocations is refused, so a location
// read from API data never picks the host the scanner's credentials go to.
func discoveryEngineEndpoint(location string) (string, error) {
	if !isDiscoveryEngineLocation(location) {
		return "", fmt.Errorf("unsupported discovery engine location %q", location)
	}
	if location == "global" {
		return "discoveryengine.googleapis.com:443", nil
	}
	return location + "-discoveryengine.googleapis.com:443", nil
}

// discoveryEngineLocationFromName extracts the location from a Discovery Engine
// resource name of the form projects/{project}/locations/{location}/....
func discoveryEngineLocationFromName(name string) string {
	parts := strings.Split(name, "/")
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] == "locations" {
			return parts[i+1]
		}
	}
	return ""
}

func (g *mqlGcpProject) discoveryEngine() (*mqlGcpProjectDiscoveryEngineService, error) {
	if g.Id.Error != nil {
		return nil, g.Id.Error
	}
	res, err := CreateResource(g.MqlRuntime, "gcp.project.discoveryEngineService", map[string]*llx.RawData{
		"projectId": llx.StringData(g.Id.Data),
	})
	if err != nil {
		return nil, err
	}

	serviceEnabled, err := g.isServiceEnabled(service_discoveryengine)
	if err != nil {
		return nil, err
	}

	svc := res.(*mqlGcpProjectDiscoveryEngineService)
	svc.recordEnabled(serviceEnabled)
	if !serviceEnabled {
		log.Debug().Str("service", service_discoveryengine).Msg("gcp service is not enabled, skipping")
	}
	return svc, nil
}

type mqlGcpProjectDiscoveryEngineServiceInternal struct {
	serviceGate
}

// isEnabled reports whether the API is enabled on this project.
func (g *mqlGcpProjectDiscoveryEngineService) isEnabled() (bool, error) {
	return g.resolveEnabled(g.MqlRuntime, g.ProjectId, service_discoveryengine)
}

// listAcrossDiscoveryEngineLocations runs fn for every Discovery Engine
// location and merges the results. A location that fails is logged and
// skipped so the other locations' resources are still reported; the error is
// returned only when every location failed.
func listAcrossDiscoveryEngineLocations(kind string, locations []string, fn func(location string) ([]any, error)) ([]any, error) {
	var (
		items    = []any{}
		firstErr error
		failed   int
	)
	for _, location := range locations {
		locationItems, err := fn(location)
		if err != nil {
			failed++
			if firstErr == nil {
				firstErr = err
			}
			log.Warn().Err(err).Str("kind", kind).Str("location", location).
				Msg("discovery engine location listing failed, continuing with the remaining locations")
			continue
		}
		items = append(items, locationItems...)
	}
	if len(locations) > 0 && failed == len(locations) {
		return nil, firstErr
	}
	return items, nil
}

func initGcpProjectDiscoveryEngineService(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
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

func (g *mqlGcpProjectDiscoveryEngineService) id() (string, error) {
	if g.ProjectId.Error != nil {
		return "", g.ProjectId.Error
	}
	return fmt.Sprintf("gcp.project/%s/discoveryEngineService", g.ProjectId.Data), nil
}

// discoveryEngineDataStoreKmsKeyName returns the Cloud KMS key that protects a
// data store. DataStore.KmsKeyName is input only: the API takes it on create
// and never returns it. The key is reported in the output-only CmekConfig.
func discoveryEngineDataStoreKmsKeyName(ds *discoveryenginepb.DataStore) string {
	return ds.GetCmekConfig().GetKmsKey()
}

// newMqlDiscoveryEngineDataStore maps a Discovery Engine DataStore proto into an
// MQL resource. Shared by the dataStores() lister and engine.dataStores().
func newMqlDiscoveryEngineDataStore(runtime *plugin.Runtime, scopeProjectId string, ds *discoveryenginepb.DataStore) (*mqlGcpProjectDiscoveryEngineServiceDataStore, error) {
	solutionTypes := make([]any, 0, len(ds.SolutionTypes))
	for _, st := range ds.SolutionTypes {
		solutionTypes = append(solutionTypes, st.String())
	}

	// Enum fields are reported only when their message is present: a data
	// store without a CMEK config or a Workspace config reads as empty, not
	// as the enum's zero value.
	var cmekState string
	if cfg := ds.GetCmekConfig(); cfg != nil {
		cmekState = cfg.GetState().String()
	}
	kmsKeyName := discoveryEngineDataStoreKmsKeyName(ds)
	var workspaceType string
	if ws := ds.GetWorkspaceConfig(); ws != nil {
		workspaceType = ws.GetType().String()
	}
	settings := discoveryEngineDataStoreSettingsOf(ds)

	res, err := CreateResource(runtime, "gcp.project.discoveryEngineService.dataStore", map[string]*llx.RawData{
		"name":                     llx.StringData(ds.Name),
		"location":                 llx.StringData(locationFromResourceName(ds.Name)),
		"displayName":              llx.StringData(ds.DisplayName),
		"industryVertical":         llx.StringData(ds.IndustryVertical.String()),
		"solutionTypes":            llx.ArrayData(solutionTypes, types.String),
		"contentConfig":            llx.StringData(ds.ContentConfig.String()),
		"defaultSchemaId":          llx.StringData(ds.DefaultSchemaId),
		"aclEnabled":               llx.BoolData(ds.AclEnabled),
		"kmsKeyName":               llx.StringData(kmsKeyName),
		"cmekState":                llx.StringData(cmekState),
		"workspaceType":            llx.StringData(workspaceType),
		"workspaceSuperAdminEmail": llx.StringData(ds.GetWorkspaceConfig().GetSuperAdminEmailAddress()),
		"createdAt":                llx.TimeDataPtr(timestampAsTimePtr(ds.CreateTime)),

		"servingDisabled":                            llx.BoolData(ds.GetServingConfigDataStore().GetDisabledForServing()),
		"isInfobotFaqDataStore":                      llx.BoolData(ds.GetIsInfobotFaqDataStore()),
		"naturalLanguageQueryUnderstandingMode":      llx.StringData(settings.nlquMode),
		"advancedSiteSearchInitialIndexDisabled":     llx.BoolDataPtr(settings.initialIndexDisabled),
		"advancedSiteSearchAutomaticRefreshDisabled": llx.BoolDataPtr(settings.automaticRefreshDisabled),
		"configurableBillingApproach":                llx.StringData(enumString(ds.GetConfigurableBillingApproach())),
		"defaultParser":                              llx.StringData(settings.defaultParser),
		"chunkingEnabled":                            llx.BoolData(settings.chunkingEnabled),
	})
	if err != nil {
		return nil, err
	}
	mqlDs := res.(*mqlGcpProjectDiscoveryEngineServiceDataStore)
	mqlDs.scopeProjectId = scopeProjectId
	mqlDs.cacheIdentityMappingStore = ds.GetIdentityMappingStore()
	mqlDs.cacheKmsKeyName = kmsKeyName
	mqlDs.cacheSuperAdminServiceAccount = ds.GetWorkspaceConfig().GetSuperAdminServiceAccount()
	mqlDs.cacheProjectId = projectFromResourceName(ds.Name)
	mqlDs.cacheSensitiveDataProtectionPolicy = ds.GetDataProtectionPolicy().GetSensitiveDataProtectionPolicy().GetPolicy()
	return mqlDs, nil
}

func (g *mqlGcpProjectDiscoveryEngineService) listDataStoresInLocation(ctx context.Context, creds *googleoauth.Credentials, projectId, location string) ([]any, error) {
	endpoint, err := discoveryEngineEndpoint(location)
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewDataStoreClient(ctx,
		option.WithCredentials(creds), connection.GRPCClientTraceOption(),
		option.WithEndpoint(endpoint),
	)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	var items []any
	it := client.ListDataStores(ctx, &discoveryenginepb.ListDataStoresRequest{
		Parent: fmt.Sprintf("projects/%s/locations/%s/collections/%s", projectId, location, defaultDiscoveryEngineCollection),
	})
	for {
		ds, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			if isInapplicable(err) {
				break
			}
			return nil, err
		}
		mqlDs, err := newMqlDiscoveryEngineDataStore(g.MqlRuntime, projectId, ds)
		if err != nil {
			return nil, err
		}
		items = append(items, mqlDs)
	}
	return items, nil
}

func (g *mqlGcpProjectDiscoveryEngineService) dataStores() ([]any, error) {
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
	creds, err := conn.Credentials(discoveryengine.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	return listAcrossDiscoveryEngineLocations("dataStores", discoveryEngineLocations, func(location string) ([]any, error) {
		return g.listDataStoresInLocation(ctx, creds, projectId, location)
	})
}

func (g *mqlGcpProjectDiscoveryEngineServiceDataStore) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// discoveryEngineDataStoreSettings is the typed view of a data store's
// serving and document processing settings. Unset settings read as empty or
// null, never as the enum's zero value.
type discoveryEngineDataStoreSettings struct {
	nlquMode                 string
	initialIndexDisabled     *bool
	automaticRefreshDisabled *bool
	defaultParser            string
	chunkingEnabled          bool
}

func discoveryEngineDataStoreSettingsOf(ds *discoveryenginepb.DataStore) discoveryEngineDataStoreSettings {
	var s discoveryEngineDataStoreSettings
	s.nlquMode = enumString(ds.GetNaturalLanguageQueryUnderstandingConfig().GetMode())
	if adv := ds.GetAdvancedSiteSearchConfig(); adv != nil {
		s.initialIndexDisabled = adv.DisableInitialIndex
		s.automaticRefreshDisabled = adv.DisableAutomaticRefresh
	}
	dpc := ds.GetDocumentProcessingConfig()
	parsing := dpc.GetDefaultParsingConfig()
	switch {
	case parsing.GetLayoutParsingConfig() != nil:
		s.defaultParser = "layout"
	case parsing.GetOcrParsingConfig() != nil:
		s.defaultParser = "ocr"
	case parsing.GetDigitalParsingConfig() != nil:
		s.defaultParser = "digital"
	}
	s.chunkingEnabled = dpc.GetChunkingConfig() != nil
	return s
}

type mqlGcpProjectDiscoveryEngineServiceDataStoreInternal struct {
	// scanned project; every name read from API data is checked against it
	scopeProjectId                string
	cacheIdentityMappingStore     string
	cacheKmsKeyName               string
	cacheSuperAdminServiceAccount string
	cacheProjectId                string
	// resource name of the Sensitive Data Protection content policy
	cacheSensitiveDataProtectionPolicy string
}

func (a *mqlGcpProjectDiscoveryEngineServiceDataStore) sensitiveDataProtectionPolicy() (*mqlGcpProjectDlpServiceContentPolicy, error) {
	if a.cacheSensitiveDataProtectionPolicy == "" {
		a.SensitiveDataProtectionPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cp, err := getDlpContentPolicyByName(a.MqlRuntime, a.cacheSensitiveDataProtectionPolicy)
	if err != nil {
		return nil, err
	}
	if cp == nil {
		a.SensitiveDataProtectionPolicy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return cp, nil
}

func (a *mqlGcpProjectDiscoveryEngineServiceDataStore) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	return newKmsCryptoKeyRef(a.MqlRuntime, &a.KmsKey, a.cacheKmsKeyName)
}

func (a *mqlGcpProjectDiscoveryEngineServiceDataStore) workspaceSuperAdminServiceAccount() (*mqlGcpProjectIamServiceServiceAccount, error) {
	email := a.cacheSuperAdminServiceAccount
	projectId := serviceAccountProjectFromEmail(email)
	if projectId == "" {
		projectId = a.cacheProjectId
	}
	return vertexaiServiceAccountRef(a.MqlRuntime, &a.WorkspaceSuperAdminServiceAccount, projectId, email)
}

// serviceAccountProjectFromEmail returns the project that owns a user-managed
// service account, read from its "{name}@{project}.iam.gserviceaccount.com"
// address. Any other address, including a Google-managed service agent's,
// yields "", leaving the caller to fall back to a project it already knows.
func serviceAccountProjectFromEmail(email string) string {
	_, domain, ok := strings.Cut(email, "@")
	if !ok {
		return ""
	}
	project, ok := strings.CutSuffix(domain, ".iam.gserviceaccount.com")
	// Google-managed service agents live in gcp-sa-* projects that the
	// customer cannot list.
	if !ok || project == "" || strings.Contains(project, ".") || strings.HasPrefix(project, "gcp-sa-") {
		return ""
	}
	return project
}

func (g *mqlGcpProjectDiscoveryEngineService) listEnginesInLocation(ctx context.Context, creds *googleoauth.Credentials, projectId, location string) ([]any, error) {
	endpoint, err := discoveryEngineEndpoint(location)
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewEngineClient(ctx,
		option.WithCredentials(creds), connection.GRPCClientTraceOption(),
		option.WithEndpoint(endpoint),
	)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	var items []any
	it := client.ListEngines(ctx, &discoveryenginepb.ListEnginesRequest{
		Parent: fmt.Sprintf("projects/%s/locations/%s/collections/%s", projectId, location, defaultDiscoveryEngineCollection),
	})
	for {
		engine, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			if isInapplicable(err) {
				break
			}
			return nil, err
		}

		mqlEngine, err := newMqlDiscoveryEngineEngine(g.MqlRuntime, projectId, engine)
		if err != nil {
			return nil, err
		}
		items = append(items, mqlEngine)
	}
	return items, nil
}

// newMqlDiscoveryEngineEngine maps a Discovery Engine engine (app) into an MQL
// resource. Shared by the engines lister and the init that resolves a
// discovered app asset.
func newMqlDiscoveryEngineEngine(runtime *plugin.Runtime, scopeProjectId string, engine *discoveryenginepb.Engine) (*mqlGcpProjectDiscoveryEngineServiceEngine, error) {
	posture := discoveryEngineEnginePostureOf(engine)
	mqlEngine, err := CreateResource(runtime, "gcp.project.discoveryEngineService.engine", map[string]*llx.RawData{
		"name":                         llx.StringData(engine.Name),
		"location":                     llx.StringData(locationFromResourceName(engine.Name)),
		"displayName":                  llx.StringData(engine.DisplayName),
		"solutionType":                 llx.StringData(engine.SolutionType.String()),
		"industryVertical":             llx.StringData(engine.IndustryVertical.String()),
		"disableAnalytics":             llx.BoolData(engine.DisableAnalytics),
		"appType":                      llx.StringData(posture.appType),
		"features":                     llx.MapData(posture.features, types.String),
		"modelConfigs":                 llx.MapData(posture.modelConfigs, types.String),
		"observabilityEnabled":         llx.BoolDataPtr(posture.observabilityEnabled),
		"sensitiveLoggingEnabled":      llx.BoolDataPtr(posture.sensitiveLoggingEnabled),
		"marketplaceAgentVisibility":   llx.StringData(posture.marketplaceAgentVisibility),
		"companyName":                  llx.StringData(engine.GetCommonConfig().GetCompanyName()),
		"searchTier":                   llx.StringData(posture.searchTier),
		"searchAddOns":                 llx.ArrayData(convert.SliceAnyToInterface(posture.searchAddOns), types.String),
		"requiredSubscriptionTier":     llx.StringData(posture.requiredSubscriptionTier),
		"dialogflowAgent":              llx.StringData(engine.GetChatEngineMetadata().GetDialogflowAgent()),
		"cloudKnowledgeGraphEnabled":   llx.BoolData(engine.GetKnowledgeGraphConfig().GetEnableCloudKnowledgeGraph()),
		"privateKnowledgeGraphEnabled": llx.BoolData(engine.GetKnowledgeGraphConfig().GetEnablePrivateKnowledgeGraph()),
		"sessionManagementPolicy":      llx.StringData(enumString(engine.GetSessionConfig().GetSessionManagementPolicy())),
		"connectorTenantInfo":          llx.MapData(convert.MapToInterfaceMap(engine.GetConnectorTenantInfo()), types.String),
		"defaultEgressAgentGateway":    llx.StringData(engine.GetAgentGatewaySetting().GetDefaultEgressAgentGateway().GetName()),
		"procurementContactEmails":     llx.ArrayData(convert.SliceAnyToInterface(nonNilStrings(engine.GetProcurementContactEmails())), types.String),
		"associatedAgentRegistry":      llx.StringData(engine.GetAssociatedAgentRegistry()),
		"configurableBillingApproach":  llx.StringData(enumString(engine.GetConfigurableBillingApproach())),
		"createdAt":                    llx.TimeDataPtr(timestampAsTimePtr(engine.CreateTime)),
		"updatedAt":                    llx.TimeDataPtr(timestampAsTimePtr(engine.UpdateTime)),
	})
	if err != nil {
		return nil, err
	}
	mqlEngineRes := mqlEngine.(*mqlGcpProjectDiscoveryEngineServiceEngine)
	mqlEngineRes.scopeProjectId = scopeProjectId
	mqlEngineRes.cacheDataStoreIds = engine.DataStoreIds
	mqlEngineRes.cacheKmsKeyName = engine.GetCmekConfig().GetKmsKey()
	return mqlEngineRes, nil
}

// discoveryEngineAssetName returns the id a Discovery Engine resource takes in
// the last segment of its asset's platform id. Data stores and apps live in a
// collection, so theirs is "{collection}.{id}"; a data connector, one per
// collection, takes the collection id. Collection, data store and app ids are
// RFC-1034 labels and cannot contain a dot. Any other name yields "".
func discoveryEngineAssetName(name string) string {
	parts := strings.Split(name, "/")
	if len(parts) < 7 || parts[0] != "projects" || parts[2] != "locations" || parts[4] != "collections" {
		return ""
	}
	for _, p := range parts {
		if p == "" || strings.Contains(p, ".") {
			return ""
		}
	}
	switch {
	case len(parts) == 7 && parts[6] == "dataConnector":
		return parts[5]
	case len(parts) == 8 && (parts[6] == "dataStores" || parts[6] == "engines"):
		return parts[5] + "." + parts[7]
	}
	return ""
}

// discoveryEngineNameFromAsset rebuilds the full resource name of a discovered
// Discovery Engine resource from its platform id's project, location and id
// (see discoveryEngineAssetName). kind is "dataStores", "engines" or
// "dataConnector".
func discoveryEngineNameFromAsset(project, location, kind, assetName string) (string, error) {
	if project == "" || location == "" || assetName == "" || strings.Contains(assetName, "/") {
		return "", fmt.Errorf("invalid discovery engine asset id %q", assetName)
	}
	if kind == "dataConnector" {
		if strings.Contains(assetName, ".") {
			return "", fmt.Errorf("invalid discovery engine data connector asset id %q", assetName)
		}
		return fmt.Sprintf("projects/%s/locations/%s/collections/%s/dataConnector", project, location, assetName), nil
	}
	collection, id, ok := strings.Cut(assetName, ".")
	if !ok || collection == "" || id == "" || strings.Contains(id, ".") {
		return "", fmt.Errorf("invalid discovery engine %s asset id %q", kind, assetName)
	}
	return fmt.Sprintf("projects/%s/locations/%s/collections/%s/%s/%s", project, location, collection, kind, id), nil
}

// discoveryEngineInitName returns the full resource name a Discovery Engine
// init fetches, from the "name" argument or, for a discovered asset queried
// without arguments, from the asset's platform id. The name must be in the
// project it names and in a Discovery Engine location, the same check every
// name read from API data passes.
func discoveryEngineInitName(runtime *plugin.Runtime, args map[string]*llx.RawData, resource, kind string) (string, discoveryEngineScope, error) {
	var name string
	if len(args) > 0 {
		n, err := resourceNameForInit(runtime, args, resource, kind)
		if err != nil {
			return "", discoveryEngineScope{}, err
		}
		name = n
	} else {
		ids := getAssetIdentifier(runtime)
		if ids == nil {
			return "", discoveryEngineScope{}, errors.New("no asset identifier found")
		}
		n, err := discoveryEngineNameFromAsset(ids.project, ids.region, kind, ids.name)
		if err != nil {
			return "", discoveryEngineScope{}, err
		}
		name = n
	}
	scope := newDiscoveryEngineScope(runtime, parseProjectFromPath(name))
	if !scope.allows(resource, name) {
		return "", discoveryEngineScope{}, fmt.Errorf("%s %q is not a resource name in a discovery engine location", resource, name)
	}
	return name, scope, nil
}

// initGcpProjectDiscoveryEngineServiceDataStore resolves a single data store,
// which is how a discovered gcp-discoveryengine-datastore asset is scanned.
func initGcpProjectDiscoveryEngineServiceDataStore(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	name, scope, err := discoveryEngineInitName(runtime, args, "gcp.project.discoveryEngineService.dataStore", "dataStores")
	if err != nil {
		return nil, nil, err
	}
	ds, err := discoveryEngineDataStoreByName(runtime, scope, name)
	if err != nil {
		return nil, nil, err
	}
	if ds == nil {
		return nil, nil, fmt.Errorf("gcp.project.discoveryEngineService.dataStore %q not found", name)
	}
	return nil, ds, nil
}

// initGcpProjectDiscoveryEngineServiceEngine resolves a single app (engine),
// which is how a discovered gcp-discoveryengine-engine asset is scanned.
func initGcpProjectDiscoveryEngineServiceEngine(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	name, scope, err := discoveryEngineInitName(runtime, args, "gcp.project.discoveryEngineService.engine", "engines")
	if err != nil {
		return nil, nil, err
	}
	ctx := context.Background()
	opts, err := discoveryEngineClientOptions(runtime, discoveryEngineLocationFromName(name))
	if err != nil {
		return nil, nil, err
	}
	client, err := discoveryengine.NewEngineClient(ctx, opts...)
	if err != nil {
		return nil, nil, err
	}
	defer client.Close()

	engine, err := client.GetEngine(ctx, &discoveryenginepb.GetEngineRequest{Name: name})
	if err != nil {
		return nil, nil, discoveryEngineRefusal(err, "discoveryengine.engines.get")
	}
	res, err := newMqlDiscoveryEngineEngine(runtime, scope.projectId, engine)
	if err != nil {
		return nil, nil, err
	}
	return nil, res, nil
}

func (g *mqlGcpProjectDiscoveryEngineService) engines() ([]any, error) {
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
	creds, err := conn.Credentials(discoveryengine.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	return listAcrossDiscoveryEngineLocations("engines", discoveryEngineLocations, func(location string) ([]any, error) {
		return g.listEnginesInLocation(ctx, creds, projectId, location)
	})
}

func (g *mqlGcpProjectDiscoveryEngineServiceEngine) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

type mqlGcpProjectDiscoveryEngineServiceEngineInternal struct {
	// scanned project; every name read from API data is checked against it
	scopeProjectId    string
	cacheDataStoreIds []string
	cacheKmsKeyName   string

	widgetConfigLock    sync.Mutex
	widgetConfigFetched bool
	widgetConfigProto   *discoveryenginepb.WidgetConfig
	widgetConfigErr     error
}

// discoveryEngineEnginePosture is the security posture an engine reports
// inline. Enum values are reported only when set: an unspecified enum reads
// as empty, and an absent observability config as null.
type discoveryEngineEnginePosture struct {
	appType                    string
	features                   map[string]any
	modelConfigs               map[string]any
	observabilityEnabled       *bool
	sensitiveLoggingEnabled    *bool
	marketplaceAgentVisibility string
	searchTier                 string
	searchAddOns               []string
	requiredSubscriptionTier   string
}

func discoveryEngineEnginePostureOf(engine *discoveryenginepb.Engine) discoveryEngineEnginePosture {
	p := discoveryEngineEnginePosture{
		features:     map[string]any{},
		modelConfigs: map[string]any{},
	}
	if engine.GetAppType() != discoveryenginepb.Engine_APP_TYPE_UNSPECIFIED {
		p.appType = engine.GetAppType().String()
	}
	for k, v := range engine.GetFeatures() {
		p.features[k] = v.String()
	}
	for k, v := range engine.GetModelConfigs() {
		p.modelConfigs[k] = v.String()
	}
	if cfg := engine.GetObservabilityConfig(); cfg != nil {
		obs, sens := cfg.GetObservabilityEnabled(), cfg.GetSensitiveLoggingEnabled()
		p.observabilityEnabled = &obs
		p.sensitiveLoggingEnabled = &sens
	}
	if v := engine.GetMarketplaceAgentVisibility(); v != discoveryenginepb.Engine_MARKETPLACE_AGENT_VISIBILITY_UNSPECIFIED {
		p.marketplaceAgentVisibility = v.String()
	}
	sec := engine.GetSearchEngineConfig()
	p.searchTier = enumString(sec.GetSearchTier())
	p.requiredSubscriptionTier = enumString(sec.GetRequiredSubscriptionTier())
	p.searchAddOns = []string{}
	for _, a := range sec.GetSearchAddOns() {
		if v := enumString(a); v != "" {
			p.searchAddOns = append(p.searchAddOns, v)
		}
	}
	return p
}

func (g *mqlGcpProjectDiscoveryEngineServiceEngine) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	return newKmsCryptoKeyRef(g.MqlRuntime, &g.KmsKey, g.cacheKmsKeyName)
}

func (g *mqlGcpProjectDiscoveryEngineServiceEngine) iamPolicy() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	name := g.Name.Data
	if !g.inScope("engine", name) {
		g.IamPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(discoveryengine.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	endpoint, err := discoveryEngineEndpoint(discoveryEngineLocationFromName(name))
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewEngineClient(ctx,
		option.WithCredentials(creds), connection.GRPCClientTraceOption(),
		option.WithEndpoint(endpoint),
	)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	policy, err := client.GetIamPolicy(ctx, &iampb.GetIamPolicyRequest{
		Resource: name,
		Options:  &iampb.GetPolicyOptions{RequestedPolicyVersion: 3},
	})
	if err != nil {
		return listRefusal(err, "cannot read discovery engine app IAM policy", "discoveryengine.engines.getIamPolicy")
	}
	return iampbBindingsToMql(g.MqlRuntime, name, policy.GetBindings())
}

// public is null when the IAM policy could not be read: a refusal must not
// read as "not public".
func (g *mqlGcpProjectDiscoveryEngineServiceEngine) public() (bool, error) {
	bindings := g.GetIamPolicy()
	if bindings.Error != nil {
		return false, bindings.Error
	}
	if bindings.Data == nil {
		g.Public.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return iamPolicyHasPublicMember(bindings.Data)
}

// discoveryEngineDefaultWidgetConfigId is the ID the console gives the
// widget configuration it creates with every app.
const discoveryEngineDefaultWidgetConfigId = "default_search_widget_config"

// fetchWidgetConfig reads the app's default widget configuration once. A
// missing configuration reads as nil without error.
func (g *mqlGcpProjectDiscoveryEngineServiceEngine) fetchWidgetConfig() (*discoveryenginepb.WidgetConfig, error) {
	g.widgetConfigLock.Lock()
	defer g.widgetConfigLock.Unlock()
	if g.widgetConfigFetched {
		return g.widgetConfigProto, g.widgetConfigErr
	}
	g.widgetConfigProto, g.widgetConfigErr = g.getWidgetConfig()
	g.widgetConfigFetched = true
	return g.widgetConfigProto, g.widgetConfigErr
}

func (g *mqlGcpProjectDiscoveryEngineServiceEngine) getWidgetConfig() (*discoveryenginepb.WidgetConfig, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	engineName := g.Name.Data
	if !g.inScope("engine", engineName) {
		return nil, nil
	}
	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(discoveryengine.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	endpoint, err := discoveryEngineEndpoint(discoveryEngineLocationFromName(engineName))
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewWidgetConfigClient(ctx,
		option.WithCredentials(creds), connection.GRPCClientTraceOption(),
		option.WithEndpoint(endpoint),
	)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	wc, err := client.GetWidgetConfig(ctx, &discoveryenginepb.GetWidgetConfigRequest{
		Name: engineName + "/widgetConfigs/" + discoveryEngineDefaultWidgetConfigId,
	})
	if err != nil {
		if s, ok := grpcStatusOf(err); ok && s.Code() == codes.NotFound {
			return nil, nil
		}
		return nil, err
	}
	return wc, nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceEngine) widgetConfig() (*mqlGcpProjectDiscoveryEngineServiceWidgetConfig, error) {
	wc, err := g.fetchWidgetConfig()
	if err == nil && wc == nil {
		g.WidgetConfig.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if err != nil {
		rerr := classifyRefusal(err, "discoveryengine.widgetConfigs.get")
		if rerr == nil {
			return nil, err
		}
		if !plugin.StructuredErrors() {
			log.Warn().Err(err).Msg("cannot read discovery engine widget config")
			g.WidgetConfig.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, rerr
	}

	access := wc.GetAccessSettings()
	res, err := CreateResource(g.MqlRuntime, "gcp.project.discoveryEngineService.widgetConfig", map[string]*llx.RawData{
		"name":                          llx.StringData(wc.GetName()),
		"allowPublicAccess":             llx.BoolData(access.GetAllowPublicAccess()),
		"enableWebApp":                  llx.BoolData(access.GetEnableWebApp()),
		"allowlistedDomains":            llx.ArrayData(convert.SliceAnyToInterface(access.GetAllowlistedDomains()), types.String),
		"workforceIdentityPoolProvider": llx.StringData(access.GetWorkforceIdentityPoolProvider()),
		"llmEnabled":                    llx.BoolData(wc.GetLlmEnabled()),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectDiscoveryEngineServiceWidgetConfig), nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceWidgetConfig) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectDiscoveryEngineServiceEngine) assistants() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	engineName := g.Name.Data
	if !g.inScope("engine", engineName) {
		return []any{}, nil
	}
	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(discoveryengine.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	endpoint, err := discoveryEngineEndpoint(discoveryEngineLocationFromName(engineName))
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewAssistantClient(ctx,
		option.WithCredentials(creds), connection.GRPCClientTraceOption(),
		option.WithEndpoint(endpoint),
	)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	res := []any{}
	it := client.ListAssistants(ctx, &discoveryenginepb.ListAssistantsRequest{Parent: engineName})
	for {
		a, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			if isInapplicable(err) {
				break
			}
			return listRefusal(err, "cannot list discovery engine assistants", "discoveryengine.assistants.list")
		}
		mqlA, err := newMqlDiscoveryEngineAssistant(g.MqlRuntime, a)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlA)
	}
	return res, nil
}

type mqlGcpProjectDiscoveryEngineServiceAssistantInternal struct {
	cachePromptTemplate   string
	cacheResponseTemplate string
	cacheContentPolicy    string
}

// discoveryEngineAssistantPolicy is the typed view of an assistant's
// customer policy and tools.
type discoveryEngineAssistantPolicy struct {
	promptTemplate   string
	responseTemplate string
	failureMode      string
	bannedPhrases    []string
	contentPolicy    string
	webGroundingType string
	enabledTools     []string
}

func discoveryEngineAssistantPolicyOf(a *discoveryenginepb.Assistant) discoveryEngineAssistantPolicy {
	var p discoveryEngineAssistantPolicy
	cp := a.GetCustomerPolicy()
	if ma := cp.GetModelArmorConfig(); ma != nil {
		p.promptTemplate = ma.GetUserPromptTemplate()
		p.responseTemplate = ma.GetResponseTemplate()
		if ma.GetFailureMode() != discoveryenginepb.Assistant_CustomerPolicy_ModelArmorConfig_FAILURE_MODE_UNSPECIFIED {
			p.failureMode = ma.GetFailureMode().String()
		}
	}
	p.bannedPhrases = make([]string, 0, len(cp.GetBannedPhrases()))
	for _, bp := range cp.GetBannedPhrases() {
		p.bannedPhrases = append(p.bannedPhrases, bp.GetPhrase())
	}
	p.contentPolicy = cp.GetDataProtectionPolicy().GetSensitiveDataProtectionPolicy().GetPolicy()
	if a.GetWebGroundingType() != discoveryenginepb.Assistant_WEB_GROUNDING_TYPE_UNSPECIFIED {
		p.webGroundingType = a.GetWebGroundingType().String()
	}
	connectors := make([]string, 0, len(a.GetEnabledTools()))
	for c := range a.GetEnabledTools() {
		connectors = append(connectors, c)
	}
	sort.Strings(connectors)
	p.enabledTools = []string{}
	for _, c := range connectors {
		for _, ti := range a.GetEnabledTools()[c].GetToolInfo() {
			p.enabledTools = append(p.enabledTools, ti.GetToolName())
		}
	}
	return p
}

func newMqlDiscoveryEngineAssistant(runtime *plugin.Runtime, a *discoveryenginepb.Assistant) (*mqlGcpProjectDiscoveryEngineServiceAssistant, error) {
	p := discoveryEngineAssistantPolicyOf(a)
	res, err := CreateResource(runtime, "gcp.project.discoveryEngineService.assistant", map[string]*llx.RawData{
		"name":                  llx.StringData(a.GetName()),
		"displayName":           llx.StringData(a.GetDisplayName()),
		"description":           llx.StringData(a.GetDescription()),
		"modelArmorFailureMode": llx.StringData(p.failureMode),
		"bannedPhrases":         llx.ArrayData(convert.SliceAnyToInterface(p.bannedPhrases), types.String),
		"webGroundingType":      llx.StringData(p.webGroundingType),
		"enabledTools":          llx.ArrayData(convert.SliceAnyToInterface(p.enabledTools), types.String),
		"createdAt":             llx.TimeDataPtr(timestampAsTimePtr(a.GetCreateTime())),
		"updatedAt":             llx.TimeDataPtr(timestampAsTimePtr(a.GetUpdateTime())),
	})
	if err != nil {
		return nil, err
	}
	mqlA := res.(*mqlGcpProjectDiscoveryEngineServiceAssistant)
	mqlA.cachePromptTemplate = p.promptTemplate
	mqlA.cacheResponseTemplate = p.responseTemplate
	mqlA.cacheContentPolicy = p.contentPolicy
	return mqlA, nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceAssistant) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectDiscoveryEngineServiceAssistant) modelArmorPromptTemplate() (*mqlGcpProjectModelArmorServiceTemplate, error) {
	return modelArmorTemplateRef(g.MqlRuntime, &g.ModelArmorPromptTemplate, g.cachePromptTemplate)
}

func (g *mqlGcpProjectDiscoveryEngineServiceAssistant) modelArmorResponseTemplate() (*mqlGcpProjectModelArmorServiceTemplate, error) {
	return modelArmorTemplateRef(g.MqlRuntime, &g.ModelArmorResponseTemplate, g.cacheResponseTemplate)
}

// modelArmorTemplateRef resolves a Model Armor template by its full resource
// name, marking the field null when no template is set.
func modelArmorTemplateRef(runtime *plugin.Runtime, field *plugin.TValue[*mqlGcpProjectModelArmorServiceTemplate], name string) (*mqlGcpProjectModelArmorServiceTemplate, error) {
	if name == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, "gcp.project.modelArmorService.template", map[string]*llx.RawData{
		"name": llx.StringData(name),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectModelArmorServiceTemplate), nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceAssistant) sensitiveDataProtectionPolicy() (*mqlGcpProjectDlpServiceContentPolicy, error) {
	if g.cacheContentPolicy == "" {
		g.SensitiveDataProtectionPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cp, err := getDlpContentPolicyByName(g.MqlRuntime, g.cacheContentPolicy)
	if err != nil {
		return nil, err
	}
	if cp == nil {
		g.SensitiveDataProtectionPolicy.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return cp, nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceEngine) dataStores() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	if len(g.cacheDataStoreIds) == 0 {
		return []any{}, nil
	}

	engineName := g.Name.Data
	location := discoveryEngineLocationFromName(engineName)
	// The collection parent is the engine name up to and excluding "/engines/...".
	collectionParent := engineName
	if before, _, ok := strings.Cut(engineName, "/engines/"); ok {
		collectionParent = before
	}
	if location == "" || collectionParent == engineName || !g.inScope("engine", engineName) {
		return []any{}, nil
	}

	conn := g.MqlRuntime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(discoveryengine.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	endpoint, err := discoveryEngineEndpoint(location)
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewDataStoreClient(ctx,
		option.WithCredentials(creds), connection.GRPCClientTraceOption(),
		option.WithEndpoint(endpoint),
	)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	scope := newDiscoveryEngineScope(g.MqlRuntime, g.scopeProjectId)
	items := make([]any, 0, len(g.cacheDataStoreIds))
	for _, id := range g.cacheDataStoreIds {
		name := fmt.Sprintf("%s/dataStores/%s", collectionParent, id)
		if strings.Contains(id, "/") || !scope.allows("data store", name) {
			continue
		}
		ds, err := client.GetDataStore(ctx, &discoveryenginepb.GetDataStoreRequest{
			Name: name,
		})
		if err != nil {
			if isInapplicable(err) {
				continue
			}
			return nil, err
		}
		mqlDs, err := newMqlDiscoveryEngineDataStore(g.MqlRuntime, scope.projectId, ds)
		if err != nil {
			return nil, err
		}
		items = append(items, mqlDs)
	}
	return items, nil
}
