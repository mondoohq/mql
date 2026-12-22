// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	discoveryengine "cloud.google.com/go/discoveryengine/apiv1"
	"cloud.google.com/go/discoveryengine/apiv1/discoveryenginepb"
	iampb "cloud.google.com/go/iam/apiv1/iampb"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gcp/connection"
	"go.mondoo.com/mql/types"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	"google.golang.org/genproto/googleapis/type/datetime"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/structpb"
)

// defaultDiscoveryEngineUserStore is the user store Gemini Enterprise keeps
// its license assignments in. The API has no method to enumerate user stores.
const defaultDiscoveryEngineUserStore = "default_user_store"

// discoveryEngineClientOptions returns the client options for the Discovery
// Engine endpoint of a location.
func discoveryEngineClientOptions(runtime *plugin.Runtime, location string) ([]option.ClientOption, error) {
	conn := runtime.Connection.(*connection.GcpConnection)
	creds, err := conn.Credentials(discoveryengine.DefaultAuthScopes()...)
	if err != nil {
		return nil, err
	}
	endpoint, err := discoveryEngineEndpoint(location)
	if err != nil {
		return nil, err
	}
	return []option.ClientOption{
		option.WithCredentials(creds), connection.GRPCClientTraceOption(),
		option.WithEndpoint(endpoint),
	}, nil
}

// discoveryEngineScope is the project a scan reads. Names taken from API
// data (a widget configuration's collections, a connector's data stores, a
// control's data store) are fetched only when they name this project, by ID
// or number, in a scanned location, so a crafted name cannot point the
// scanner's credentials at another project.
type discoveryEngineScope struct {
	projectId     string
	projectNumber func() string
}

func newDiscoveryEngineScope(runtime *plugin.Runtime, projectId string) discoveryEngineScope {
	return discoveryEngineScope{projectId: projectId, projectNumber: projectNumberOf(runtime, projectId)}
}

// allows reports whether name is in scope, logging the ones that are not.
func (s discoveryEngineScope) allows(kind, name string) bool {
	if discoveryEngineNameInScope(name, s.projectId, s.projectNumber) {
		return true
	}
	log.Debug().Str("kind", kind).Str("name", name).Str("project", s.projectId).
		Msg("skipping discovery engine resource outside the scanned project or locations")
	return false
}

// discoveryEngineNameInScope reports whether name has the shape
// projects/{project}/locations/{location}/{kind}/{id}... with project the scanned
// project's ID, or its number (read only when the name carries one), and
// location one of discoveryEngineLocations. Empty, dot and dot-dot segments
// and characters that change a URL's meaning are refused.
func discoveryEngineNameInScope(name, projectId string, projectNumber func() string) bool {
	if projectId == "" {
		return false
	}
	parts := strings.Split(name, "/")
	if len(parts) < 6 || parts[0] != "projects" || parts[2] != "locations" {
		return false
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || strings.ContainsAny(p, "?#%\\ \t\r\n") {
			return false
		}
	}
	if !isDiscoveryEngineLocation(parts[3]) {
		return false
	}
	if parts[1] == projectId {
		return true
	}
	if isProjectNumber(parts[1]) && projectNumber != nil {
		n := projectNumber()
		return n != "" && n == parts[1]
	}
	return false
}

// discoveryEngineRefusal classifies a refused call, or returns err unchanged
// when it is not a refusal.
func discoveryEngineRefusal(err error, permission string) error {
	if rerr := classifyRefusal(err, permission); rerr != nil {
		return rerr
	}
	return err
}

// isGrpcNotFound reports whether err is a NotFound answer.
func isGrpcNotFound(err error) bool {
	s, ok := grpcStatusOf(err)
	return ok && s.Code() == codes.NotFound
}

// discoveryEngineNameKey returns the part of a Discovery Engine resource name
// from "locations/" on. The API answers with project numbers or project IDs
// depending on the call, so references are matched on this key.
func discoveryEngineNameKey(name string) string {
	if i := strings.Index(name, "locations/"); i >= 0 {
		return name[i:]
	}
	return name
}

// lastNameSegment returns the last segment of a resource name.
func lastNameSegment(name string) string {
	if i := strings.LastIndex(name, "/"); i >= 0 {
		return name[i+1:]
	}
	return name
}

// discoveryEngineCollectionOf returns the collection a data store or data
// connector belongs to: projects/{p}/locations/{l}/collections/{c}.
func discoveryEngineCollectionOf(name string) string {
	const marker = "/collections/"
	i := strings.Index(name, marker)
	if i < 0 {
		return ""
	}
	rest := name[i+len(marker):]
	if j := strings.Index(rest, "/"); j >= 0 {
		rest = rest[:j]
	}
	if rest == "" {
		return ""
	}
	return name[:i+len(marker)] + rest
}

// discoveryEngineCollectionName builds the full name of a collection listed in
// an app's widget configuration. The component carries either a full name or
// only the collection ID; the ID is resolved against the app's own location.
func discoveryEngineCollectionName(engineName string, component *discoveryenginepb.WidgetConfig_CollectionComponent) string {
	if c := discoveryEngineCollectionOf(component.GetName()); strings.HasPrefix(c, "projects/") {
		return c
	}
	id := component.GetId()
	if id == "" || strings.Contains(id, "/") {
		return ""
	}
	base, _, ok := strings.Cut(engineName, "/collections/")
	if !ok || base == "" {
		return ""
	}
	return base + "/collections/" + id
}

// googleDate is the accessor set of a google.type.Date.
type googleDate interface {
	GetYear() int32
	GetMonth() int32
	GetDay() int32
}

// googleDateAsTimePtr converts a google.type.Date to a UTC midnight time.
// An absent date (its getters read zero) or one without a full year, month
// and day reads as null.
func googleDateAsTimePtr(d googleDate) *time.Time {
	if d.GetYear() == 0 || d.GetMonth() == 0 || d.GetDay() == 0 {
		return nil
	}
	t := time.Date(int(d.GetYear()), time.Month(d.GetMonth()), int(d.GetDay()), 0, 0, 0, 0, time.UTC)
	return &t
}

// enumString returns the enum's name, or "" for its zero (unspecified) value.
func enumString(v interface {
	String() string
	Number() protoreflect.EnumNumber
}) string {
	if v.Number() == 0 {
		return ""
	}
	return v.String()
}

// discoveryEngineServiceFor returns the service resource of a project.
func discoveryEngineServiceFor(runtime *plugin.Runtime, projectId string) (*mqlGcpProjectDiscoveryEngineService, error) {
	res, err := CreateResource(runtime, "gcp.project.discoveryEngineService", map[string]*llx.RawData{
		"projectId": llx.StringData(projectId),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGcpProjectDiscoveryEngineService), nil
}

// ---------------------------------------------------------------------------
// ACL configuration
// ---------------------------------------------------------------------------

func (g *mqlGcpProjectDiscoveryEngineService) aclConfigs() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data
	ctx := context.Background()
	return listAcrossDiscoveryEngineLocations("aclConfigs", discoveryEngineLocations, func(location string) ([]any, error) {
		opts, err := discoveryEngineClientOptions(g.MqlRuntime, location)
		if err != nil {
			return nil, err
		}
		client, err := discoveryengine.NewAclConfigClient(ctx, opts...)
		if err != nil {
			return nil, err
		}
		defer client.Close()

		name := fmt.Sprintf("projects/%s/locations/%s/aclConfig", projectId, location)
		cfg, err := client.GetAclConfig(ctx, &discoveryenginepb.GetAclConfigRequest{Name: name})
		if err != nil {
			if isGrpcNotFound(err) || (isInapplicable(err) && classifyRefusal(err) == nil) {
				return []any{}, nil
			}
			return nil, discoveryEngineRefusal(err, "discoveryengine.aclConfigs.get")
		}
		if cfg.GetName() != "" {
			name = cfg.GetName()
		}
		res, err := CreateResource(g.MqlRuntime, "gcp.project.discoveryEngineService.aclConfig", map[string]*llx.RawData{
			"name":              llx.StringData(name),
			"location":          llx.StringData(location),
			"idpType":           llx.StringData(enumString(cfg.GetIdpConfig().GetIdpType())),
			"workforcePoolName": llx.StringData(cfg.GetIdpConfig().GetExternalIdpConfig().GetWorkforcePoolName()),
		})
		if err != nil {
			return nil, err
		}
		return []any{res}, nil
	})
}

func (g *mqlGcpProjectDiscoveryEngineServiceAclConfig) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// ---------------------------------------------------------------------------
// CMEK configuration
// ---------------------------------------------------------------------------

type mqlGcpProjectDiscoveryEngineServiceCmekConfigInternal struct {
	cacheKmsKey           string
	cacheSingleRegionKeys []string
}

func (g *mqlGcpProjectDiscoveryEngineService) cmekConfigs() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data
	ctx := context.Background()
	return listAcrossDiscoveryEngineLocations("cmekConfigs", discoveryEngineLocations, func(location string) ([]any, error) {
		opts, err := discoveryEngineClientOptions(g.MqlRuntime, location)
		if err != nil {
			return nil, err
		}
		client, err := discoveryengine.NewCmekConfigClient(ctx, opts...)
		if err != nil {
			return nil, err
		}
		defer client.Close()

		resp, err := client.ListCmekConfigs(ctx, &discoveryenginepb.ListCmekConfigsRequest{
			Parent: fmt.Sprintf("projects/%s/locations/%s", projectId, location),
		})
		if err != nil {
			if isInapplicable(err) && classifyRefusal(err) == nil {
				return []any{}, nil
			}
			return nil, discoveryEngineRefusal(err, "discoveryengine.cmekConfigs.list")
		}
		items := make([]any, 0, len(resp.GetCmekConfigs()))
		for _, cfg := range resp.GetCmekConfigs() {
			res, err := newMqlDiscoveryEngineCmekConfig(g.MqlRuntime, location, cfg)
			if err != nil {
				return nil, err
			}
			items = append(items, res)
		}
		return items, nil
	})
}

func newMqlDiscoveryEngineCmekConfig(runtime *plugin.Runtime, location string, cfg *discoveryenginepb.CmekConfig) (*mqlGcpProjectDiscoveryEngineServiceCmekConfig, error) {
	var lastRotated *time.Time
	if us := cfg.GetLastRotationTimestampMicros(); us > 0 {
		t := time.UnixMicro(us).UTC()
		lastRotated = &t
	}
	res, err := CreateResource(runtime, "gcp.project.discoveryEngineService.cmekConfig", map[string]*llx.RawData{
		"name":            llx.StringData(cfg.GetName()),
		"location":        llx.StringData(location),
		"state":           llx.StringData(enumString(cfg.GetState())),
		"isDefault":       llx.BoolData(cfg.GetIsDefault()),
		"lastRotatedAt":   llx.TimeDataPtr(lastRotated),
		"notebooklmState": llx.StringData(enumString(cfg.GetNotebooklmState())),
	})
	if err != nil {
		return nil, err
	}
	mqlCfg := res.(*mqlGcpProjectDiscoveryEngineServiceCmekConfig)
	mqlCfg.cacheKmsKey = cfg.GetKmsKey()
	for _, k := range cfg.GetSingleRegionKeys() {
		if k.GetKmsKey() != "" {
			mqlCfg.cacheSingleRegionKeys = append(mqlCfg.cacheSingleRegionKeys, k.GetKmsKey())
		}
	}
	return mqlCfg, nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceCmekConfig) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectDiscoveryEngineServiceCmekConfig) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	return newKmsCryptoKeyRef(g.MqlRuntime, &g.KmsKey, g.cacheKmsKey)
}

func (g *mqlGcpProjectDiscoveryEngineServiceCmekConfig) singleRegionKeys() ([]any, error) {
	res := make([]any, 0, len(g.cacheSingleRegionKeys))
	for _, name := range g.cacheSingleRegionKeys {
		key, err := NewResource(g.MqlRuntime, "gcp.project.kmsService.keyring.cryptokey",
			map[string]*llx.RawData{"resourcePath": llx.StringData(name)})
		if err != nil {
			return nil, err
		}
		res = append(res, key)
	}
	return res, nil
}

// ---------------------------------------------------------------------------
// License configurations, user stores and user licenses
// ---------------------------------------------------------------------------

type mqlGcpProjectDiscoveryEngineServiceLicenseConfigInternal struct {
	cacheProjectId string
}

func (g *mqlGcpProjectDiscoveryEngineService) licenseConfigs() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data
	ctx := context.Background()
	return listAcrossDiscoveryEngineLocations("licenseConfigs", discoveryEngineLocations, func(location string) ([]any, error) {
		opts, err := discoveryEngineClientOptions(g.MqlRuntime, location)
		if err != nil {
			return nil, err
		}
		client, err := discoveryengine.NewLicenseConfigClient(ctx, opts...)
		if err != nil {
			return nil, err
		}
		defer client.Close()

		items := []any{}
		it := client.ListLicenseConfigs(ctx, &discoveryenginepb.ListLicenseConfigsRequest{
			Parent: fmt.Sprintf("projects/%s/locations/%s", projectId, location),
		})
		for {
			lc, err := it.Next()
			if err == iterator.Done {
				break
			}
			if err != nil {
				if isInapplicable(err) && classifyRefusal(err) == nil {
					break
				}
				return nil, discoveryEngineRefusal(err, "discoveryengine.licenseConfigs.list")
			}
			res, err := CreateResource(g.MqlRuntime, "gcp.project.discoveryEngineService.licenseConfig", map[string]*llx.RawData{
				"name":                 llx.StringData(lc.GetName()),
				"location":             llx.StringData(location),
				"licenseCount":         llx.IntData(lc.GetLicenseCount()),
				"subscriptionTier":     llx.StringData(enumString(lc.GetSubscriptionTier())),
				"subscriptionTerm":     llx.StringData(enumString(lc.GetSubscriptionTerm())),
				"state":                llx.StringData(enumString(lc.GetState())),
				"autoRenew":            llx.BoolData(lc.GetAutoRenew()),
				"freeTrial":            llx.BoolData(lc.GetFreeTrial()),
				"geminiBundle":         llx.BoolData(lc.GetGeminiBundle()),
				"earlyTerminated":      llx.BoolData(lc.GetEarlyTerminated()),
				"startDate":            llx.TimeDataPtr(googleDateAsTimePtr(lc.GetStartDate())),
				"endDate":              llx.TimeDataPtr(googleDateAsTimePtr(lc.GetEndDate())),
				"earlyTerminationDate": llx.TimeDataPtr(googleDateAsTimePtr(lc.GetEarlyTerminationDate())),
				"lastUserUpdateAt":     llx.TimeDataPtr(timestampAsTimePtr(lc.GetLastUserUpdateTime())),
			})
			if err != nil {
				return nil, err
			}
			res.(*mqlGcpProjectDiscoveryEngineServiceLicenseConfig).cacheProjectId = projectId
			items = append(items, res)
		}
		return items, nil
	})
}

func (g *mqlGcpProjectDiscoveryEngineServiceLicenseConfig) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectDiscoveryEngineServiceLicenseConfig) usedLicenseCount() (int64, error) {
	if g.Name.Error != nil {
		return 0, g.Name.Error
	}
	location := g.Location.Data
	ctx := context.Background()
	opts, err := discoveryEngineClientOptions(g.MqlRuntime, location)
	if err != nil {
		return 0, err
	}
	client, err := discoveryengine.NewUserLicenseClient(ctx, opts...)
	if err != nil {
		return 0, err
	}
	defer client.Close()

	resp, err := client.ListLicenseConfigsUsageStats(ctx, &discoveryenginepb.ListLicenseConfigsUsageStatsRequest{
		Parent: fmt.Sprintf("projects/%s/locations/%s/userStores/%s", g.cacheProjectId, location, defaultDiscoveryEngineUserStore),
	})
	if err != nil {
		if isGrpcNotFound(err) {
			g.UsedLicenseCount.State = plugin.StateIsSet | plugin.StateIsNull
			return 0, nil
		}
		return 0, discoveryEngineRefusal(err, "discoveryengine.userStores.listUserLicenses")
	}
	used, ok := usedLicenseCountFor(resp.GetLicenseConfigUsageStats(), g.Name.Data)
	if !ok {
		g.UsedLicenseCount.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return used, nil
}

// usedLicenseCountFor returns the used license count the usage statistics
// report for a license configuration; ok is false when they do not list it.
func usedLicenseCountFor(stats []*discoveryenginepb.LicenseConfigUsageStats, licenseConfig string) (int64, bool) {
	key := discoveryEngineNameKey(licenseConfig)
	for _, s := range stats {
		if discoveryEngineNameKey(s.GetLicenseConfig()) == key {
			return s.GetUsedLicenseCount(), true
		}
	}
	return 0, false
}

func (g *mqlGcpProjectDiscoveryEngineServiceLicenseConfig) userLicenses() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	svc, err := discoveryEngineServiceFor(g.MqlRuntime, g.cacheProjectId)
	if err != nil {
		return nil, err
	}
	stores := svc.GetUserStores()
	if stores.Error != nil {
		return nil, stores.Error
	}
	key := discoveryEngineNameKey(g.Name.Data)
	res := []any{}
	for _, s := range stores.Data {
		store := s.(*mqlGcpProjectDiscoveryEngineServiceUserStore)
		if store.Location.Data != g.Location.Data {
			continue
		}
		licenses := store.GetUserLicenses()
		if licenses.Error != nil {
			return nil, licenses.Error
		}
		for _, l := range licenses.Data {
			ul := l.(*mqlGcpProjectDiscoveryEngineServiceUserLicense)
			if ul.cacheLicenseConfig != "" && discoveryEngineNameKey(ul.cacheLicenseConfig) == key {
				res = append(res, ul)
			}
		}
	}
	return res, nil
}

// discoveryEngineLicenseConfigByName resolves a license configuration from the
// project's listed configurations; nil when none matches.
func discoveryEngineLicenseConfigByName(runtime *plugin.Runtime, projectId, name string) (*mqlGcpProjectDiscoveryEngineServiceLicenseConfig, error) {
	if name == "" {
		return nil, nil
	}
	svc, err := discoveryEngineServiceFor(runtime, projectId)
	if err != nil {
		return nil, err
	}
	configs := svc.GetLicenseConfigs()
	if configs.Error != nil {
		return nil, configs.Error
	}
	key := discoveryEngineNameKey(name)
	for _, c := range configs.Data {
		lc := c.(*mqlGcpProjectDiscoveryEngineServiceLicenseConfig)
		if discoveryEngineNameKey(lc.Name.Data) == key {
			return lc, nil
		}
	}
	return nil, nil
}

type mqlGcpProjectDiscoveryEngineServiceUserStoreInternal struct {
	cacheProjectId            string
	cacheDefaultLicenseConfig string
}

func (g *mqlGcpProjectDiscoveryEngineService) userStores() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data
	ctx := context.Background()
	return listAcrossDiscoveryEngineLocations("userStores", discoveryEngineLocations, func(location string) ([]any, error) {
		opts, err := discoveryEngineClientOptions(g.MqlRuntime, location)
		if err != nil {
			return nil, err
		}
		client, err := discoveryengine.NewUserStoreClient(ctx, opts...)
		if err != nil {
			return nil, err
		}
		defer client.Close()

		us, err := client.GetUserStore(ctx, &discoveryenginepb.GetUserStoreRequest{
			Name: fmt.Sprintf("projects/%s/locations/%s/userStores/%s", projectId, location, defaultDiscoveryEngineUserStore),
		})
		if err != nil {
			if isGrpcNotFound(err) || (isInapplicable(err) && classifyRefusal(err) == nil) {
				return []any{}, nil
			}
			return nil, discoveryEngineRefusal(err, "discoveryengine.userStores.get")
		}
		res, err := CreateResource(g.MqlRuntime, "gcp.project.discoveryEngineService.userStore", map[string]*llx.RawData{
			"name":                            llx.StringData(us.GetName()),
			"location":                        llx.StringData(location),
			"displayName":                     llx.StringData(us.GetDisplayName()),
			"licenseAutoRegisterEnabled":      llx.BoolData(us.GetEnableLicenseAutoRegister()),
			"expiredLicenseAutoUpdateEnabled": llx.BoolData(us.GetEnableExpiredLicenseAutoUpdate()),
		})
		if err != nil {
			return nil, err
		}
		store := res.(*mqlGcpProjectDiscoveryEngineServiceUserStore)
		store.cacheProjectId = projectId
		store.cacheDefaultLicenseConfig = us.GetDefaultLicenseConfig()
		return []any{store}, nil
	})
}

func (g *mqlGcpProjectDiscoveryEngineServiceUserStore) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectDiscoveryEngineServiceUserStore) defaultLicenseConfig() (*mqlGcpProjectDiscoveryEngineServiceLicenseConfig, error) {
	lc, err := discoveryEngineLicenseConfigByName(g.MqlRuntime, g.cacheProjectId, g.cacheDefaultLicenseConfig)
	if err != nil {
		return nil, err
	}
	if lc == nil {
		g.DefaultLicenseConfig.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return lc, nil
}

type mqlGcpProjectDiscoveryEngineServiceUserLicenseInternal struct {
	cacheProjectId     string
	cacheLicenseConfig string
}

func (g *mqlGcpProjectDiscoveryEngineServiceUserStore) userLicenses() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	storeName := g.Name.Data
	if !newDiscoveryEngineScope(g.MqlRuntime, g.cacheProjectId).allows("user store", storeName) {
		return []any{}, nil
	}
	ctx := context.Background()
	opts, err := discoveryEngineClientOptions(g.MqlRuntime, g.Location.Data)
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewUserLicenseClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	res := []any{}
	it := client.ListUserLicenses(ctx, &discoveryenginepb.ListUserLicensesRequest{Parent: storeName, PageSize: 1000})
	for {
		ul, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, discoveryEngineRefusal(err, "discoveryengine.userStores.listUserLicenses")
		}
		obj, err := CreateResource(g.MqlRuntime, "gcp.project.discoveryEngineService.userLicense", map[string]*llx.RawData{
			"__id":                   llx.StringData(storeName + "/userLicenses/" + ul.GetUserPrincipal()),
			"userPrincipal":          llx.StringData(ul.GetUserPrincipal()),
			"userProfile":            llx.StringData(ul.GetUserProfile()),
			"licenseAssignmentState": llx.StringData(enumString(ul.GetLicenseAssignmentState())),
			"createdAt":              llx.TimeDataPtr(timestampAsTimePtr(ul.GetCreateTime())),
			"updatedAt":              llx.TimeDataPtr(timestampAsTimePtr(ul.GetUpdateTime())),
			"lastLoginAt":            llx.TimeDataPtr(timestampAsTimePtr(ul.GetLastLoginTime())),
		})
		if err != nil {
			return nil, err
		}
		mqlUl := obj.(*mqlGcpProjectDiscoveryEngineServiceUserLicense)
		mqlUl.cacheProjectId = g.cacheProjectId
		mqlUl.cacheLicenseConfig = ul.GetLicenseConfig()
		res = append(res, mqlUl)
	}
	return res, nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceUserLicense) licenseConfig() (*mqlGcpProjectDiscoveryEngineServiceLicenseConfig, error) {
	lc, err := discoveryEngineLicenseConfigByName(g.MqlRuntime, g.cacheProjectId, g.cacheLicenseConfig)
	if err != nil {
		return nil, err
	}
	if lc == nil {
		g.LicenseConfig.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return lc, nil
}

// ---------------------------------------------------------------------------
// Identity mapping stores
// ---------------------------------------------------------------------------

type mqlGcpProjectDiscoveryEngineServiceIdentityMappingStoreInternal struct {
	cacheKmsKey string
}

func (g *mqlGcpProjectDiscoveryEngineService) identityMappingStores() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data
	ctx := context.Background()
	return listAcrossDiscoveryEngineLocations("identityMappingStores", discoveryEngineLocations, func(location string) ([]any, error) {
		opts, err := discoveryEngineClientOptions(g.MqlRuntime, location)
		if err != nil {
			return nil, err
		}
		client, err := discoveryengine.NewIdentityMappingStoreClient(ctx, opts...)
		if err != nil {
			return nil, err
		}
		defer client.Close()

		items := []any{}
		it := client.ListIdentityMappingStores(ctx, &discoveryenginepb.ListIdentityMappingStoresRequest{
			Parent:   fmt.Sprintf("projects/%s/locations/%s", projectId, location),
			PageSize: 1000,
		})
		for {
			ims, err := it.Next()
			if err == iterator.Done {
				break
			}
			if err != nil {
				if isInapplicable(err) && classifyRefusal(err) == nil {
					break
				}
				return nil, discoveryEngineRefusal(err, "discoveryengine.identityMappingStores.list")
			}
			res, err := newMqlDiscoveryEngineIdentityMappingStore(g.MqlRuntime, ims)
			if err != nil {
				return nil, err
			}
			items = append(items, res)
		}
		return items, nil
	})
}

func newMqlDiscoveryEngineIdentityMappingStore(runtime *plugin.Runtime, ims *discoveryenginepb.IdentityMappingStore) (*mqlGcpProjectDiscoveryEngineServiceIdentityMappingStore, error) {
	kmsKey := ims.GetKmsKeyName()
	var cmekState string
	if cfg := ims.GetCmekConfig(); cfg != nil {
		cmekState = enumString(cfg.GetState())
		if kmsKey == "" {
			kmsKey = cfg.GetKmsKey()
		}
	}
	res, err := CreateResource(runtime, "gcp.project.discoveryEngineService.identityMappingStore", map[string]*llx.RawData{
		"name":      llx.StringData(ims.GetName()),
		"location":  llx.StringData(discoveryEngineLocationFromName(ims.GetName())),
		"cmekState": llx.StringData(cmekState),
	})
	if err != nil {
		return nil, err
	}
	store := res.(*mqlGcpProjectDiscoveryEngineServiceIdentityMappingStore)
	store.cacheKmsKey = kmsKey
	return store, nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceIdentityMappingStore) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectDiscoveryEngineServiceIdentityMappingStore) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	return newKmsCryptoKeyRef(g.MqlRuntime, &g.KmsKey, g.cacheKmsKey)
}

func (a *mqlGcpProjectDiscoveryEngineServiceDataStore) identityMappingStore() (*mqlGcpProjectDiscoveryEngineServiceIdentityMappingStore, error) {
	name := a.cacheIdentityMappingStore
	if name == "" || !newDiscoveryEngineScope(a.MqlRuntime, a.scopeProjectId).allows("identity mapping store", name) {
		a.IdentityMappingStore.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	ctx := context.Background()
	opts, err := discoveryEngineClientOptions(a.MqlRuntime, discoveryEngineLocationFromName(name))
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewIdentityMappingStoreClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	ims, err := client.GetIdentityMappingStore(ctx, &discoveryenginepb.GetIdentityMappingStoreRequest{Name: name})
	if err != nil {
		if isGrpcNotFound(err) {
			a.IdentityMappingStore.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, discoveryEngineRefusal(err, "discoveryengine.identityMappingStores.get")
	}
	return newMqlDiscoveryEngineIdentityMappingStore(a.MqlRuntime, ims)
}

// ---------------------------------------------------------------------------
// Data connectors
// ---------------------------------------------------------------------------

// discoveryEngineConnectorParams is what the connector parameters may reveal:
// parameter names, and the values of the few keys known to hold no secret.
// Every other value is dropped.
type discoveryEngineConnectorParams struct {
	keys              []string
	secretManagerKeys []string
	instanceUri       string
	authType          string
}

// discoveryEngineConnectorAuthTypes are the documented values of the
// auth_type parameter. Any other value is not reported.
var discoveryEngineConnectorAuthTypes = map[string]bool{
	"BASIC_AUTH": true, "OAUTH": true, "OAUTH_ACCESS_TOKEN": true, "OAUTH_TWO_LEGGED": true,
	"OAUTH_JWT_BEARER": true, "OAUTH_PASSWORD_GRANT": true, "JWT": true, "API_TOKEN": true,
	"FEDERATED_CREDENTIAL": true, "NO_AUTH": true,
}

// isSecretManagerVersionRef reports whether a parameter value names a Secret
// Manager secret version, projects/*/[locations/*/]secrets/*/versions/*.
func isSecretManagerVersionRef(v string) bool {
	parts := strings.Split(v, "/")
	switch len(parts) {
	case 6:
		return parts[0] == "projects" && parts[2] == "secrets" && parts[4] == "versions" &&
			parts[1] != "" && parts[3] != "" && parts[5] != ""
	case 8:
		return parts[0] == "projects" && parts[2] == "locations" && parts[4] == "secrets" && parts[6] == "versions" &&
			parts[1] != "" && parts[3] != "" && parts[5] != "" && parts[7] != ""
	}
	return false
}

// sanitizeInstanceUri returns an http(s) URL with a host, stripped of user
// info, query and fragment, where credentials could sit. Anything else reads
// as empty.
func sanitizeInstanceUri(v string) string {
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return ""
	}
	clean := url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}
	return clean.String()
}

// discoveryEngineConnectorParamsOf reads the connector parameters, given as
// a struct or a JSON object. Only names leave this function, plus the
// sanitized instance URI and an auth type from the documented set. A JSON
// value that does not parse as an object yields nothing.
func discoveryEngineConnectorParamsOf(params *structpb.Struct, jsonParams string) discoveryEngineConnectorParams {
	values := map[string]any{}
	if params != nil {
		for k, v := range params.GetFields() {
			values[k] = v.AsInterface()
		}
	} else if strings.TrimSpace(jsonParams) != "" {
		var m map[string]any
		if err := json.Unmarshal([]byte(jsonParams), &m); err == nil {
			values = m
		}
	}

	p := discoveryEngineConnectorParams{keys: []string{}, secretManagerKeys: []string{}}
	for k, v := range values {
		p.keys = append(p.keys, k)
		s, ok := v.(string)
		if !ok {
			continue
		}
		if isSecretManagerVersionRef(s) {
			p.secretManagerKeys = append(p.secretManagerKeys, k)
			continue
		}
		switch k {
		case "instance_uri":
			p.instanceUri = sanitizeInstanceUri(s)
		case "auth_type":
			if discoveryEngineConnectorAuthTypes[s] {
				p.authType = s
			}
		}
	}
	sort.Strings(p.keys)
	sort.Strings(p.secretManagerKeys)
	return p
}

// discoveryEngineParamKeysOf returns the sorted names of a struct or JSON
// object of parameters, never their values.
func discoveryEngineParamKeysOf(params *structpb.Struct, jsonParams string) []string {
	return discoveryEngineConnectorParamsOf(params, jsonParams).keys
}

// discoveryEngineConnectorPosture is the typed view of a data connector.
type discoveryEngineConnectorPosture struct {
	params                     discoveryEngineConnectorParams
	actionParamKeys            []string
	connectorModes             []string
	blockingReasons            []string
	errors                     []string
	destinationHosts           []string
	entityNames                []string
	dataStores                 []string
	refreshInterval            *int64
	incrementalRefreshInterval *int64
	identityRefreshInterval    *int64
	syncTimeOfDay              *string
	syncTimeZone               *string
	identitySyncTimeOfDay      *string
	identitySyncTimeZone       *string
}

// discoveryEngineSyncTime returns the time of day (HH:MM) and time zone of a
// sync schedule. The API documents only those parts of the date, so the rest is
// not read. Both are nil when no time is set, and the zone is nil when the
// schedule names none.
func discoveryEngineSyncTime(dt *datetime.DateTime) (timeOfDay, timeZone *string) {
	if dt == nil {
		return nil, nil
	}
	timeOfDay = new(fmt.Sprintf("%02d:%02d", dt.GetHours(), dt.GetMinutes()))
	if id := dt.GetTimeZone().GetId(); id != "" {
		timeZone = &id
	} else if offset := dt.GetUtcOffset(); offset != nil {
		minutes := offset.GetSeconds() / 60
		sign := "+"
		if minutes < 0 {
			sign, minutes = "-", -minutes
		}
		timeZone = new(fmt.Sprintf("UTC%s%02d:%02d", sign, minutes/60, minutes%60))
	}
	return timeOfDay, timeZone
}

func discoveryEngineConnectorPostureOf(dc *discoveryenginepb.DataConnector) discoveryEngineConnectorPosture {
	p := discoveryEngineConnectorPosture{
		params:           discoveryEngineConnectorParamsOf(dc.GetParams(), dc.GetJsonParams()),
		actionParamKeys:  discoveryEngineParamKeysOf(dc.GetActionConfig().GetActionParams(), dc.GetActionConfig().GetJsonActionParams()),
		connectorModes:   []string{},
		blockingReasons:  []string{},
		errors:           []string{},
		destinationHosts: []string{},
		entityNames:      []string{},
		dataStores:       []string{},
	}
	for _, m := range dc.GetConnectorModes() {
		if s := enumString(m); s != "" {
			p.connectorModes = append(p.connectorModes, s)
		}
	}
	for _, r := range dc.GetBlockingReasons() {
		if s := enumString(r); s != "" {
			p.blockingReasons = append(p.blockingReasons, s)
		}
	}
	for _, e := range dc.GetErrors() {
		if msg := e.GetMessage(); msg != "" {
			p.errors = append(p.errors, msg)
		}
	}
	for _, dcfg := range dc.GetDestinationConfigs() {
		for _, d := range dcfg.GetDestinations() {
			host := d.GetHost()
			if host == "" {
				continue
			}
			if d.GetPort() > 0 {
				host = host + ":" + strconv.Itoa(int(d.GetPort()))
			}
			p.destinationHosts = append(p.destinationHosts, host)
		}
	}
	for _, e := range dc.GetEntities() {
		if e.GetEntityName() != "" {
			p.entityNames = append(p.entityNames, e.GetEntityName())
		}
		if e.GetDataStore() != "" {
			p.dataStores = append(p.dataStores, e.GetDataStore())
		}
	}
	p.refreshInterval = durationSecondsPtr(dc.GetRefreshInterval())
	p.incrementalRefreshInterval = durationSecondsPtr(dc.GetIncrementalRefreshInterval())
	p.identityRefreshInterval = durationSecondsPtr(dc.GetIdentityScheduleConfig().GetRefreshInterval())
	p.syncTimeOfDay, p.syncTimeZone = discoveryEngineSyncTime(dc.GetNextSyncTime())
	p.identitySyncTimeOfDay, p.identitySyncTimeZone = discoveryEngineSyncTime(dc.GetIdentityScheduleConfig().GetNextSyncTime())
	if p.identitySyncTimeOfDay != nil && p.identitySyncTimeZone == nil {
		// The API documents the identity sync time as UTC.
		p.identitySyncTimeZone = new("UTC")
	}
	return p
}

type mqlGcpProjectDiscoveryEngineServiceDataConnectorInternal struct {
	// scanned project; every name read from API data is checked against it
	scopeProjectId     string
	cacheKmsKey        string
	cacheContentPolicy string
	cacheDataStores    []string
}

func newMqlDiscoveryEngineDataConnector(runtime *plugin.Runtime, scopeProjectId string, dc *discoveryenginepb.DataConnector) (*mqlGcpProjectDiscoveryEngineServiceDataConnector, error) {
	p := discoveryEngineConnectorPostureOf(dc)
	res, err := CreateResource(runtime, "gcp.project.discoveryEngineService.dataConnector", map[string]*llx.RawData{
		"name":                             llx.StringData(dc.GetName()),
		"location":                         llx.StringData(discoveryEngineLocationFromName(dc.GetName())),
		"dataSource":                       llx.StringData(dc.GetDataSource()),
		"title":                            llx.StringData(dc.GetMetadata().GetTitle()),
		"state":                            llx.StringData(enumString(dc.GetState())),
		"actionState":                      llx.StringData(enumString(dc.GetActionState())),
		"realtimeState":                    llx.StringData(enumString(dc.GetRealtimeState())),
		"connectorType":                    llx.StringData(enumString(dc.GetConnectorType())),
		"syncMode":                         llx.StringData(dc.GetSyncMode().String()),
		"connectorModes":                   llx.ArrayData(convert.SliceAnyToInterface(p.connectorModes), types.String),
		"instanceUri":                      llx.StringData(p.params.instanceUri),
		"authType":                         llx.StringData(p.params.authType),
		"paramKeys":                        llx.ArrayData(convert.SliceAnyToInterface(p.params.keys), types.String),
		"secretManagerParamKeys":           llx.ArrayData(convert.SliceAnyToInterface(p.params.secretManagerKeys), types.String),
		"actionParamKeys":                  llx.ArrayData(convert.SliceAnyToInterface(p.actionParamKeys), types.String),
		"actionConfigured":                 llx.BoolData(dc.GetActionConfig().GetIsActionConfigured()),
		"actionServiceName":                llx.StringData(dc.GetActionConfig().GetServiceName()),
		"enabledActions":                   llx.ArrayData(convert.SliceAnyToInterface(nonNilStrings(dc.GetBapConfig().GetEnabledActions())), types.String),
		"refreshInterval":                  llx.IntDataPtr(p.refreshInterval),
		"incrementalRefreshInterval":       llx.IntDataPtr(p.incrementalRefreshInterval),
		"incrementalSyncDisabled":          llx.BoolData(dc.GetIncrementalSyncDisabled()),
		"autoRunDisabled":                  llx.BoolData(dc.GetAutoRunDisabled()),
		"hybridIngestionDisabled":          llx.BoolData(dc.GetHybridIngestionDisabled()),
		"identityRefreshInterval":          llx.IntDataPtr(p.identityRefreshInterval),
		"syncTimeOfDay":                    llx.StringDataPtr(p.syncTimeOfDay),
		"syncTimeZone":                     llx.StringDataPtr(p.syncTimeZone),
		"identitySyncTimeOfDay":            llx.StringDataPtr(p.identitySyncTimeOfDay),
		"identitySyncTimeZone":             llx.StringDataPtr(p.identitySyncTimeZone),
		"aclEnabled":                       llx.BoolData(dc.GetAclEnabled()),
		"vpcscEnabled":                     llx.BoolData(dc.GetVpcscEnabled()),
		"staticIpEnabled":                  llx.BoolData(dc.GetStaticIpEnabled()),
		"staticIpAddresses":                llx.ArrayData(convert.SliceAnyToInterface(nonNilStrings(dc.GetStaticIpAddresses())), types.String),
		"oauthStaticIpAddresses":           llx.ArrayData(convert.SliceAnyToInterface(nonNilStrings(dc.GetOauthStaticIpAddresses())), types.String),
		"egressFqdns":                      llx.ArrayData(convert.SliceAnyToInterface(nonNilStrings(dc.GetEgressFqdns())), types.String),
		"destinationHosts":                 llx.ArrayData(convert.SliceAnyToInterface(p.destinationHosts), types.String),
		"realtimeWebhookUri":               llx.StringData(dc.GetRealtimeSyncConfig().GetWebhookUri()),
		"privateConnectivityTenantProject": llx.StringData(dc.GetPrivateConnectivityProjectId()),
		"blockingReasons":                  llx.ArrayData(convert.SliceAnyToInterface(p.blockingReasons), types.String),
		"errors":                           llx.ArrayData(convert.SliceAnyToInterface(p.errors), types.String),
		"entityNames":                      llx.ArrayData(convert.SliceAnyToInterface(p.entityNames), types.String),
		"createdAt":                        llx.TimeDataPtr(timestampAsTimePtr(dc.GetCreateTime())),
		"updatedAt":                        llx.TimeDataPtr(timestampAsTimePtr(dc.GetUpdateTime())),
		"lastSyncAt":                       llx.TimeDataPtr(timestampAsTimePtr(dc.GetLastSyncTime())),
		"latestPauseAt":                    llx.TimeDataPtr(timestampAsTimePtr(dc.GetLatestPauseTime())),
	})
	if err != nil {
		return nil, err
	}
	conn := res.(*mqlGcpProjectDiscoveryEngineServiceDataConnector)
	conn.scopeProjectId = scopeProjectId
	conn.cacheKmsKey = dc.GetKmsKeyName()
	conn.cacheContentPolicy = dc.GetDataProtectionPolicy().GetSensitiveDataProtectionPolicy().GetPolicy()
	conn.cacheDataStores = p.dataStores
	return conn, nil
}

// nonNilStrings returns s, or an empty slice for nil.
func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// discoveryEngineConnectorCollections returns the collections to look for a
// data connector in: the default collection of every location, then each
// collection the apps' widget configurations list, in order, without
// duplicates.
func discoveryEngineConnectorCollections(projectId string, locations []string, engineCollections []string) []string {
	seen := map[string]bool{}
	res := []string{}
	add := func(c string) {
		if c == "" || seen[c] {
			return
		}
		seen[c] = true
		res = append(res, c)
	}
	for _, l := range locations {
		add(fmt.Sprintf("projects/%s/locations/%s/collections/%s", projectId, l, defaultDiscoveryEngineCollection))
	}
	for _, c := range engineCollections {
		add(c)
	}
	return res
}

func (g *mqlGcpProjectDiscoveryEngineService) dataConnectors() ([]any, error) {
	enabled, err := g.isEnabled()
	if err != nil || !enabled {
		return nil, err
	}
	if g.ProjectId.Error != nil {
		return nil, g.ProjectId.Error
	}
	projectId := g.ProjectId.Data

	engines := g.GetEngines()
	if engines.Error != nil {
		return nil, engines.Error
	}
	engineCollections := []string{}
	for _, e := range engines.Data {
		engine := e.(*mqlGcpProjectDiscoveryEngineServiceEngine)
		wc, err := engine.fetchWidgetConfig()
		if err != nil {
			log.Warn().Err(err).Str("engine", engine.Name.Data).Msg("cannot read discovery engine widget config, its connectors are not listed")
			continue
		}
		for _, c := range wc.GetCollectionComponents() {
			engineCollections = append(engineCollections, discoveryEngineCollectionName(engine.Name.Data, c))
		}
	}
	collections := discoveryEngineConnectorCollections(projectId, discoveryEngineLocations, engineCollections)

	scope := newDiscoveryEngineScope(g.MqlRuntime, projectId)
	byLocation := map[string][]string{}
	locations := []string{}
	for _, c := range collections {
		if !scope.allows("collection", c) {
			continue
		}
		l := discoveryEngineLocationFromName(c)
		if _, ok := byLocation[l]; !ok {
			locations = append(locations, l)
		}
		byLocation[l] = append(byLocation[l], c)
	}

	ctx := context.Background()
	return listAcrossDiscoveryEngineLocations("dataConnectors", locations, func(location string) ([]any, error) {
		opts, err := discoveryEngineClientOptions(g.MqlRuntime, location)
		if err != nil {
			return nil, err
		}
		client, err := discoveryengine.NewDataConnectorClient(ctx, opts...)
		if err != nil {
			return nil, err
		}
		defer client.Close()

		items := []any{}
		for _, collection := range byLocation[location] {
			dc, err := client.GetDataConnector(ctx, &discoveryenginepb.GetDataConnectorRequest{Name: collection + "/dataConnector"})
			if err != nil {
				if isGrpcNotFound(err) || (isInapplicable(err) && classifyRefusal(err) == nil) {
					continue
				}
				return nil, discoveryEngineRefusal(err, "discoveryengine.dataConnectors.get")
			}
			res, err := newMqlDiscoveryEngineDataConnector(g.MqlRuntime, projectId, dc)
			if err != nil {
				return nil, err
			}
			items = append(items, res)
		}
		return items, nil
	})
}

// initGcpProjectDiscoveryEngineServiceDataConnector resolves a single data
// connector, which is how a discovered gcp-discoveryengine-dataconnector asset
// is scanned.
func initGcpProjectDiscoveryEngineServiceDataConnector(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	name, scope, err := discoveryEngineInitName(runtime, args, "gcp.project.discoveryEngineService.dataConnector", "dataConnector")
	if err != nil {
		return nil, nil, err
	}
	ctx := context.Background()
	opts, err := discoveryEngineClientOptions(runtime, discoveryEngineLocationFromName(name))
	if err != nil {
		return nil, nil, err
	}
	client, err := discoveryengine.NewDataConnectorClient(ctx, opts...)
	if err != nil {
		return nil, nil, err
	}
	defer client.Close()

	dc, err := client.GetDataConnector(ctx, &discoveryenginepb.GetDataConnectorRequest{Name: name})
	if err != nil {
		return nil, nil, discoveryEngineRefusal(err, "discoveryengine.dataConnectors.get")
	}
	res, err := newMqlDiscoveryEngineDataConnector(runtime, scope.projectId, dc)
	if err != nil {
		return nil, nil, err
	}
	return nil, res, nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceDataConnector) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// kmsKey reports the key that protects the data stores the connector syncs
// into. DataConnector.KmsKeyName is input only and never returned, so the key
// is read from those data stores instead. It is null unless every data store
// reports the same key, so a connector whose data is only partly protected
// does not read as encrypted.
func (g *mqlGcpProjectDiscoveryEngineServiceDataConnector) kmsKey() (*mqlGcpProjectKmsServiceKeyringCryptokey, error) {
	key := g.cacheKmsKey
	if key == "" {
		stores, err := g.dataStores()
		if err != nil {
			return nil, err
		}
		keys := make([]string, 0, len(stores))
		for _, s := range stores {
			keys = append(keys, s.(*mqlGcpProjectDiscoveryEngineServiceDataStore).cacheKmsKeyName)
		}
		key = commonKmsKeyName(keys)
	}
	return newKmsCryptoKeyRef(g.MqlRuntime, &g.KmsKey, key)
}

// commonKmsKeyName returns the key shared by every entry, or "" when the list
// is empty, an entry has no key, or the entries name different keys.
func commonKmsKeyName(keys []string) string {
	if len(keys) == 0 {
		return ""
	}
	for _, k := range keys {
		if k == "" || k != keys[0] {
			return ""
		}
	}
	return keys[0]
}

func (g *mqlGcpProjectDiscoveryEngineServiceDataConnector) sensitiveDataProtectionPolicy() (*mqlGcpProjectDlpServiceContentPolicy, error) {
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

func (g *mqlGcpProjectDiscoveryEngineServiceDataConnector) dataStores() ([]any, error) {
	res := []any{}
	scope := newDiscoveryEngineScope(g.MqlRuntime, g.scopeProjectId)
	for _, name := range g.cacheDataStores {
		ds, err := discoveryEngineDataStoreByName(g.MqlRuntime, scope, name)
		if err != nil {
			return nil, err
		}
		if ds != nil {
			res = append(res, ds)
		}
	}
	return res, nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceDataConnector) iamPolicy() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	collection := discoveryEngineCollectionOf(g.Name.Data)
	if collection == "" || !newDiscoveryEngineScope(g.MqlRuntime, g.scopeProjectId).allows("collection", collection) {
		g.IamPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	ctx := context.Background()
	opts, err := discoveryEngineClientOptions(g.MqlRuntime, discoveryEngineLocationFromName(collection))
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewCollectionClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	policy, err := client.GetIamPolicy(ctx, &iampb.GetIamPolicyRequest{
		Resource: collection,
		Options:  &iampb.GetPolicyOptions{RequestedPolicyVersion: 3},
	})
	if err != nil {
		return nil, discoveryEngineRefusal(err, "discoveryengine.collections.getIamPolicy")
	}
	return iampbBindingsToMql(g.MqlRuntime, collection, policy.GetBindings())
}

// public is null when the IAM policy was not read: an unread policy must not
// read as "not public".
func (g *mqlGcpProjectDiscoveryEngineServiceDataConnector) public() (bool, error) {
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

func (a *mqlGcpProjectDiscoveryEngineServiceDataStore) dataConnector() (*mqlGcpProjectDiscoveryEngineServiceDataConnector, error) {
	if a.Name.Error != nil {
		return nil, a.Name.Error
	}
	collection := discoveryEngineCollectionOf(a.Name.Data)
	if collection == "" || !newDiscoveryEngineScope(a.MqlRuntime, a.scopeProjectId).allows("collection", collection) {
		a.DataConnector.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	ctx := context.Background()
	opts, err := discoveryEngineClientOptions(a.MqlRuntime, discoveryEngineLocationFromName(collection))
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewDataConnectorClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	dc, err := client.GetDataConnector(ctx, &discoveryenginepb.GetDataConnectorRequest{Name: collection + "/dataConnector"})
	if err != nil {
		if isGrpcNotFound(err) {
			a.DataConnector.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, discoveryEngineRefusal(err, "discoveryengine.dataConnectors.get")
	}
	return newMqlDiscoveryEngineDataConnector(a.MqlRuntime, a.scopeProjectId, dc)
}

// discoveryEngineDataStoreByName fetches a data store by its full name; nil
// when it does not exist or is outside the scanned project.
func discoveryEngineDataStoreByName(runtime *plugin.Runtime, scope discoveryEngineScope, name string) (*mqlGcpProjectDiscoveryEngineServiceDataStore, error) {
	if !scope.allows("data store", name) {
		return nil, nil
	}
	ctx := context.Background()
	opts, err := discoveryEngineClientOptions(runtime, discoveryEngineLocationFromName(name))
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewDataStoreClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	ds, err := client.GetDataStore(ctx, &discoveryenginepb.GetDataStoreRequest{Name: name})
	if err != nil {
		if isGrpcNotFound(err) {
			return nil, nil
		}
		return nil, discoveryEngineRefusal(err, "discoveryengine.dataStores.get")
	}
	return newMqlDiscoveryEngineDataStore(runtime, scope.projectId, ds)
}

// ---------------------------------------------------------------------------
// Data store IAM policy, site search, custom models
// ---------------------------------------------------------------------------

func (a *mqlGcpProjectDiscoveryEngineServiceDataStore) iamPolicy() ([]any, error) {
	if a.Name.Error != nil {
		return nil, a.Name.Error
	}
	name := a.Name.Data
	if !a.inScope(name) {
		a.IamPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	ctx := context.Background()
	opts, err := discoveryEngineClientOptions(a.MqlRuntime, discoveryEngineLocationFromName(name))
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewDataStoreClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	policy, err := client.GetIamPolicy(ctx, &iampb.GetIamPolicyRequest{
		Resource: name,
		Options:  &iampb.GetPolicyOptions{RequestedPolicyVersion: 3},
	})
	if err != nil {
		return nil, discoveryEngineRefusal(err, "discoveryengine.dataStores.getIamPolicy")
	}
	return iampbBindingsToMql(a.MqlRuntime, name, policy.GetBindings())
}

// public is null when the IAM policy was not read: an unread policy must not
// read as "not public".
func (a *mqlGcpProjectDiscoveryEngineServiceDataStore) public() (bool, error) {
	bindings := a.GetIamPolicy()
	if bindings.Error != nil {
		return false, bindings.Error
	}
	if bindings.Data == nil {
		a.Public.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return iamPolicyHasPublicMember(bindings.Data)
}

// inScope reports whether the data store's own name is in the scanned
// project and locations.
func (a *mqlGcpProjectDiscoveryEngineServiceDataStore) inScope(name string) bool {
	return newDiscoveryEngineScope(a.MqlRuntime, a.scopeProjectId).allows("data store", name)
}

// inScope reports whether the app's own name is in the scanned project and
// locations.
func (g *mqlGcpProjectDiscoveryEngineServiceEngine) inScope(kind, name string) bool {
	return newDiscoveryEngineScope(g.MqlRuntime, g.scopeProjectId).allows(kind, name)
}

// targetSiteFailureRequiredQuota returns the quota a failed indexing needs,
// or nil when the site did not fail for lack of quota.
func targetSiteFailureRequiredQuota(ts *discoveryenginepb.TargetSite) *int64 {
	qf := ts.GetFailureReason().GetQuotaFailure()
	if qf == nil {
		return nil
	}
	v := qf.GetTotalRequiredQuota()
	return &v
}

func (a *mqlGcpProjectDiscoveryEngineServiceDataStore) targetSites() ([]any, error) {
	if a.Name.Error != nil {
		return nil, a.Name.Error
	}
	name := a.Name.Data
	if !a.inScope(name) {
		return []any{}, nil
	}
	ctx := context.Background()
	opts, err := discoveryEngineClientOptions(a.MqlRuntime, discoveryEngineLocationFromName(name))
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewSiteSearchEngineClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	res := []any{}
	it := client.ListTargetSites(ctx, &discoveryenginepb.ListTargetSitesRequest{Parent: name + "/siteSearchEngine", PageSize: 1000})
	for {
		ts, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			// A data store that indexes no website has no site search engine.
			if isInapplicable(err) && classifyRefusal(err) == nil {
				break
			}
			return nil, discoveryEngineRefusal(err, "discoveryengine.targetSites.list")
		}
		var verifiedAt *time.Time
		var verificationState string
		if vi := ts.GetSiteVerificationInfo(); vi != nil {
			verificationState = enumString(vi.GetSiteVerificationState())
			verifiedAt = timestampAsTimePtr(vi.GetVerifyTime())
		}
		obj, err := CreateResource(a.MqlRuntime, "gcp.project.discoveryEngineService.targetSite", map[string]*llx.RawData{
			"name":                  llx.StringData(ts.GetName()),
			"providedUriPattern":    llx.StringData(ts.GetProvidedUriPattern()),
			"type":                  llx.StringData(enumString(ts.GetType())),
			"exactMatch":            llx.BoolData(ts.GetExactMatch()),
			"generatedUriPattern":   llx.StringData(ts.GetGeneratedUriPattern()),
			"rootDomainUri":         llx.StringData(ts.GetRootDomainUri()),
			"siteVerificationState": llx.StringData(verificationState),
			"verifiedAt":            llx.TimeDataPtr(verifiedAt),
			"indexingStatus":        llx.StringData(enumString(ts.GetIndexingStatus())),
			"failureRequiredQuota":  llx.IntDataPtr(targetSiteFailureRequiredQuota(ts)),
			"updatedAt":             llx.TimeDataPtr(timestampAsTimePtr(ts.GetUpdateTime())),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceTargetSite) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (a *mqlGcpProjectDiscoveryEngineServiceDataStore) sitemaps() ([]any, error) {
	if a.Name.Error != nil {
		return nil, a.Name.Error
	}
	name := a.Name.Data
	if !a.inScope(name) {
		return []any{}, nil
	}
	ctx := context.Background()
	opts, err := discoveryEngineClientOptions(a.MqlRuntime, discoveryEngineLocationFromName(name))
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewSiteSearchEngineClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	resp, err := client.FetchSitemaps(ctx, &discoveryenginepb.FetchSitemapsRequest{Parent: name + "/siteSearchEngine"})
	if err != nil {
		if isInapplicable(err) && classifyRefusal(err) == nil {
			return []any{}, nil
		}
		return nil, discoveryEngineRefusal(err, "discoveryengine.sitemaps.fetch")
	}
	res := []any{}
	for _, md := range resp.GetSitemapsMetadata() {
		sm := md.GetSitemap()
		if sm == nil || sm.GetName() == "" {
			continue
		}
		obj, err := CreateResource(a.MqlRuntime, "gcp.project.discoveryEngineService.sitemap", map[string]*llx.RawData{
			"name":      llx.StringData(sm.GetName()),
			"uri":       llx.StringData(sm.GetUri()),
			"createdAt": llx.TimeDataPtr(timestampAsTimePtr(sm.GetCreateTime())),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceSitemap) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (a *mqlGcpProjectDiscoveryEngineServiceDataStore) customModels() ([]any, error) {
	if a.Name.Error != nil {
		return nil, a.Name.Error
	}
	name := a.Name.Data
	if !a.inScope(name) {
		return []any{}, nil
	}
	ctx := context.Background()
	opts, err := discoveryEngineClientOptions(a.MqlRuntime, discoveryEngineLocationFromName(name))
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewSearchTuningClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	resp, err := client.ListCustomModels(ctx, &discoveryenginepb.ListCustomModelsRequest{DataStore: name})
	if err != nil {
		if isInapplicable(err) && classifyRefusal(err) == nil {
			return []any{}, nil
		}
		return nil, discoveryEngineRefusal(err, "discoveryengine.dataStores.listCustomModels")
	}
	res := []any{}
	for _, m := range resp.GetModels() {
		metrics := map[string]any{}
		for k, v := range m.GetMetrics() {
			metrics[k] = v
		}
		obj, err := CreateResource(a.MqlRuntime, "gcp.project.discoveryEngineService.customModel", map[string]*llx.RawData{
			"name":              llx.StringData(m.GetName()),
			"displayName":       llx.StringData(m.GetDisplayName()),
			"modelVersion":      llx.IntData(m.GetModelVersion()),
			"modelState":        llx.StringData(enumString(m.GetModelState())),
			"metrics":           llx.MapData(metrics, types.Float),
			"errorMessage":      llx.StringData(m.GetErrorMessage()),
			"createdAt":         llx.TimeDataPtr(timestampAsTimePtr(m.GetCreateTime())),
			"trainingStartedAt": llx.TimeDataPtr(timestampAsTimePtr(m.GetTrainingStartTime())),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceCustomModel) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// ---------------------------------------------------------------------------
// Serving configurations and controls
// ---------------------------------------------------------------------------

// discoveryEngineServingParent is an app or data store: both own serving
// configurations and controls.
type discoveryEngineServingParent interface {
	GetControls() *plugin.TValue[[]any]
	GetServingConfigs() *plugin.TValue[[]any]
}

// discoveryEngineServingConfigPosture is the typed view of a serving
// configuration.
type discoveryEngineServingConfigPosture struct {
	controlIds                   []string
	classifierEnabled            bool
	classifierModelId            string
	ignoreAdversarialQuery       bool
	ignoreJailBreakingQuery      bool
	ignoreNonSummarySeekingQuery bool
	ignoreLowRelevantContent     bool
	includeCitations             bool
	summaryModelVersion          string
}

func discoveryEngineServingConfigPostureOf(sc *discoveryenginepb.ServingConfig) discoveryEngineServingConfigPosture {
	p := discoveryEngineServingConfigPosture{}
	seen := map[string]bool{}
	for _, ids := range [][]string{
		sc.GetBoostControlIds(), sc.GetFilterControlIds(), sc.GetRedirectControlIds(),
		sc.GetSynonymsControlIds(), sc.GetOnewaySynonymsControlIds(), sc.GetDissociateControlIds(),
		sc.GetReplacementControlIds(), sc.GetIgnoreControlIds(), sc.GetPromoteControlIds(),
	} {
		for _, id := range ids {
			if id != "" && !seen[id] {
				seen[id] = true
				p.controlIds = append(p.controlIds, id)
			}
		}
	}
	cls := sc.GetAnswerGenerationSpec().GetUserDefinedClassifierSpec()
	p.classifierEnabled = cls.GetEnableUserDefinedClassifier()
	p.classifierModelId = cls.GetModelId()
	sum := sc.GetGenericConfig().GetContentSearchSpec().GetSummarySpec()
	p.ignoreAdversarialQuery = sum.GetIgnoreAdversarialQuery()
	p.ignoreJailBreakingQuery = sum.GetIgnoreJailBreakingQuery()
	p.ignoreNonSummarySeekingQuery = sum.GetIgnoreNonSummarySeekingQuery()
	p.ignoreLowRelevantContent = sum.GetIgnoreLowRelevantContent()
	p.includeCitations = sum.GetIncludeCitations()
	p.summaryModelVersion = sum.GetModelSpec().GetVersion()
	return p
}

type mqlGcpProjectDiscoveryEngineServiceServingConfigInternal struct {
	parent     discoveryEngineServingParent
	controlIds []string
}

func listDiscoveryEngineServingConfigs(runtime *plugin.Runtime, scope discoveryEngineScope, parentName string, parent discoveryEngineServingParent) ([]any, error) {
	if !scope.allows("serving config parent", parentName) {
		return []any{}, nil
	}
	ctx := context.Background()
	opts, err := discoveryEngineClientOptions(runtime, discoveryEngineLocationFromName(parentName))
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewServingConfigClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	res := []any{}
	it := client.ListServingConfigs(ctx, &discoveryenginepb.ListServingConfigsRequest{Parent: parentName, PageSize: 100})
	for {
		sc, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			if isInapplicable(err) && classifyRefusal(err) == nil {
				break
			}
			return nil, discoveryEngineRefusal(err, "discoveryengine.servingConfigs.list")
		}
		p := discoveryEngineServingConfigPostureOf(sc)
		obj, err := CreateResource(runtime, "gcp.project.discoveryEngineService.servingConfig", map[string]*llx.RawData{
			"name":                                llx.StringData(sc.GetName()),
			"displayName":                         llx.StringData(sc.GetDisplayName()),
			"solutionType":                        llx.StringData(enumString(sc.GetSolutionType())),
			"modelId":                             llx.StringData(sc.GetModelId()),
			"diversityLevel":                      llx.StringData(sc.GetDiversityLevel()),
			"rankingExpression":                   llx.StringData(sc.GetRankingExpression()),
			"userDefinedClassifierEnabled":        llx.BoolData(p.classifierEnabled),
			"userDefinedClassifierModelId":        llx.StringData(p.classifierModelId),
			"summaryIgnoreAdversarialQuery":       llx.BoolData(p.ignoreAdversarialQuery),
			"summaryIgnoreJailBreakingQuery":      llx.BoolData(p.ignoreJailBreakingQuery),
			"summaryIgnoreNonSummarySeekingQuery": llx.BoolData(p.ignoreNonSummarySeekingQuery),
			"summaryIgnoreLowRelevantContent":     llx.BoolData(p.ignoreLowRelevantContent),
			"summaryIncludeCitations":             llx.BoolData(p.includeCitations),
			"summaryModelVersion":                 llx.StringData(p.summaryModelVersion),
			"createdAt":                           llx.TimeDataPtr(timestampAsTimePtr(sc.GetCreateTime())),
			"updatedAt":                           llx.TimeDataPtr(timestampAsTimePtr(sc.GetUpdateTime())),
		})
		if err != nil {
			return nil, err
		}
		mqlSc := obj.(*mqlGcpProjectDiscoveryEngineServiceServingConfig)
		mqlSc.parent = parent
		mqlSc.controlIds = p.controlIds
		res = append(res, mqlSc)
	}
	return res, nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceServingConfig) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

// filterByLastNameSegment returns the resources of list whose name ends in
// one of ids. name reads a resource's full name.
func filterByLastNameSegment(list []any, ids []string, name func(any) string) []any {
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	res := []any{}
	for _, item := range list {
		if want[lastNameSegment(name(item))] {
			res = append(res, item)
		}
	}
	return res
}

func (g *mqlGcpProjectDiscoveryEngineServiceServingConfig) controls() ([]any, error) {
	if g.parent == nil || len(g.controlIds) == 0 {
		return []any{}, nil
	}
	controls := g.parent.GetControls()
	if controls.Error != nil {
		return nil, controls.Error
	}
	return filterByLastNameSegment(controls.Data, g.controlIds, func(c any) string {
		return c.(*mqlGcpProjectDiscoveryEngineServiceControl).Name.Data
	}), nil
}

// discoveryEngineControlPosture is the typed view of a control's action and
// conditions.
type discoveryEngineControlPosture struct {
	actionType       string
	filter           string
	boost            *float64
	dataStore        string
	redirectUri      string
	synonyms         []string
	promotedUri      string
	promotionEnabled bool
	queryTerms       []string
	queryRegexes     []string
}

func discoveryEngineControlPostureOf(c *discoveryenginepb.Control) discoveryEngineControlPosture {
	p := discoveryEngineControlPosture{synonyms: []string{}, queryTerms: []string{}, queryRegexes: []string{}}
	switch {
	case c.GetBoostAction() != nil:
		a := c.GetBoostAction()
		p.actionType = "BOOST"
		p.filter = a.GetFilter()
		p.dataStore = a.GetDataStore()
		if _, ok := a.GetBoostSpec().(*discoveryenginepb.Control_BoostAction_FixedBoost); ok {
			v := float64(a.GetFixedBoost())
			p.boost = &v
		} else if a.GetBoostSpec() == nil {
			// The deprecated boost field carries the strength when no spec is set.
			v := float64(a.GetBoost())
			p.boost = &v
		}
	case c.GetFilterAction() != nil:
		p.actionType = "FILTER"
		p.filter = c.GetFilterAction().GetFilter()
		p.dataStore = c.GetFilterAction().GetDataStore()
	case c.GetRedirectAction() != nil:
		p.actionType = "REDIRECT"
		p.redirectUri = c.GetRedirectAction().GetRedirectUri()
	case c.GetSynonymsAction() != nil:
		p.actionType = "SYNONYMS"
		p.synonyms = nonNilStrings(c.GetSynonymsAction().GetSynonyms())
	case c.GetPromoteAction() != nil:
		a := c.GetPromoteAction()
		p.actionType = "PROMOTE"
		p.dataStore = a.GetDataStore()
		p.promotedUri = a.GetSearchLinkPromotion().GetUri()
		p.promotionEnabled = a.GetSearchLinkPromotion().GetEnabled()
	}
	for _, cond := range c.GetConditions() {
		for _, qt := range cond.GetQueryTerms() {
			if qt.GetValue() != "" {
				p.queryTerms = append(p.queryTerms, qt.GetValue())
			}
		}
		if cond.GetQueryRegex() != "" {
			p.queryRegexes = append(p.queryRegexes, cond.GetQueryRegex())
		}
	}
	return p
}

type mqlGcpProjectDiscoveryEngineServiceControlInternal struct {
	// scanned project; every name read from API data is checked against it
	scopeProjectId   string
	parent           discoveryEngineServingParent
	servingConfigIds []string
	cacheDataStore   string
}

func listDiscoveryEngineControls(runtime *plugin.Runtime, scope discoveryEngineScope, parentName string, parent discoveryEngineServingParent) ([]any, error) {
	if !scope.allows("control parent", parentName) {
		return []any{}, nil
	}
	ctx := context.Background()
	opts, err := discoveryEngineClientOptions(runtime, discoveryEngineLocationFromName(parentName))
	if err != nil {
		return nil, err
	}
	client, err := discoveryengine.NewControlClient(ctx, opts...)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	res := []any{}
	it := client.ListControls(ctx, &discoveryenginepb.ListControlsRequest{Parent: parentName, PageSize: 1000})
	for {
		c, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			if isInapplicable(err) && classifyRefusal(err) == nil {
				break
			}
			return nil, discoveryEngineRefusal(err, "discoveryengine.controls.list")
		}
		p := discoveryEngineControlPostureOf(c)
		useCases := []any{}
		for _, uc := range c.GetUseCases() {
			if s := enumString(uc); s != "" {
				useCases = append(useCases, s)
			}
		}
		obj, err := CreateResource(runtime, "gcp.project.discoveryEngineService.control", map[string]*llx.RawData{
			"name":                  llx.StringData(c.GetName()),
			"displayName":           llx.StringData(c.GetDisplayName()),
			"solutionType":          llx.StringData(enumString(c.GetSolutionType())),
			"useCases":              llx.ArrayData(useCases, types.String),
			"actionType":            llx.StringData(p.actionType),
			"filter":                llx.StringData(p.filter),
			"boost":                 llx.FloatDataPtr(p.boost),
			"redirectUri":           llx.StringData(p.redirectUri),
			"synonyms":              llx.ArrayData(convert.SliceAnyToInterface(p.synonyms), types.String),
			"promotedUri":           llx.StringData(p.promotedUri),
			"promotionEnabled":      llx.BoolData(p.promotionEnabled),
			"conditionQueryTerms":   llx.ArrayData(convert.SliceAnyToInterface(p.queryTerms), types.String),
			"conditionQueryRegexes": llx.ArrayData(convert.SliceAnyToInterface(p.queryRegexes), types.String),
		})
		if err != nil {
			return nil, err
		}
		mqlC := obj.(*mqlGcpProjectDiscoveryEngineServiceControl)
		mqlC.parent = parent
		mqlC.servingConfigIds = c.GetAssociatedServingConfigIds()
		mqlC.cacheDataStore = p.dataStore
		mqlC.scopeProjectId = scope.projectId
		res = append(res, mqlC)
	}
	return res, nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceControl) id() (string, error) {
	return g.Name.Data, g.Name.Error
}

func (g *mqlGcpProjectDiscoveryEngineServiceControl) servingConfigs() ([]any, error) {
	if g.parent == nil || len(g.servingConfigIds) == 0 {
		return []any{}, nil
	}
	configs := g.parent.GetServingConfigs()
	if configs.Error != nil {
		return nil, configs.Error
	}
	return filterByLastNameSegment(configs.Data, g.servingConfigIds, func(c any) string {
		return c.(*mqlGcpProjectDiscoveryEngineServiceServingConfig).Name.Data
	}), nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceControl) dataStore() (*mqlGcpProjectDiscoveryEngineServiceDataStore, error) {
	if g.cacheDataStore == "" {
		g.DataStore.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	ds, err := discoveryEngineDataStoreByName(g.MqlRuntime, newDiscoveryEngineScope(g.MqlRuntime, g.scopeProjectId), g.cacheDataStore)
	if err != nil {
		return nil, err
	}
	if ds == nil {
		g.DataStore.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return ds, nil
}

func (g *mqlGcpProjectDiscoveryEngineServiceEngine) servingConfigs() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	return listDiscoveryEngineServingConfigs(g.MqlRuntime, newDiscoveryEngineScope(g.MqlRuntime, g.scopeProjectId), g.Name.Data, g)
}

func (g *mqlGcpProjectDiscoveryEngineServiceEngine) controls() ([]any, error) {
	if g.Name.Error != nil {
		return nil, g.Name.Error
	}
	return listDiscoveryEngineControls(g.MqlRuntime, newDiscoveryEngineScope(g.MqlRuntime, g.scopeProjectId), g.Name.Data, g)
}

func (a *mqlGcpProjectDiscoveryEngineServiceDataStore) servingConfigs() ([]any, error) {
	if a.Name.Error != nil {
		return nil, a.Name.Error
	}
	return listDiscoveryEngineServingConfigs(a.MqlRuntime, newDiscoveryEngineScope(a.MqlRuntime, a.scopeProjectId), a.Name.Data, a)
}

func (a *mqlGcpProjectDiscoveryEngineServiceDataStore) controls() ([]any, error) {
	if a.Name.Error != nil {
		return nil, a.Name.Error
	}
	return listDiscoveryEngineControls(a.MqlRuntime, newDiscoveryEngineScope(a.MqlRuntime, a.scopeProjectId), a.Name.Data, a)
}
