// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV1"
	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/datadog/connection"
	"go.mondoo.com/mql/types"
)

// --- Sensitive Data Scanner Groups ---

func (r *mqlDatadog) sensitiveDataScannerGroups() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewSensitiveDataScannerApi(conn.ApiClient())

	resp, httpResp, err := api.ListScanningGroups(conn.AuthCtx())
	if err != nil {
		if isForbidden(httpResp) {
			log.Warn().Msg("datadog> sensitive data scanner not available (403 Forbidden). Your Datadog plan may not include this feature")
			return nil, nil
		}
		return nil, err
	}

	// Groups and their rules are both in the Included array.
	var groups []datadogV2.SensitiveDataScannerGroupIncludedItem
	var rules []sdsRule
	for _, item := range resp.GetIncluded() {
		if item.SensitiveDataScannerGroupIncludedItem != nil {
			groups = append(groups, *item.SensitiveDataScannerGroupIncludedItem)
		}
		if item.SensitiveDataScannerRuleIncludedItem != nil {
			rules = append(rules, sdsRuleFromIncluded(*item.SensitiveDataScannerRuleIncludedItem))
		}
	}
	groupRuleIds := make(map[string][]string, len(groups))
	for _, g := range groups {
		groupRuleIds[g.GetId()] = sdsClassicGroupRuleIds(g)
	}
	byGroup := sdsRulesByGroup(groupRuleIds, rules)

	var all []any
	for _, group := range groups {
		res, err := CreateResource(r.MqlRuntime, "datadog.sensitiveDataScannerGroup", sdsClassicGroupArgs(group))
		if err != nil {
			return nil, err
		}
		res.(*mqlDatadogSensitiveDataScannerGroup).cacheRules = byGroup[group.GetId()]
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogSensitiveDataScannerGroup) id() (string, error) {
	return "datadog.sensitiveDataScannerGroup/" + r.Id.Data, nil
}

// --- Security Monitoring Filters ---

func (r *mqlDatadog) securityFilters() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewSecurityMonitoringApi(conn.ApiClient())

	resp, httpResp, err := api.ListSecurityFilters(conn.AuthCtx())
	if err != nil {
		if isForbidden(httpResp) {
			log.Warn().Msg("datadog> security filters not available (403 Forbidden). Your Datadog plan may not include Cloud SIEM")
			return nil, nil
		}
		return nil, err
	}

	var all []any
	for _, f := range resp.GetData() {
		attrs := f.GetAttributes()
		res, err := CreateResource(r.MqlRuntime, "datadog.securityFilter", map[string]*llx.RawData{
			"id":               llx.StringData(f.GetId()),
			"name":             llx.StringData(attrs.GetName()),
			"query":            llx.StringData(attrs.GetQuery()),
			"isEnabled":        llx.BoolData(attrs.GetIsEnabled()),
			"filteredDataType": llx.StringData(string(attrs.GetFilteredDataType())),
			"version":          llx.IntData(int64(attrs.GetVersion())),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogSecurityFilter) id() (string, error) {
	return "datadog.securityFilter/" + r.Id.Data, nil
}

// --- Security Monitoring Suppressions ---

func (r *mqlDatadog) securitySuppressions() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewSecurityMonitoringApi(conn.ApiClient())

	resp, httpResp, err := api.ListSecurityMonitoringSuppressions(conn.AuthCtx())
	if err != nil {
		if isForbidden(httpResp) {
			log.Warn().Msg("datadog> security suppressions not available (403 Forbidden). Your Datadog plan may not include Cloud SIEM")
			return nil, nil
		}
		return nil, err
	}

	var all []any
	for _, s := range resp.GetData() {
		attrs := s.GetAttributes()

		// expiration_date is a Unix millisecond timestamp.
		var expirationDate *time.Time
		if v, ok := attrs.GetExpirationDateOk(); ok && v != nil {
			expirationDate = epochMillisToTimePtr(*v)
		}

		res, err := CreateResource(r.MqlRuntime, "datadog.securitySuppression", map[string]*llx.RawData{
			"id":                 llx.StringData(s.GetId()),
			"name":               llx.StringData(attrs.GetName()),
			"description":        llx.StringData(attrs.GetDescription()),
			"enabled":            llx.BoolData(attrs.GetEnabled()),
			"ruleQuery":          llx.StringData(attrs.GetRuleQuery()),
			"suppressionQuery":   llx.StringData(attrs.GetSuppressionQuery()),
			"dataExclusionQuery": llx.StringData(attrs.GetDataExclusionQuery()),
			"expirationDate":     llx.TimeDataPtr(expirationDate),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogSecuritySuppression) id() (string, error) {
	return "datadog.securitySuppression/" + r.Id.Data, nil
}

// --- Service Accounts ---

func (r *mqlDatadog) serviceAccounts() ([]any, error) {
	usersList, err := r.fetchUsers()
	if err != nil {
		return nil, err
	}

	var all []any
	for _, u := range usersList {
		attrs := u.GetAttributes()
		if !attrs.GetServiceAccount() {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "datadog.serviceAccount", map[string]*llx.RawData{
			"id":        llx.StringData(u.GetId()),
			"email":     llx.StringData(attrs.GetEmail()),
			"name":      llx.StringData(attrs.GetName()),
			"handle":    llx.StringData(attrs.GetHandle()),
			"status":    llx.StringData(attrs.GetStatus()),
			"disabled":  llx.BoolData(attrs.GetDisabled()),
			"createdAt": llx.TimeDataPtr(timePtr(attrs.GetCreatedAt())),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogServiceAccount) id() (string, error) {
	return "datadog.serviceAccount/" + r.Id.Data, nil
}

// --- Logs Archives ---

func (r *mqlDatadog) logsArchives() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewLogsArchivesApi(conn.ApiClient())

	resp, httpResp, err := api.ListLogsArchives(conn.AuthCtx())
	if err != nil {
		if isForbidden(httpResp) {
			log.Warn().Msg("datadog> logs archives not available (403 Forbidden)")
			return nil, nil
		}
		return nil, err
	}

	var all []any
	for _, a := range resp.GetData() {
		attrs := a.GetAttributes()

		query := ""
		if q, ok := attrs.GetQueryOk(); ok {
			query = *q
		}

		state := ""
		if s, ok := attrs.GetStateOk(); ok {
			state = string(*s)
		}

		includeTags := false
		if v, ok := attrs.GetIncludeTagsOk(); ok {
			includeTags = *v
		}

		rehydrationMaxScan := int64(0)
		if v, ok := attrs.GetRehydrationMaxScanSizeInGbOk(); ok && v != nil {
			rehydrationMaxScan = *v
		}

		rehydrationTags := make([]any, 0)
		for _, t := range attrs.GetRehydrationTags() {
			rehydrationTags = append(rehydrationTags, t)
		}

		destType, dest := logsArchiveDestination(attrs.GetDestination())

		res, err := CreateResource(r.MqlRuntime, "datadog.logsArchive", map[string]*llx.RawData{
			"id":                         llx.StringData(a.GetId()),
			"name":                       llx.StringData(attrs.GetName()),
			"query":                      llx.StringData(query),
			"state":                      llx.StringData(state),
			"includeTags":                llx.BoolData(includeTags),
			"rehydrationMaxScanSizeInGb": llx.IntData(rehydrationMaxScan),
			"rehydrationTags":            llx.ArrayData(rehydrationTags, types.String),
			"destinationType":            llx.StringData(destType),
			"destination":                llx.DictData(dest),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

// logsArchiveDestination reads the destination type and its settings. An
// S3 destination carries its server-side encryption override under
// `encryption`, with `type` (NO_OVERRIDE, SSE_S3, SSE_KMS) and, for SSE_KMS,
// the KMS `key` ARN.
func logsArchiveDestination(v datadogV2.LogsArchiveDestination) (string, map[string]any) {
	dest := map[string]any{}
	switch {
	case v.LogsArchiveDestinationS3 != nil:
		s3 := v.LogsArchiveDestinationS3
		dest["bucket"] = s3.GetBucket()
		dest["path"] = s3.GetPath()
		if enc, ok := s3.GetEncryptionOk(); ok && enc != nil {
			e := map[string]any{"type": string(enc.GetType())}
			if key, ok := enc.GetKeyOk(); ok {
				e["key"] = *key
			}
			dest["encryption"] = e
		}
		return "s3", dest
	case v.LogsArchiveDestinationGCS != nil:
		gcs := v.LogsArchiveDestinationGCS
		dest["bucket"] = gcs.GetBucket()
		dest["path"] = gcs.GetPath()
		return "gcs", dest
	case v.LogsArchiveDestinationAzure != nil:
		az := v.LogsArchiveDestinationAzure
		dest["container"] = az.GetContainer()
		dest["storageAccount"] = az.GetStorageAccount()
		dest["path"] = az.GetPath()
		return "azure", dest
	}
	return "", dest
}

func (r *mqlDatadogLogsArchive) id() (string, error) {
	return "datadog.logsArchive/" + r.Id.Data, nil
}

// --- RUM Applications ---

func (r *mqlDatadog) rumApplications() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewRUMApi(conn.ApiClient())

	resp, httpResp, err := api.GetRUMApplications(conn.AuthCtx())
	if err != nil {
		if isForbidden(httpResp) {
			log.Warn().Msg("datadog> RUM applications not available (403 Forbidden)")
			return nil, nil
		}
		return nil, err
	}

	var all []any
	for _, app := range resp.GetData() {
		res, err := CreateResource(r.MqlRuntime, "datadog.rumApplication", rumApplicationArgs(app))
		if err != nil {
			return nil, err
		}
		res.(*mqlDatadogRumApplication).cacheDisabledByHandle = app.Attributes.GetDisabledByHandle()
		all = append(all, res)
	}
	return all, nil
}

type mqlDatadogRumApplicationInternal struct {
	cacheDisabledByHandle string

	geoIPFetched atomic.Bool
	geoIPLock    sync.Mutex
	geoIP        *datadogV2.RUMGeoIPProcessingAttributes
}

// rumGeoIPProcessingFetcher is the part of RUMApi the GeoIP lookup needs.
type rumGeoIPProcessingFetcher interface {
	GetRUMGeoIPProcessing(ctx context.Context, appId uuid.UUID) (datadogV2.RUMGeoIPProcessingResponse, *http.Response, error)
}

// fetchRUMGeoIPProcessing reads the GeoIP processing settings of one
// application. An application with no settings reads nil, which leaves both
// fields null.
func fetchRUMGeoIPProcessing(ctx context.Context, api rumGeoIPProcessingFetcher, appId string) (*datadogV2.RUMGeoIPProcessingAttributes, error) {
	id, err := uuid.Parse(appId)
	if err != nil {
		return nil, fmt.Errorf("datadog> RUM application id %q is not a UUID: %w", appId, err)
	}
	resp, httpResp, err := api.GetRUMGeoIPProcessing(ctx, id)
	if err != nil {
		switch {
		case isForbidden(httpResp):
			return nil, llx.Forbidden(err)
		case isNotFound(httpResp):
			return nil, nil
		}
		return nil, err
	}
	data, ok := resp.GetDataOk()
	if !ok || data == nil {
		return nil, nil
	}
	attrs, ok := data.GetAttributesOk()
	if !ok || attrs == nil {
		return nil, nil
	}
	return attrs, nil
}

func (r *mqlDatadogRumApplication) fetchGeoIP() (*datadogV2.RUMGeoIPProcessingAttributes, error) {
	if r.geoIPFetched.Load() {
		return r.geoIP, nil
	}
	r.geoIPLock.Lock()
	defer r.geoIPLock.Unlock()
	if r.geoIPFetched.Load() {
		return r.geoIP, nil
	}
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	attrs, err := fetchRUMGeoIPProcessing(conn.AuthCtx(), datadogV2.NewRUMApi(conn.ApiClient()), r.Id.Data)
	if err != nil {
		return nil, err
	}
	r.geoIP = attrs
	r.geoIPFetched.Store(true)
	return attrs, nil
}

func (r *mqlDatadogRumApplication) ipRemovalEnabled() (bool, error) {
	attrs, err := r.fetchGeoIP()
	if err != nil {
		return false, err
	}
	if attrs == nil {
		r.IpRemovalEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return attrs.RemoveIp, nil
}

func (r *mqlDatadogRumApplication) geoRemovalEnabled() (bool, error) {
	attrs, err := r.fetchGeoIP()
	if err != nil {
		return false, err
	}
	if attrs == nil {
		r.GeoRemovalEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return attrs.RemoveGeo, nil
}

func rumApplicationArgs(app datadogV2.RUMApplicationList) map[string]*llx.RawData {
	attrs := app.GetAttributes()
	var disabledAt *time.Time
	if attrs.DisabledAt != nil {
		disabledAt = epochMillisToTimePtr(*attrs.DisabledAt)
	}
	return map[string]*llx.RawData{
		"id":   llx.StringData(app.GetId().String()),
		"name": llx.StringData(attrs.GetName()),
		"type": llx.StringData(attrs.GetType()),
		// clientToken is not available on the list API response (only the create response)
		"clientToken": llx.StringData(""),
		// created_at, updated_at and disabled_at are Unix millisecond timestamps.
		"createdAt":                           llx.TimeDataPtr(epochMillisToTimePtr(attrs.GetCreatedAt())),
		"updatedAt":                           llx.TimeDataPtr(epochMillisToTimePtr(attrs.GetUpdatedAt())),
		"orgId":                               llx.StringData(strconv.FormatInt(int64(attrs.GetOrgId()), 10)),
		"isActive":                            llx.BoolData(attrs.GetIsActive()),
		"disabledAt":                          llx.TimeDataPtr(disabledAt),
		"tags":                                llx.ArrayData(toAnyStrings(attrs.Tags), types.String),
		"externalFeeds":                       llx.ArrayData(toAnyStrings(attrs.ExternalFeeds), types.String),
		"remoteConfigId":                      llx.StringDataPtr(attrs.RemoteConfigId),
		"shortName":                           llx.StringDataPtr(attrs.ShortName),
		"apiKeyId":                            llx.IntDataPtr(attrs.ApiKeyId),
		"apmFlatSamplingReplayEnabled":        llx.BoolDataPtr(attrs.ApmRumFlatSamplingReplayEnabled),
		"apmFlatSamplingReplaySampleRate":     llx.FloatDataPtr(attrs.ApmRumFlatSamplingReplaySampleRate),
		"productAnalyticsReplaySampleRate":    llx.IntDataPtr(attrs.ProductAnalyticsReplaySampleRate),
		"errorTrackingExclusionFilterEnabled": llx.BoolDataPtr(attrs.ErrorTrackingExclusionFilterEnabled),
	}
}

func (r *mqlDatadogRumApplication) disabledBy() (*mqlDatadogUser, error) {
	return resolveUserRef(r.MqlRuntime, r.cacheDisabledByHandle, &r.DisabledBy)
}

func (r *mqlDatadogRumApplication) id() (string, error) {
	return "datadog.rumApplication/" + r.Id.Data, nil
}

// --- RUM archive configurations ---

const rumArchiveConfigPageSize = int64(100)

// rumArchiveConfigLister is the part of RUMManagedArchivesApi the walk needs.
type rumArchiveConfigLister interface {
	ListRUMArchiveConfigs(ctx context.Context, o ...datadogV2.ListRUMArchiveConfigsOptionalParameters) (datadogV2.RUMArchiveConfigListResponse, *http.Response, error)
}

func listRUMArchiveConfigs(ctx context.Context, api rumArchiveConfigLister) ([]datadogV2.RUMArchiveConfig, *http.Response, error) {
	return walkPagedList("RUM archive configs", rumArchiveConfigPageSize,
		func(c datadogV2.RUMArchiveConfig) string { return c.Id.String() },
		func(page int64) ([]datadogV2.RUMArchiveConfig, int64, *http.Response, error) {
			resp, httpResp, err := api.ListRUMArchiveConfigs(ctx,
				*datadogV2.NewListRUMArchiveConfigsOptionalParameters().
					WithPageNumber(int32(page)).
					WithPageSize(int32(rumArchiveConfigPageSize)))
			if err != nil {
				return nil, 0, httpResp, err
			}
			return resp.Data, resp.Meta.Page.TotalFilteredCount, httpResp, nil
		})
}

func rumArchiveConfigArgs(c datadogV2.RUMArchiveConfig) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"id":            llx.StringData(c.Id.String()),
		"enabled":       llx.BoolData(c.Attributes.Enabled),
		"retentionDays": llx.IntDataPtr(c.Attributes.RetentionDays),
		"updatedAt":     llx.TimeDataPtr(c.Attributes.UpdatedAt),
	}
}

func (r *mqlDatadog) rumArchiveConfigs() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewRUMManagedArchivesApi(conn.ApiClient())

	items, httpResp, err := listRUMArchiveConfigs(conn.AuthCtx(), api)
	if err != nil {
		// This is the one endpoint the provider calls whose API spec lists only
		// the key pair, not an access token. A refusal in token mode says so,
		// instead of reading as a missing scope.
		if conn.UsesAccessToken() && isRefused(httpResp) {
			return nil, llx.Forbidden(fmt.Errorf("the RUM archive configuration API does not list access tokens among its authentication methods, use an API key and application key to read it: %w", err))
		}
		if isForbidden(httpResp) {
			return nil, llx.Forbidden(err)
		}
		return nil, err
	}

	all := make([]any, 0, len(items))
	for _, c := range items {
		res, err := CreateResource(r.MqlRuntime, "datadog.rumArchiveConfig", rumArchiveConfigArgs(c))
		if err != nil {
			return nil, err
		}
		res.(*mqlDatadogRumArchiveConfig).cacheUpdatedBy = c.Attributes.GetUpdatedBy()
		all = append(all, res)
	}
	return all, nil
}

type mqlDatadogRumArchiveConfigInternal struct {
	cacheUpdatedBy string
}

func (r *mqlDatadogRumArchiveConfig) id() (string, error) {
	return "datadog.rumArchiveConfig/" + r.Id.Data, nil
}

func (r *mqlDatadogRumArchiveConfig) updatedBy() (*mqlDatadogUser, error) {
	return resolveUserRef(r.MqlRuntime, r.cacheUpdatedBy, &r.UpdatedBy)
}

// --- Synthetics Global Variables ---

func (r *mqlDatadog) syntheticsGlobalVariables() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV1.NewSyntheticsApi(conn.ApiClient())

	resp, httpResp, err := api.ListGlobalVariables(conn.AuthCtx())
	if err != nil {
		if isForbidden(httpResp) {
			log.Warn().Msg("datadog> synthetics global variables not available (403 Forbidden)")
			return nil, nil
		}
		return nil, err
	}

	var all []any
	for _, v := range resp.GetVariables() {
		tags := toAnyStrings(v.GetTags())

		parseTestId := ""
		if pt, ok := v.GetParseTestPublicIdOk(); ok && pt != nil {
			parseTestId = *pt
		}

		res, err := CreateResource(r.MqlRuntime, "datadog.syntheticsGlobalVariable", map[string]*llx.RawData{
			"id":                llx.StringData(v.GetId()),
			"name":              llx.StringData(v.GetName()),
			"description":       llx.StringData(v.GetDescription()),
			"tags":              llx.ArrayData(tags, types.String),
			"isTotp":            llx.BoolData(v.GetIsTotp()),
			"isFido":            llx.BoolData(v.GetIsFido()),
			"parseTestPublicId": llx.StringData(parseTestId),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogSyntheticsGlobalVariable) id() (string, error) {
	return "datadog.syntheticsGlobalVariable/" + r.Id.Data, nil
}

// --- Synthetics Private Locations ---

func (r *mqlDatadog) syntheticsPrivateLocations() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV1.NewSyntheticsApi(conn.ApiClient())

	resp, httpResp, err := api.ListLocations(conn.AuthCtx())
	if err != nil {
		if isForbidden(httpResp) {
			log.Warn().Msg("datadog> synthetics private locations not available (403 Forbidden)")
			return nil, nil
		}
		return nil, err
	}

	var all []any
	for _, loc := range resp.GetLocations() {
		id := loc.GetId()
		// Private locations have IDs starting with "pl:"
		if !strings.HasPrefix(id, "pl:") {
			continue
		}

		res, err := CreateResource(r.MqlRuntime, "datadog.syntheticsPrivateLocation", map[string]*llx.RawData{
			"id":   llx.StringData(id),
			"name": llx.StringData(loc.GetName()),
		})
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogSyntheticsPrivateLocation) id() (string, error) {
	return "datadog.syntheticsPrivateLocation/" + r.Id.Data, nil
}

type mqlDatadogSyntheticsPrivateLocationInternal struct {
	fetched        atomic.Bool
	cachedDesc     string
	cachedTags     []string
	cachedMetadata map[string]any
	lock           sync.Mutex
}

func (r *mqlDatadogSyntheticsPrivateLocation) fetchDetails() error {
	if r.fetched.Load() {
		return nil
	}
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.fetched.Load() {
		return nil
	}

	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV1.NewSyntheticsApi(conn.ApiClient())

	loc, _, err := api.GetPrivateLocation(conn.AuthCtx(), r.Id.Data)
	if err != nil {
		return err
	}

	r.cachedDesc = loc.GetDescription()
	r.cachedTags = loc.GetTags()
	r.cachedMetadata = map[string]any{}
	if m, ok := loc.GetMetadataOk(); ok && m != nil {
		// Extract available metadata fields
		if v, ok := m.GetRestrictedRolesOk(); ok {
			r.cachedMetadata["restrictedRoles"] = v
		}
	}
	r.fetched.Store(true)
	return nil
}

func (r *mqlDatadogSyntheticsPrivateLocation) description() (string, error) {
	if err := r.fetchDetails(); err != nil {
		return "", err
	}
	return r.cachedDesc, nil
}

func (r *mqlDatadogSyntheticsPrivateLocation) tags() ([]any, error) {
	if err := r.fetchDetails(); err != nil {
		return nil, err
	}
	return toAnyStrings(r.cachedTags), nil
}

func (r *mqlDatadogSyntheticsPrivateLocation) metadata() (map[string]any, error) {
	if err := r.fetchDetails(); err != nil {
		return nil, err
	}
	return r.cachedMetadata, nil
}
