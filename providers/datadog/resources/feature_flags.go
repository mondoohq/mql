// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/datadog/connection"
	"go.mondoo.com/mql/types"
)

const featureFlagEnvironmentPageSize = int64(100)

// featureFlagEnvironmentLister is the part of FeatureFlagsApi the walk needs.
type featureFlagEnvironmentLister interface {
	ListFeatureFlagsEnvironments(ctx context.Context, o ...datadogV2.ListFeatureFlagsEnvironmentsOptionalParameters) (datadogV2.ListEnvironmentsResponse, *http.Response, error)
}

// listFeatureFlagEnvironments walks the environments by offset. The page
// number walkPagedList hands out is turned into an offset here.
func listFeatureFlagEnvironments(ctx context.Context, api featureFlagEnvironmentLister) ([]datadogV2.Environment, *http.Response, error) {
	return walkPagedList("feature flag environments", featureFlagEnvironmentPageSize,
		func(e datadogV2.Environment) string { return featureFlagEnvironmentId(e) },
		func(page int64) ([]datadogV2.Environment, int64, *http.Response, error) {
			resp, httpResp, err := api.ListFeatureFlagsEnvironments(ctx,
				*datadogV2.NewListFeatureFlagsEnvironmentsOptionalParameters().
					WithLimit(featureFlagEnvironmentPageSize).
					WithOffset(page * featureFlagEnvironmentPageSize))
			if err != nil {
				return nil, 0, httpResp, err
			}
			var total int64
			if meta, ok := resp.GetMetaOk(); ok && meta != nil && meta.Page != nil {
				total = meta.Page.GetTotalFilteredCount()
				if total == 0 {
					total = meta.Page.GetTotalCount()
				}
			}
			return resp.Data, total, httpResp, nil
		})
}

func featureFlagEnvironmentId(e datadogV2.Environment) string {
	if e.Id == [16]byte{} {
		return ""
	}
	return e.Id.String()
}

func featureFlagEnvironmentArgs(e datadogV2.Environment) map[string]*llx.RawData {
	attrs := e.Attributes
	var state, oidcProvider *string
	if attrs.SubjectAuthorizationState != nil {
		v := string(*attrs.SubjectAuthorizationState)
		state = &v
	}
	if id := attrs.SubjectAuthorizationOidcProviderId.Get(); id != nil {
		v := id.String()
		oidcProvider = &v
	}
	return map[string]*llx.RawData{
		"id":                                 llx.StringData(featureFlagEnvironmentId(e)),
		"name":                               llx.StringData(attrs.Name),
		"isProduction":                       llx.BoolDataPtr(attrs.IsProduction),
		"requireFeatureFlagApproval":         llx.BoolDataPtr(attrs.RequireFeatureFlagApproval),
		"observeFullEvaluationData":          llx.BoolDataPtr(attrs.ObserveFullEvaluationData),
		"queries":                            llx.ArrayData(toAnyStrings(attrs.Queries), types.String),
		"subjectAuthorizationState":          llx.StringDataPtr(state),
		"subjectAuthorizationOidcProviderId": llx.StringDataPtr(oidcProvider),
		"createdAt":                          llx.TimeDataPtr(attrs.CreatedAt),
		"updatedAt":                          llx.TimeDataPtr(attrs.UpdatedAt),
		"terraformManaged":                   llx.BoolDataPtr(attrs.TerraformManaged),
	}
}

func (r *mqlDatadog) featureFlagEnvironments() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewFeatureFlagsApi(conn.ApiClient())

	envs, httpResp, err := listFeatureFlagEnvironments(conn.AuthCtx(), api)
	if err != nil {
		if isForbidden(httpResp) {
			return nil, llx.Forbidden(err)
		}
		return nil, err
	}

	all := make([]any, 0, len(envs))
	for _, e := range envs {
		res, err := CreateResource(r.MqlRuntime, "datadog.featureFlagEnvironment", featureFlagEnvironmentArgs(e))
		if err != nil {
			return nil, err
		}
		all = append(all, res)
	}
	return all, nil
}

func (r *mqlDatadogFeatureFlagEnvironment) id() (string, error) {
	return "datadog.featureFlagEnvironment/" + r.Id.Data, nil
}
