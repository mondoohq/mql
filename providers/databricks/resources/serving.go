// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/databricks/databricks-sdk-go/service/serving"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
)

// mqlDatabricksServingEndpointInternal caches the source endpoint so the served
// entities can be built without re-listing, and memoizes the endpoint detail
// lookup that backs routeOptimized and the AI Gateway configuration (both are
// omitted from the list response).
type mqlDatabricksServingEndpointInternal struct {
	endpoint      serving.ServingEndpoint
	detailFetched atomic.Bool
	detail        *serving.ServingEndpointDetailed
	detailLock    sync.Mutex
}

func (r *mqlDatabricks) servingEndpoints() ([]any, error) {
	ws, err := workspaceClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	endpoints, err := ws.ServingEndpoints.ListAll(context.Background())
	if err != nil {
		return nil, err
	}

	out := []any{}
	for i := range endpoints {
		ep := endpoints[i]
		state := ""
		configUpdate := ""
		if ep.State != nil {
			state = string(ep.State.Ready)
			configUpdate = string(ep.State.ConfigUpdate)
		}

		tags, err := convert.JsonToDictSlice(ep.Tags)
		if err != nil {
			return nil, err
		}

		res, err := CreateResource(r.MqlRuntime, "databricks.servingEndpoint", map[string]*llx.RawData{
			"__id":           llx.StringData("databricks.servingEndpoint/" + ep.Name),
			"name":           llx.StringData(ep.Name),
			"id":             llx.StringData(ep.Id),
			"state":          llx.StringData(state),
			"configUpdate":   llx.StringData(configUpdate),
			"creator":        llx.StringData(ep.Creator),
			"task":           llx.StringData(ep.Task),
			"budgetPolicyId": llx.StringData(ep.BudgetPolicyId),
			"description":    llx.StringData(ep.Description),
			"createdAt":      llx.TimeDataPtr(epochMsTime(ep.CreationTimestamp)),
			"updatedAt":      llx.TimeDataPtr(epochMsTime(ep.LastUpdatedTimestamp)),
			"tags":           llx.ArrayData(tags, types.Dict),
		})
		if err != nil {
			return nil, err
		}
		mqlEp := res.(*mqlDatabricksServingEndpoint)
		mqlEp.endpoint = ep
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDatabricksServingEndpoint) createdByUser() (*mqlDatabricksUser, error) {
	return userField(r.MqlRuntime, r.Creator.Data, &r.CreatedByUser)
}

func (r *mqlDatabricksServingEndpoint) createdByServicePrincipal() (*mqlDatabricksServicePrincipal, error) {
	return servicePrincipalField(r.MqlRuntime, r.Creator.Data, &r.CreatedByServicePrincipal)
}

// servedEntities maps each entity in the endpoint's active config to a resource,
// flattening the external-model and foundation-model identity while never
// exposing any provider credential.
func (r *mqlDatabricksServingEndpoint) servedEntities() ([]any, error) {
	out := []any{}
	cfg := r.endpoint.Config
	if cfg == nil {
		return out, nil
	}

	for i := range cfg.ServedEntities {
		e := cfg.ServedEntities[i]

		foundationModelName := ""
		if e.FoundationModel != nil {
			foundationModelName = e.FoundationModel.Name
		}

		externalModelProvider := ""
		externalModelName := ""
		externalModelTask := ""
		if e.ExternalModel != nil {
			externalModelProvider = string(e.ExternalModel.Provider)
			externalModelName = e.ExternalModel.Name
			externalModelTask = e.ExternalModel.Task
		}

		res, err := CreateResource(r.MqlRuntime, "databricks.servingEndpoint.servedEntity", map[string]*llx.RawData{
			"__id":                  llx.StringData("databricks.servingEndpoint/" + r.Name.Data + "/servedEntity/" + e.Name),
			"name":                  llx.StringData(e.Name),
			"entityName":            llx.StringData(e.EntityName),
			"entityVersion":         llx.StringData(e.EntityVersion),
			"foundationModelName":   llx.StringData(foundationModelName),
			"externalModelProvider": llx.StringData(externalModelProvider),
			"externalModelName":     llx.StringData(externalModelName),
			"externalModelTask":     llx.StringData(externalModelTask),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlDatabricksServingEndpointServedEntity).endpoint = r
		out = append(out, res)
	}
	return out, nil
}

// aiGateway maps the endpoint's AI Gateway governance to a resource, or null
// when the endpoint has no AI Gateway configured.
func (r *mqlDatabricksServingEndpoint) aiGateway() (*mqlDatabricksServingEndpointGatewayConfig, error) {
	detail, err := r.endpointDetail()
	if err != nil {
		return nil, err
	}
	var gw *serving.AiGatewayConfig
	if detail != nil {
		gw = detail.AiGateway
	}
	if gw == nil {
		r.AiGateway.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	usageTrackingEnabled := false
	if gw.UsageTrackingConfig != nil {
		usageTrackingEnabled = gw.UsageTrackingConfig.Enabled
	}

	inferenceTableEnabled := false
	inferenceTableCatalog := ""
	inferenceTableSchema := ""
	inferenceTableTablePrefix := ""
	if gw.InferenceTableConfig != nil {
		inferenceTableEnabled = gw.InferenceTableConfig.Enabled
		inferenceTableCatalog = gw.InferenceTableConfig.CatalogName
		inferenceTableSchema = gw.InferenceTableConfig.SchemaName
		inferenceTableTablePrefix = gw.InferenceTableConfig.TableNamePrefix
	}

	fallbackEnabled := false
	if gw.FallbackConfig != nil {
		fallbackEnabled = gw.FallbackConfig.Enabled
	}

	guardrails, err := convert.JsonToDict(gw.Guardrails)
	if err != nil {
		return nil, err
	}
	rateLimits, err := convert.JsonToDictSlice(gw.RateLimits)
	if err != nil {
		return nil, err
	}

	res, err := CreateResource(r.MqlRuntime, "databricks.servingEndpoint.gatewayConfig", map[string]*llx.RawData{
		"__id":                      llx.StringData("databricks.servingEndpoint/" + r.Name.Data + "/aiGateway"),
		"usageTrackingEnabled":      llx.BoolData(usageTrackingEnabled),
		"inferenceTableEnabled":     llx.BoolData(inferenceTableEnabled),
		"inferenceTableCatalog":     llx.StringData(inferenceTableCatalog),
		"inferenceTableSchema":      llx.StringData(inferenceTableSchema),
		"inferenceTableTablePrefix": llx.StringData(inferenceTableTablePrefix),
		"guardrails":                llx.DictData(guardrails),
		"rateLimits":                llx.ArrayData(rateLimits, types.Dict),
		"fallbackEnabled":           llx.BoolData(fallbackEnabled),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDatabricksServingEndpointGatewayConfig), nil
}

// routeOptimized reports whether route optimization is enabled. The list
// response omits this flag, so it is read on demand from the endpoint detail
// and memoized.
func (r *mqlDatabricksServingEndpoint) routeOptimized() (bool, error) {
	detail, err := r.endpointDetail()
	if err != nil {
		return false, err
	}
	if detail == nil {
		return false, nil
	}
	return detail.RouteOptimized, nil
}

type mqlDatabricksServingEndpointServedEntityInternal struct {
	// endpoint is the serving endpoint the entity belongs to. The replica
	// bounds are only in the endpoint detail, which the endpoint reads once.
	endpoint *mqlDatabricksServingEndpoint
}

// servedEntityReplicas reports the replica bounds of the named entity in the
// endpoint detail, each null when the entity sets none. The minimum is
// legitimately 0 for scale-to-zero, so only a key the API sent counts.
func servedEntityReplicas(detail *serving.ServingEndpointDetailed, name string) (*int64, *int64) {
	if detail == nil || detail.Config == nil {
		return nil, nil
	}
	for i := range detail.Config.ServedEntities {
		e := detail.Config.ServedEntities[i]
		if e.Name != name {
			continue
		}
		var minR, maxR *int64
		if e.MinReplicas != 0 || slices.Contains(e.ForceSendFields, "MinReplicas") {
			v := int64(e.MinReplicas)
			minR = &v
		}
		if e.MaxReplicas != 0 || slices.Contains(e.ForceSendFields, "MaxReplicas") {
			v := int64(e.MaxReplicas)
			maxR = &v
		}
		return minR, maxR
	}
	return nil, nil
}

func (r *mqlDatabricksServingEndpointServedEntity) replicas() (*int64, *int64, error) {
	if r.endpoint == nil {
		return nil, nil, nil
	}
	detail, err := r.endpoint.endpointDetail()
	if err != nil {
		return nil, nil, err
	}
	minR, maxR := servedEntityReplicas(detail, r.Name.Data)
	return minR, maxR, nil
}

func (r *mqlDatabricksServingEndpointServedEntity) minReplicas() (int64, error) {
	minR, _, err := r.replicas()
	if err != nil {
		return 0, err
	}
	if minR == nil {
		r.MinReplicas.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *minR, nil
}

func (r *mqlDatabricksServingEndpointServedEntity) maxReplicas() (int64, error) {
	_, maxR, err := r.replicas()
	if err != nil {
		return 0, err
	}
	if maxR == nil {
		r.MaxReplicas.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *maxR, nil
}

func (r *mqlDatabricksServingEndpoint) endpointDetail() (*serving.ServingEndpointDetailed, error) {
	if r.detailFetched.Load() {
		return r.detail, nil
	}
	r.detailLock.Lock()
	defer r.detailLock.Unlock()
	if r.detailFetched.Load() {
		return r.detail, nil
	}

	ws, err := workspaceClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	detail, err := ws.ServingEndpoints.GetByName(context.Background(), r.Name.Data)
	if err != nil {
		return nil, err
	}
	r.detail = detail
	r.detailFetched.Store(true)
	return r.detail, nil
}
