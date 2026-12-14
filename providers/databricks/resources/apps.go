// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strconv"

	"github.com/databricks/databricks-sdk-go/service/apps"
	"github.com/databricks/databricks-sdk-go/service/iam"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

type mqlDatabricksAppInternal struct {
	app apps.App
}

type mqlDatabricksAppResourceInternal struct {
	binding apps.AppResource
}

type mqlDatabricksAppDeploymentInternal struct {
	appName string
}

func (r *mqlDatabricks) apps() ([]any, error) {
	ws, err := workspaceClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	list, err := ws.Apps.ListAll(context.Background(), apps.ListAppsRequest{})
	if err != nil {
		return nil, classifyDatabricksError(err)
	}

	out := []any{}
	for i := range list {
		res, err := CreateResource(r.MqlRuntime, "databricks.app", appFields(list[i]))
		if err != nil {
			return nil, err
		}
		res.(*mqlDatabricksApp).app = list[i]
		out = append(out, res)
	}
	return out, nil
}

// appFields maps an app to its resource arguments. The compute and
// application status blocks are optional in the API response, so an absent
// block reports empty strings rather than failing.
func appFields(a apps.App) map[string]*llx.RawData {
	computeState, computeMessage := "", ""
	if a.ComputeStatus != nil {
		computeState = string(a.ComputeStatus.State)
		computeMessage = a.ComputeStatus.Message
	}
	appState, appMessage := "", ""
	if a.AppStatus != nil {
		appState = string(a.AppStatus.State)
		appMessage = a.AppStatus.Message
	}
	return map[string]*llx.RawData{
		"__id":                   llx.StringData(appResourceId(a.Name)),
		"id":                     llx.StringData(a.Id),
		"name":                   llx.StringData(a.Name),
		"description":            llx.StringData(a.Description),
		"url":                    llx.StringData(a.Url),
		"creator":                llx.StringData(a.Creator),
		"updater":                llx.StringData(a.Updater),
		"createTime":             llx.TimeDataPtr(rfc3339Time(a.CreateTime)),
		"updateTime":             llx.TimeDataPtr(rfc3339Time(a.UpdateTime)),
		"computeSize":            llx.StringData(string(a.ComputeSize)),
		"computeState":           llx.StringData(computeState),
		"computeStatusMessage":   llx.StringData(computeMessage),
		"appState":               llx.StringData(appState),
		"appStatusMessage":       llx.StringData(appMessage),
		"sourceCodePath":         llx.StringData(a.SourceCodePath),
		"forwardUserAccessToken": llx.BoolData(a.ForwardUserAccessToken),
		"userApiScopes":          llx.ArrayData(strSlice(a.UserApiScopes), types.String),
		"effectiveUserApiScopes": llx.ArrayData(strSlice(a.EffectiveUserApiScopes), types.String),
	}
}

func appResourceId(name string) string {
	return "databricks.app/" + name
}

// servicePrincipal resolves the app's service principal through the
// workspace SCIM API. Apps are only listed on a workspace connection, where the
// account service principal list is not reachable. Each app has its own
// dedicated principal, so a direct lookup by id is cheaper than listing every
// principal in the workspace.
func (r *mqlDatabricksApp) servicePrincipal() (*mqlDatabricksServicePrincipal, error) {
	sp, err := workspaceServicePrincipal(r.MqlRuntime, r.app.ServicePrincipalId)
	if err != nil {
		return nil, err
	}
	if sp == nil {
		r.ServicePrincipal.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return sp, nil
}

// workspaceServicePrincipal reads a service principal by SCIM id through the
// workspace SCIM API. nil, nil means no id, or no principal with that id.
func workspaceServicePrincipal(runtime *plugin.Runtime, id int64) (*mqlDatabricksServicePrincipal, error) {
	if id == 0 {
		return nil, nil
	}
	if cached, ok := runtime.Resources.Get("databricks.servicePrincipal\x00databricks.servicePrincipal/" + strconv.FormatInt(id, 10)); ok {
		if sp, ok := cached.(*mqlDatabricksServicePrincipal); ok {
			return sp, nil
		}
	}
	ws, err := workspaceClient(runtime)
	if err != nil {
		return nil, err
	}
	sp, err := ws.ServicePrincipalsV2.Get(context.Background(), iam.GetServicePrincipalRequest{Id: strconv.FormatInt(id, 10)})
	if err != nil {
		if code, ok := databricksStatusCode(err); ok && code == 404 {
			return nil, nil
		}
		return nil, classifyDatabricksError(err)
	}
	if sp == nil {
		return nil, nil
	}
	res, err := CreateResource(runtime, "databricks.servicePrincipal", map[string]*llx.RawData{
		"__id":          llx.StringData("databricks.servicePrincipal/" + sp.Id),
		"id":            llx.StringData(sp.Id),
		"applicationId": llx.StringData(sp.ApplicationId),
		"displayName":   llx.StringData(sp.DisplayName),
		"active":        llx.BoolData(sp.Active),
		"externalId":    llx.StringData(sp.ExternalId),
		"entitlements":  llx.ArrayData(complexValues(sp.Entitlements), types.String),
		"roles":         llx.ArrayData(complexValues(sp.Roles), types.String),
	})
	if err != nil {
		return nil, err
	}
	mqlSp := res.(*mqlDatabricksServicePrincipal)
	mqlSp.cacheGroupIds = complexValueIds(sp.Groups)
	return mqlSp, nil
}

// appBindings returns the resources an app is bound to. For an app in a space
// the effective list adds what the space grants on top of the app's own
// bindings; for any other app the effective list is empty and the app's own
// list is the whole answer.
func appBindings(a apps.App) []apps.AppResource {
	if len(a.EffectiveResources) > 0 {
		return a.EffectiveResources
	}
	return a.Resources
}

// appResourceKind reports which kind of object a binding addresses, using the
// key the API sets for it, and the permission the app holds on that object.
// A binding of a kind this provider does not know reports an empty kind.
func appResourceKind(b apps.AppResource) (string, string) {
	switch {
	case b.Secret != nil:
		return "secret", string(b.Secret.Permission)
	case b.SqlWarehouse != nil:
		return "sql_warehouse", string(b.SqlWarehouse.Permission)
	case b.ServingEndpoint != nil:
		return "serving_endpoint", string(b.ServingEndpoint.Permission)
	case b.Job != nil:
		return "job", string(b.Job.Permission)
	case b.App != nil:
		return "app", string(b.App.Permission)
	case b.Database != nil:
		return "database", string(b.Database.Permission)
	case b.Experiment != nil:
		return "experiment", string(b.Experiment.Permission)
	case b.GenieSpace != nil:
		return "genie_space", string(b.GenieSpace.Permission)
	case b.UcSecurable != nil:
		return "uc_securable", string(b.UcSecurable.Permission)
	case b.Postgres != nil:
		return "postgres", string(b.Postgres.Permission)
	}
	return "", ""
}

func (r *mqlDatabricksApp) resources() ([]any, error) {
	return newAppResources(r.MqlRuntime, appResourceId(r.app.Name), appBindings(r.app))
}

// newAppResources maps resource bindings to resources. The cache id is the
// owner's id plus the binding name, which is unique within the owner.
func newAppResources(runtime *plugin.Runtime, ownerId string, bindings []apps.AppResource) ([]any, error) {
	out := []any{}
	for _, b := range bindings {
		kind, permission := appResourceKind(b)
		secretKey := ""
		if b.Secret != nil {
			secretKey = b.Secret.Key
		}
		res, err := CreateResource(runtime, "databricks.app.resource", map[string]*llx.RawData{
			"__id":        llx.StringData(ownerId + "/resource/" + b.Name),
			"name":        llx.StringData(b.Name),
			"description": llx.StringData(b.Description),
			"type":        llx.StringData(kind),
			"permission":  llx.StringData(permission),
			"secretKey":   llx.StringData(secretKey),
		})
		if err != nil {
			return nil, err
		}
		res.(*mqlDatabricksAppResource).binding = b
		out = append(out, res)
	}
	return out, nil
}

// rootList reads one of the workspace collections on the root resource, so a
// binding resolves against the list the scan already holds rather than with a
// lookup per binding.
func rootList(runtime *plugin.Runtime, get func(*mqlDatabricks) *plugin.TValue[[]any]) ([]any, error) {
	rootRes, err := NewResource(runtime, "databricks", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	list := get(rootRes.(*mqlDatabricks))
	if list.Error != nil {
		return nil, list.Error
	}
	return list.Data, nil
}

func (r *mqlDatabricksAppResource) secretScope() (*mqlDatabricksSecretScope, error) {
	if r.binding.Secret == nil {
		r.SecretScope.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	list, err := rootList(r.MqlRuntime, (*mqlDatabricks).GetSecretScopes)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if s := list[i].(*mqlDatabricksSecretScope); s.Name.Data == r.binding.Secret.Scope {
			return s, nil
		}
	}
	r.SecretScope.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlDatabricksAppResource) warehouse() (*mqlDatabricksWarehouse, error) {
	if r.binding.SqlWarehouse == nil {
		r.Warehouse.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	list, err := rootList(r.MqlRuntime, (*mqlDatabricks).GetWarehouses)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if w := list[i].(*mqlDatabricksWarehouse); w.Id.Data == r.binding.SqlWarehouse.Id {
			return w, nil
		}
	}
	r.Warehouse.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlDatabricksAppResource) servingEndpoint() (*mqlDatabricksServingEndpoint, error) {
	if r.binding.ServingEndpoint == nil {
		r.ServingEndpoint.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	list, err := rootList(r.MqlRuntime, (*mqlDatabricks).GetServingEndpoints)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if e := list[i].(*mqlDatabricksServingEndpoint); e.Name.Data == r.binding.ServingEndpoint.Name {
			return e, nil
		}
	}
	r.ServingEndpoint.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlDatabricksAppResource) job() (*mqlDatabricksJob, error) {
	if r.binding.Job == nil {
		r.Job.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	list, err := rootList(r.MqlRuntime, (*mqlDatabricks).GetJobs)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if j := list[i].(*mqlDatabricksJob); strconv.FormatInt(j.Id.Data, 10) == r.binding.Job.Id {
			return j, nil
		}
	}
	r.Job.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlDatabricksAppResource) app() (*mqlDatabricksApp, error) {
	if r.binding.App == nil {
		r.App.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	list, err := rootList(r.MqlRuntime, (*mqlDatabricks).GetApps)
	if err != nil {
		return nil, err
	}
	for i := range list {
		if a := list[i].(*mqlDatabricksApp); a.Name.Data == r.binding.App.Name {
			return a, nil
		}
	}
	r.App.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// appDeploymentFields maps a deployment to its resource arguments. The status
// block is optional, and a scan that recorded no result reports an empty
// scanStatus.
func appDeploymentFields(appName string, d *apps.AppDeployment) map[string]*llx.RawData {
	state, message := "", ""
	if d.Status != nil {
		state = string(d.Status.State)
		message = d.Status.Message
	}
	return map[string]*llx.RawData{
		"__id":                         llx.StringData(appDeploymentResourceId(appName, d.DeploymentId)),
		"deploymentId":                 llx.StringData(d.DeploymentId),
		"mode":                         llx.StringData(string(d.Mode)),
		"sourceCodePath":               llx.StringData(d.SourceCodePath),
		"state":                        llx.StringData(state),
		"statusMessage":                llx.StringData(message),
		"creator":                      llx.StringData(d.Creator),
		"createTime":                   llx.TimeDataPtr(rfc3339Time(d.CreateTime)),
		"updateTime":                   llx.TimeDataPtr(rfc3339Time(d.UpdateTime)),
		"scanStatus":                   llx.StringData(string(d.ScanStatus)),
		"scanOmittedFindingsCount":     llx.IntData(int64(d.ScanOmittedFindingsCount)),
		"scanOmittedCountIsLowerBound": llx.BoolData(d.ScanOmittedCountIsLowerBound),
	}
}

func appDeploymentResourceId(appName, deploymentId string) string {
	return appResourceId(appName) + "/deployment/" + deploymentId
}

// appDeploymentParent names a deployment in the form the scan findings API
// takes as its parent: apps/{app}/deployments/{deployment}.
func appDeploymentParent(appName, deploymentId string) string {
	return "apps/" + appName + "/deployments/" + deploymentId
}

func newAppDeployment(runtime *plugin.Runtime, appName string, d *apps.AppDeployment) (*mqlDatabricksAppDeployment, error) {
	res, err := CreateResource(runtime, "databricks.app.deployment", appDeploymentFields(appName, d))
	if err != nil {
		return nil, err
	}
	dep := res.(*mqlDatabricksAppDeployment)
	dep.appName = appName
	return dep, nil
}

func (r *mqlDatabricksApp) activeDeployment() (*mqlDatabricksAppDeployment, error) {
	if r.app.ActiveDeployment == nil || r.app.ActiveDeployment.DeploymentId == "" {
		r.ActiveDeployment.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newAppDeployment(r.MqlRuntime, r.app.Name, r.app.ActiveDeployment)
}

func (r *mqlDatabricksApp) pendingDeployment() (*mqlDatabricksAppDeployment, error) {
	if r.app.PendingDeployment == nil || r.app.PendingDeployment.DeploymentId == "" {
		r.PendingDeployment.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newAppDeployment(r.MqlRuntime, r.app.Name, r.app.PendingDeployment)
}

func (r *mqlDatabricksApp) deployments() ([]any, error) {
	ws, err := workspaceClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list, err := ws.Apps.ListDeploymentsAll(context.Background(), apps.ListAppDeploymentsRequest{AppName: r.app.Name})
	if err != nil {
		return nil, classifyDatabricksError(err)
	}
	out := []any{}
	for i := range list {
		dep, err := newAppDeployment(r.MqlRuntime, r.app.Name, &list[i])
		if err != nil {
			return nil, err
		}
		out = append(out, dep)
	}
	return out, nil
}

func (r *mqlDatabricksAppDeployment) scanFindings() ([]any, error) {
	ws, err := workspaceClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	parent := appDeploymentParent(r.appName, r.DeploymentId.Data)
	list, err := ws.Apps.ListAppDeploymentScanFindingsAll(context.Background(), apps.ListAppDeploymentScanFindingsRequest{Parent: parent})
	if err != nil {
		return nil, classifyDatabricksError(err)
	}
	out := []any{}
	for i := range list {
		res, err := CreateResource(r.MqlRuntime, "databricks.app.deployment.scanFinding", scanFindingFields(parent, list[i]))
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// scanFindingFields maps a scan finding to its resource arguments. The
// finding's resource name already carries the app, deployment, and finding id;
// when the API leaves it out, the id is built the same way from the parent.
func scanFindingFields(parent string, f apps.AppDeploymentScanFinding) map[string]*llx.RawData {
	name := f.Name
	if name == "" {
		name = parent + "/scanFindings/" + f.FindingId
	}
	return map[string]*llx.RawData{
		"__id":        llx.StringData("databricks.app.deployment.scanFinding/" + name),
		"findingId":   llx.StringData(f.FindingId),
		"ruleId":      llx.StringData(f.RuleId),
		"scannerType": llx.StringData(string(f.ScannerType)),
		"severity":    llx.StringData(string(f.Severity)),
		"status":      llx.StringData(string(f.Status)),
		"filePath":    llx.StringData(f.FilePath),
		"line":        llx.IntData(int64(f.Line)),
		"message":     llx.StringData(f.Message),
	}
}

type mqlDatabricksAppSpaceInternal struct {
	space apps.Space
}

func (r *mqlDatabricks) appSpaces() ([]any, error) {
	ws, err := workspaceClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	list, err := ws.Apps.ListSpacesAll(context.Background(), apps.ListSpacesRequest{})
	if err != nil {
		return nil, classifyDatabricksError(err)
	}

	out := []any{}
	for i := range list {
		res, err := CreateResource(r.MqlRuntime, "databricks.appSpace", appSpaceFields(list[i]))
		if err != nil {
			return nil, err
		}
		res.(*mqlDatabricksAppSpace).space = list[i]
		out = append(out, res)
	}
	return out, nil
}

func appSpaceResourceId(name string) string {
	return "databricks.appSpace/" + name
}

// appSpaceFields maps an app space to its resource arguments. The status
// block is optional, so an absent block reports empty strings.
func appSpaceFields(s apps.Space) map[string]*llx.RawData {
	state, message := "", ""
	if s.Status != nil {
		state = string(s.Status.State)
		message = s.Status.Message
	}
	return map[string]*llx.RawData{
		"__id":                   llx.StringData(appSpaceResourceId(s.Name)),
		"id":                     llx.StringData(s.Id),
		"name":                   llx.StringData(s.Name),
		"description":            llx.StringData(s.Description),
		"spaceType":              llx.StringData(string(s.SpaceType)),
		"state":                  llx.StringData(state),
		"statusMessage":          llx.StringData(message),
		"creator":                llx.StringData(s.Creator),
		"updater":                llx.StringData(s.Updater),
		"createTime":             llx.TimeDataPtr(sdkTime(s.CreateTime)),
		"updateTime":             llx.TimeDataPtr(sdkTime(s.UpdateTime)),
		"userApiScopes":          llx.ArrayData(strSlice(s.UserApiScopes), types.String),
		"effectiveUserApiScopes": llx.ArrayData(strSlice(s.EffectiveUserApiScopes), types.String),
		"usagePolicyId":          llx.StringData(s.UsagePolicyId),
		"effectiveUsagePolicyId": llx.StringData(s.EffectiveUsagePolicyId),
	}
}

func (r *mqlDatabricksAppSpace) servicePrincipal() (*mqlDatabricksServicePrincipal, error) {
	sp, err := workspaceServicePrincipal(r.MqlRuntime, r.space.ServicePrincipalId)
	if err != nil {
		return nil, err
	}
	if sp == nil {
		r.ServicePrincipal.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return sp, nil
}

func (r *mqlDatabricksAppSpace) resources() ([]any, error) {
	return newAppResources(r.MqlRuntime, appSpaceResourceId(r.space.Name), r.space.Resources)
}

// apps lists the workspace apps that belong to this space, read from the apps
// list the scan already holds.
func (r *mqlDatabricksAppSpace) apps() ([]any, error) {
	list, err := rootList(r.MqlRuntime, (*mqlDatabricks).GetApps)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for i := range list {
		if a, ok := list[i].(*mqlDatabricksApp); ok && a.app.Space != "" && a.app.Space == r.space.Name {
			out = append(out, a)
		}
	}
	return out, nil
}

// space resolves the app's space against the spaces list the scan already
// holds.
func (r *mqlDatabricksApp) space() (*mqlDatabricksAppSpace, error) {
	if r.app.Space == "" {
		r.Space.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	list, err := rootList(r.MqlRuntime, (*mqlDatabricks).GetAppSpaces)
	if err != nil {
		return nil, err
	}
	if s := findAppSpace(list, r.app.Space); s != nil {
		return s, nil
	}
	r.Space.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func findAppSpace(spaces []any, name string) *mqlDatabricksAppSpace {
	for i := range spaces {
		if s, ok := spaces[i].(*mqlDatabricksAppSpace); ok && s.Name.Data == name {
			return s
		}
	}
	return nil
}
