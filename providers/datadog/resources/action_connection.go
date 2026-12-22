// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"reflect"

	"github.com/DataDog/datadog-api-client-go/v2/api/datadogV2"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/datadog/connection"
	"go.mondoo.com/mql/types"
)

// actionConnectionUnknownType is reported for an integration this SDK version
// could not decode into one of the services it models.
const actionConnectionUnknownType = "unknown"

// actionConnectionResult caches one GetActionConnection answer. A nil data
// with a nil error means the connection does not exist.
type actionConnectionResult struct {
	data *datadogV2.ActionConnectionData
	err  error
}

// fetchActionConnection reads a connection once per scan. There is no list
// operation, so connections are read one at a time by the IDs workflows name,
// and several workflows commonly share one connection.
func (r *mqlDatadog) fetchActionConnection(id string) (*datadogV2.ActionConnectionData, error) {
	r.actionConnectionsLock.Lock()
	defer r.actionConnectionsLock.Unlock()

	if r.actionConnections == nil {
		r.actionConnections = map[string]actionConnectionResult{}
	}
	if cached, ok := r.actionConnections[id]; ok {
		return cached.data, cached.err
	}

	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewActionConnectionApi(conn.ApiClient())

	var result actionConnectionResult
	resp, httpResp, err := api.GetActionConnection(conn.AuthCtx(), id)
	switch {
	case err == nil:
		result.data = resp.Data
	case isNotFound(httpResp):
		// A workflow can keep naming a connection after it was deleted.
	case isForbidden(httpResp):
		result.err = llx.Forbidden(err)
	default:
		result.err = err
	}
	r.actionConnections[id] = result
	return result.data, result.err
}

// actionConnectionIntegrationType reads the type of whichever service the
// integration union decoded into. Every member carries a Type field, so
// reading it by reflection keeps a service added to the union in a later SDK
// from reading as empty.
func actionConnectionIntegrationType(integration datadogV2.ActionConnectionIntegration) *string {
	inst := integration.GetActualInstance()
	if inst == nil {
		if integration.UnparsedObject != nil {
			v := actionConnectionUnknownType
			return &v
		}
		return nil
	}
	v := reflect.ValueOf(inst)
	if v.Kind() == reflect.Pointer {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		s := actionConnectionUnknownType
		return &s
	}
	f := v.FieldByName("Type")
	if !f.IsValid() || f.Kind() != reflect.String || f.String() == "" {
		s := actionConnectionUnknownType
		return &s
	}
	s := f.String()
	return &s
}

// actionConnectionArgs maps a connection. Only identifying details are read:
// tokens, keys and passwords in the integration's credentials are never
// copied, and neither is the AWS external ID.
func actionConnectionArgs(d datadogV2.ActionConnectionData) (map[string]*llx.RawData, string) {
	attrs := d.Attributes

	var awsAccountId, awsRoleName *string
	if aws := attrs.Integration.AWSIntegration; aws != nil {
		if role := aws.Credentials.AWSAssumeRole; role != nil {
			accountId, roleName := role.AccountId, role.Role
			awsAccountId, awsRoleName = &accountId, &roleName
		}
	}

	var smType, smRegion *string
	smConnectionId := ""
	if sm := attrs.ExternalSecretsManager.Get(); sm != nil {
		t, region := string(sm.Type), sm.Region
		smType, smRegion = &t, &region
		smConnectionId = sm.ConnectionId
	}

	return map[string]*llx.RawData{
		"id":                   llx.StringData(d.GetId()),
		"name":                 llx.StringData(attrs.Name),
		"integrationType":      llx.StringDataPtr(actionConnectionIntegrationType(attrs.Integration)),
		"tags":                 llx.ArrayData(toAnyStrings(attrs.Tags), types.String),
		"awsAccountId":         llx.StringDataPtr(awsAccountId),
		"awsRoleName":          llx.StringDataPtr(awsRoleName),
		"secretsManagerType":   llx.StringDataPtr(smType),
		"secretsManagerRegion": llx.StringDataPtr(smRegion),
	}, smConnectionId
}

type mqlDatadogActionConnectionInternal struct {
	cacheSecretsManagerConnectionId string
}

func newActionConnection(runtime *plugin.Runtime, d datadogV2.ActionConnectionData) (*mqlDatadogActionConnection, error) {
	args, smConnectionId := actionConnectionArgs(d)
	res, err := CreateResource(runtime, "datadog.actionConnection", args)
	if err != nil {
		return nil, err
	}
	conn := res.(*mqlDatadogActionConnection)
	conn.cacheSecretsManagerConnectionId = smConnectionId
	return conn, nil
}

func initDatadogActionConnection(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 1 {
		return args, nil, nil
	}
	id, ok := stringArg(args, "id")
	if !ok {
		return args, nil, nil
	}
	root, err := datadogRoot(runtime)
	if err != nil {
		return nil, nil, err
	}
	d, err := root.fetchActionConnection(id)
	if err != nil {
		return nil, nil, err
	}
	if d == nil {
		return nil, nil, fmt.Errorf("datadog.actionConnection %q not found", id)
	}
	res, err := newActionConnection(runtime, *d)
	if err != nil {
		return nil, nil, err
	}
	return nil, res, nil
}

func (r *mqlDatadogActionConnection) id() (string, error) {
	return "datadog.actionConnection/" + r.Id.Data, nil
}

func (r *mqlDatadogActionConnection) secretsManagerConnection() (*mqlDatadogActionConnection, error) {
	id := r.cacheSecretsManagerConnectionId
	if id == "" {
		r.SecretsManagerConnection.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := datadogRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	d, err := root.fetchActionConnection(id)
	if err != nil {
		return nil, err
	}
	if d == nil {
		r.SecretsManagerConnection.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newActionConnection(r.MqlRuntime, *d)
}

// workflowConnectionIds collects the connection IDs a workflow spec names
// across all of its environments, once each and in order of appearance.
func workflowConnectionIds(spec *datadogV2.Spec) []string {
	if spec == nil {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	for _, env := range spec.ConnectionEnvs {
		for _, c := range env.Connections {
			if c.ConnectionId == "" {
				continue
			}
			if _, dup := seen[c.ConnectionId]; dup {
				continue
			}
			seen[c.ConnectionId] = struct{}{}
			out = append(out, c.ConnectionId)
		}
	}
	return out
}

// workflowSpec returns the spec the listing carried, reading the full
// workflow only when the listing left the spec out.
func (r *mqlDatadogWorkflow) workflowSpec() (*datadogV2.Spec, error) {
	r.specLock.Lock()
	defer r.specLock.Unlock()
	if r.cacheSpec != nil {
		return r.cacheSpec, nil
	}
	conn := r.MqlRuntime.Connection.(*connection.DatadogConnection)
	api := datadogV2.NewWorkflowAutomationApi(conn.ApiClient())
	resp, httpResp, err := api.GetWorkflow(conn.AuthCtx(), r.Id.Data)
	if err != nil {
		if isForbidden(httpResp) {
			return nil, llx.Forbidden(err, llx.WithPermissions("workflows_read"))
		}
		return nil, err
	}
	if data, ok := resp.GetDataOk(); ok && data != nil {
		spec := data.Attributes.Spec
		r.cacheSpec = &spec
		return r.cacheSpec, nil
	}
	return nil, nil
}

func (r *mqlDatadogWorkflow) connections() ([]any, error) {
	spec, err := r.workflowSpec()
	if err != nil {
		return nil, err
	}
	ids := workflowConnectionIds(spec)

	root, err := datadogRoot(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		d, err := root.fetchActionConnection(id)
		if err != nil {
			return nil, err
		}
		if d == nil {
			log.Debug().Str("connection", id).Str("workflow", r.Id.Data).Msg("datadog> workflow names a connection that no longer exists")
			continue
		}
		res, err := newActionConnection(r.MqlRuntime, *d)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}
