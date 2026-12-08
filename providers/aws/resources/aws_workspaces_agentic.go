// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/workspaces"
	workspacestypes "github.com/aws/aws-sdk-go-v2/service/workspaces/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

// workspacesBatchSize bounds the identifiers sent in one BatchGet* call; it
// matches the largest page ListAgenticConnectors returns.
const workspacesBatchSize = 25

// chunkIds splits ids into batches of at most size identifiers.
func chunkIds(ids []string, size int) [][]string {
	var res [][]string
	for len(ids) > size {
		res = append(res, ids[:size])
		ids = ids[size:]
	}
	if len(ids) > 0 {
		res = append(res, ids)
	}
	return res
}

func workspacesAgenticKey(kind, region, id string) string {
	return "aws.workspaces." + kind + "/" + region + "/" + id
}

// ---- Agentic connectors ----

func (a *mqlAwsWorkspaces) agenticConnectors() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "workspaces", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Workspaces(region)
		summaries := []workspacestypes.AgenticConnectorSummary{}
		paginator := workspaces.NewListAgenticConnectorsPaginator(svc, &workspaces.ListAgenticConnectorsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			summaries = append(summaries, page.AgenticConnectorSummaries...)
		}

		ids := make([]string, 0, len(summaries))
		for _, s := range summaries {
			if s.Id != nil {
				ids = append(ids, *s.Id)
			}
		}
		details := map[string]workspacestypes.AgenticConnector{}
		for _, batch := range chunkIds(ids, workspacesBatchSize) {
			out, err := svc.BatchGetAgenticConnector(ctx, &workspaces.BatchGetAgenticConnectorInput{AgenticConnectorIds: batch})
			if err != nil {
				return nil, err
			}
			for _, c := range out.Connectors {
				if c.Id != nil {
					details[*c.Id] = c
				}
			}
		}

		res := make([]any, 0, len(summaries))
		for _, s := range summaries {
			args, secrets := workspacesAgenticConnectorArgs(region, s, details)
			mqlConn, err := CreateResource(a.MqlRuntime, ResourceAwsWorkspacesAgenticConnector, args)
			if err != nil {
				return nil, err
			}
			c := mqlConn.(*mqlAwsWorkspacesAgenticConnector)
			c.cacheApiKeySecretArn = secrets.apiKey
			c.cacheOauthClientSecretArn = secrets.oauthClient
			res = append(res, c)
		}
		return res, nil
	})
}

type agenticConnectorSecrets struct {
	apiKey      string
	oauthClient string
}

// workspacesAgenticConnectorArgs maps a connector from its list summary and,
// when BatchGetAgenticConnector returned it, its detail. Fields only the
// detail carries stay null without one. The OAuth client ID and the local
// command's arguments are left out, and the URL and command are reduced to
// endpoint and executable name, since all of them can carry credentials.
func workspacesAgenticConnectorArgs(region string, s workspacestypes.AgenticConnectorSummary, details map[string]workspacestypes.AgenticConnector) (map[string]*llx.RawData, agenticConnectorSecrets) {
	id := convert.ToValue(s.Id)
	args := map[string]*llx.RawData{
		"__id":                  llx.StringData(workspacesAgenticKey("agenticConnector", region, id)),
		"id":                    llx.StringData(id),
		"name":                  llx.StringDataPtr(s.Name),
		"region":                llx.StringData(region),
		"description":           llx.StringDataPtr(s.Description),
		"activationStatus":      llx.StringDataPtr(nonEmptyEnum(s.ActivationStatus)),
		"authType":              llx.StringDataPtr(nonEmptyEnum(s.AuthType)),
		"serverType":            llx.StringDataPtr(nonEmptyEnum(s.ServerType)),
		"endpoint":              llx.NilData,
		"commandExecutable":     llx.NilData,
		"allowedTools":          llx.NilData,
		"blockedTools":          llx.NilData,
		"oauthAuthorizationUrl": llx.NilData,
		"oauthTokenUrl":         llx.NilData,
		"oauthScopes":           llx.NilData,
		"createdAt":             llx.NilData,
		"updatedAt":             llx.NilData,
	}
	secrets := agenticConnectorSecrets{}
	d, ok := details[id]
	if !ok {
		return args, secrets
	}
	args["endpoint"] = llx.StringDataPtr(connectorEndpoint(d.Url))
	args["commandExecutable"] = llx.StringDataPtr(commandExecutable(d.Command))
	args["allowedTools"] = llx.ArrayData(convert.SliceAnyToInterface(d.AllowedTools), types.String)
	args["blockedTools"] = llx.ArrayData(convert.SliceAnyToInterface(d.BlockedTools), types.String)
	args["createdAt"] = llx.TimeDataPtr(d.CreatedAt)
	args["updatedAt"] = llx.TimeDataPtr(d.UpdatedAt)
	secrets.apiKey = convert.ToValue(d.ApiKeySecretArn)
	if o := d.OAuthConfig; o != nil {
		args["oauthAuthorizationUrl"] = llx.StringDataPtr(o.AuthorizationUrl)
		args["oauthTokenUrl"] = llx.StringDataPtr(o.TokenUrl)
		args["oauthScopes"] = llx.ArrayData(convert.SliceAnyToInterface(o.Scopes), types.String)
		secrets.oauthClient = convert.ToValue(o.ClientSecretArn)
	}
	return args, secrets
}

// connectorEndpoint reduces a connector URL to scheme://host[:port]. User
// info, path, query and fragment are dropped, since each can carry a
// credential (webhook-style URLs put tokens in the path). A URL that does not
// parse, is opaque, or names no host reads null.
func connectorEndpoint(raw *string) *string {
	if raw == nil || *raw == "" {
		return nil
	}
	u, err := url.Parse(*raw)
	if err != nil || u.Opaque != "" || u.Host == "" {
		return nil
	}
	res := (&url.URL{Scheme: u.Scheme, Host: u.Host}).String()
	return &res
}

// shellMetaChars mark a command whose tokens can't be split on whitespace
// without a shell parser: quoting, escapes, substitutions, and operators.
const shellMetaChars = "'\"\\`$();|&<>"

// commandExecutable returns only the name of the executable a local
// connector's command starts. A leading `env` and NAME=VALUE assignments are
// skipped and the directory and arguments are dropped. It reads null when the
// command needs a shell to split (a metacharacter up to the executable) or
// when no executable follows the assignments, since guessing could expose a
// credential.
func commandExecutable(cmd *string) *string {
	if cmd == nil {
		return nil
	}
	fields := strings.Fields(*cmd)
	if len(fields) > 0 && fields[0] == "env" {
		fields = fields[1:]
	}
	for len(fields) > 0 {
		if strings.ContainsAny(fields[0], shellMetaChars) {
			return nil
		}
		if !strings.Contains(fields[0], "=") {
			break
		}
		fields = fields[1:]
	}
	if len(fields) == 0 {
		return nil
	}
	name := filepath.Base(fields[0])
	if name == "" || name == "." || name == "/" {
		return nil
	}
	return &name
}

type mqlAwsWorkspacesAgenticConnectorInternal struct {
	cacheApiKeySecretArn      string
	cacheOauthClientSecretArn string
}

func workspacesSecret(runtime *plugin.Runtime, secretArn string, field *plugin.TValue[*mqlAwsSecretsmanagerSecret]) (*mqlAwsSecretsmanagerSecret, error) {
	if secretArn == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(runtime, ResourceAwsSecretsmanagerSecret, map[string]*llx.RawData{
		"arn": llx.StringData(secretArn),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsSecretsmanagerSecret), nil
}

func (a *mqlAwsWorkspacesAgenticConnector) apiKeySecret() (*mqlAwsSecretsmanagerSecret, error) {
	return workspacesSecret(a.MqlRuntime, a.cacheApiKeySecretArn, &a.ApiKeySecret)
}

func (a *mqlAwsWorkspacesAgenticConnector) oauthClientSecret() (*mqlAwsSecretsmanagerSecret, error) {
	return workspacesSecret(a.MqlRuntime, a.cacheOauthClientSecretArn, &a.OauthClientSecret)
}

// ---- Enforced policies ----

// enforcedPolicy is the shape AgentEnforcedPolicy and WorkspaceEnforcedPolicy
// share.
type enforcedPolicy struct {
	id, name, owner, body *string
	createdAt             *time.Time
}

func enforcedPolicyArgs(kind, region string, p enforcedPolicy) map[string]*llx.RawData {
	id := convert.ToValue(p.id)
	return map[string]*llx.RawData{
		"__id":       llx.StringData(workspacesAgenticKey(kind, region, id)),
		"id":         llx.StringData(id),
		"name":       llx.StringDataPtr(p.name),
		"region":     llx.StringData(region),
		"owner":      llx.StringDataPtr(p.owner),
		"createdAt":  llx.TimeDataPtr(p.createdAt),
		"policyBody": llx.StringDataPtr(p.body),
	}
}

func (a *mqlAwsWorkspaces) agentEnforcedPolicies() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "workspaces", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Workspaces(region)
		ids := []string{}
		paginator := workspaces.NewListAgentEnforcedPoliciesPaginator(svc, &workspaces.ListAgentEnforcedPoliciesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, p := range page.PolicySummaries {
				if p.Id != nil {
					ids = append(ids, *p.Id)
				}
			}
		}
		res := []any{}
		for _, batch := range chunkIds(ids, workspacesBatchSize) {
			out, err := svc.BatchGetAgentEnforcedPolicy(ctx, &workspaces.BatchGetAgentEnforcedPolicyInput{PolicyIds: batch})
			if err != nil {
				return nil, err
			}
			for _, p := range out.Policies {
				mqlPolicy, err := CreateResource(a.MqlRuntime, ResourceAwsWorkspacesAgentEnforcedPolicy, enforcedPolicyArgs("agentEnforcedPolicy", region, enforcedPolicy{
					id: p.Id, name: p.Name, owner: nonEmptyEnum(p.Owner), body: p.PolicyBody, createdAt: p.CreatedAt,
				}))
				if err != nil {
					return nil, err
				}
				res = append(res, mqlPolicy)
			}
		}
		return res, nil
	})
}

func (a *mqlAwsWorkspaces) workspaceEnforcedPolicies() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "workspaces", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Workspaces(region)
		ids := []string{}
		paginator := workspaces.NewListWorkspaceEnforcedPoliciesPaginator(svc, &workspaces.ListWorkspaceEnforcedPoliciesInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, p := range page.PolicySummaries {
				if p.Id != nil {
					ids = append(ids, *p.Id)
				}
			}
		}
		res := []any{}
		for _, batch := range chunkIds(ids, workspacesBatchSize) {
			out, err := svc.BatchGetWorkspaceEnforcedPolicy(ctx, &workspaces.BatchGetWorkspaceEnforcedPolicyInput{PolicyIds: batch})
			if err != nil {
				return nil, err
			}
			for _, p := range out.Policies {
				mqlPolicy, err := CreateResource(a.MqlRuntime, ResourceAwsWorkspacesWorkspaceEnforcedPolicy, enforcedPolicyArgs("workspaceEnforcedPolicy", region, enforcedPolicy{
					id: p.Id, name: p.Name, owner: nonEmptyEnum(p.Owner), body: p.PolicyBody, createdAt: p.CreatedAt,
				}))
				if err != nil {
					return nil, err
				}
				res = append(res, mqlPolicy)
			}
		}
		return res, nil
	})
}

// ---- Persona configurations ----

func (a *mqlAwsWorkspaces) agenticPersonaConfigurations() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegion(conn, "workspaces", func(ctx context.Context, region string) ([]any, error) {
		svc := conn.Workspaces(region)
		ids := []string{}
		paginator := workspaces.NewListAgenticPersonaConfigurationsPaginator(svc, &workspaces.ListAgenticPersonaConfigurationsInput{})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, p := range page.AgenticPersonaConfigurationSummaries {
				if p.Id != nil {
					ids = append(ids, *p.Id)
				}
			}
		}
		res := []any{}
		for _, batch := range chunkIds(ids, workspacesBatchSize) {
			out, err := svc.BatchGetAgenticPersonaConfiguration(ctx, &workspaces.BatchGetAgenticPersonaConfigurationInput{AgenticPersonaConfigurationIds: batch})
			if err != nil {
				return nil, err
			}
			for _, p := range out.AgenticPersonaConfigurations {
				mqlPersona, err := CreateResource(a.MqlRuntime, ResourceAwsWorkspacesAgenticPersonaConfiguration, workspacesPersonaArgs(region, p))
				if err != nil {
					return nil, err
				}
				persona := mqlPersona.(*mqlAwsWorkspacesAgenticPersonaConfiguration)
				persona.cacheConnectorIds = p.AgenticConnectorIds
				persona.cacheAgentPolicyId = convert.ToValue(p.AgentEnforcedPolicyId)
				persona.cacheWorkspacePolicyId = convert.ToValue(p.WorkspaceEnforcedPolicyId)
				res = append(res, persona)
			}
		}
		return res, nil
	})
}

func workspacesPersonaArgs(region string, p workspacestypes.AgenticPersonaConfiguration) map[string]*llx.RawData {
	id := convert.ToValue(p.Id)
	return map[string]*llx.RawData{
		"__id":                  llx.StringData(workspacesAgenticKey("agenticPersonaConfiguration", region, id)),
		"id":                    llx.StringData(id),
		"name":                  llx.StringDataPtr(p.Name),
		"region":                llx.StringData(region),
		"description":           llx.StringDataPtr(p.Description),
		"createdAt":             llx.TimeDataPtr(p.CreatedAt),
		"agentRuntimeId":        llx.StringDataPtr(p.AgentRuntimeId),
		"modelIds":              llx.ArrayData(convert.SliceAnyToInterface(p.ModelIds), types.String),
		"contextIds":            llx.ArrayData(convert.SliceAnyToInterface(p.AgenticContextIds), types.String),
		"agenticManagementMode": llx.StringDataPtr(nonEmptyEnum(p.AgenticManagementMode)),
	}
}

type mqlAwsWorkspacesAgenticPersonaConfigurationInternal struct {
	cacheConnectorIds      []string
	cacheAgentPolicyId     string
	cacheWorkspacePolicyId string
}

func (a *mqlAwsWorkspacesAgenticPersonaConfiguration) connectors() ([]any, error) {
	return workspacesConnectorsById(a.MqlRuntime, a.Region.Data, a.cacheConnectorIds)
}

func (a *mqlAwsWorkspacesAgenticPersonaConfiguration) agentEnforcedPolicy() (*mqlAwsWorkspacesAgentEnforcedPolicy, error) {
	return workspacesAgentPolicyById(a.MqlRuntime, a.Region.Data, a.cacheAgentPolicyId, &a.AgentEnforcedPolicy)
}

func (a *mqlAwsWorkspacesAgenticPersonaConfiguration) workspaceEnforcedPolicy() (*mqlAwsWorkspacesWorkspaceEnforcedPolicy, error) {
	return workspacesWorkspacePolicyById(a.MqlRuntime, a.Region.Data, a.cacheWorkspacePolicyId, &a.WorkspaceEnforcedPolicy)
}

// ---- References resolved from the cached account-wide lists ----

func workspacesRoot(runtime *plugin.Runtime) (*mqlAwsWorkspaces, error) {
	obj, err := CreateResource(runtime, ResourceAwsWorkspaces, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return obj.(*mqlAwsWorkspaces), nil
}

// pickByRegionAndId returns the entries of list whose region and id match, in
// the order of ids. Identifiers are unique only within a region.
func pickByRegionAndId(list []any, region string, ids []string, key func(any) (string, string)) []any {
	byId := map[string]any{}
	for _, r := range list {
		if rRegion, rId := key(r); rRegion == region && rId != "" {
			byId[rId] = r
		}
	}
	res := []any{}
	seen := map[string]bool{}
	for _, id := range ids {
		if r, ok := byId[id]; ok && !seen[id] {
			res = append(res, r)
			seen[id] = true
		}
	}
	return res
}

func workspacesConnectorsById(runtime *plugin.Runtime, region string, ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	root, err := workspacesRoot(runtime)
	if err != nil {
		return nil, err
	}
	list := root.GetAgenticConnectors()
	if list.Error != nil {
		return nil, list.Error
	}
	return pickByRegionAndId(list.Data, region, ids, func(r any) (string, string) {
		if c, ok := r.(*mqlAwsWorkspacesAgenticConnector); ok {
			return c.Region.Data, c.Id.Data
		}
		return "", ""
	}), nil
}

func workspacesAgentPolicyById(runtime *plugin.Runtime, region, id string, field *plugin.TValue[*mqlAwsWorkspacesAgentEnforcedPolicy]) (*mqlAwsWorkspacesAgentEnforcedPolicy, error) {
	if id != "" {
		root, err := workspacesRoot(runtime)
		if err != nil {
			return nil, err
		}
		list := root.GetAgentEnforcedPolicies()
		if list.Error != nil {
			return nil, list.Error
		}
		for _, r := range list.Data {
			if p, ok := r.(*mqlAwsWorkspacesAgentEnforcedPolicy); ok && p.Region.Data == region && p.Id.Data == id {
				return p, nil
			}
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func workspacesWorkspacePolicyById(runtime *plugin.Runtime, region, id string, field *plugin.TValue[*mqlAwsWorkspacesWorkspaceEnforcedPolicy]) (*mqlAwsWorkspacesWorkspaceEnforcedPolicy, error) {
	if id != "" {
		root, err := workspacesRoot(runtime)
		if err != nil {
			return nil, err
		}
		list := root.GetWorkspaceEnforcedPolicies()
		if list.Error != nil {
			return nil, list.Error
		}
		for _, r := range list.Data {
			if p, ok := r.(*mqlAwsWorkspacesWorkspaceEnforcedPolicy); ok && p.Region.Data == region && p.Id.Data == id {
				return p, nil
			}
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// ---- Agentic configuration of a WorkSpace ----

func (a *mqlAwsWorkspacesWorkspace) agenticConfiguration() (*mqlAwsWorkspacesWorkspaceAgenticConfiguration, error) {
	if a.WorkspaceCategory.Data != string(workspacestypes.WorkspaceCategoryAgentic) {
		a.AgenticConfiguration.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	workspaceId := a.WorkspaceId.Data
	out, err := conn.Workspaces(a.Region.Data).GetAgenticWorkspaceConfiguration(context.Background(), &workspaces.GetAgenticWorkspaceConfigurationInput{
		WorkspaceId: aws.String(workspaceId),
	})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("workspaces:GetAgenticWorkspaceConfiguration"))
		}
		return nil, err
	}
	if out.AgenticWorkspaceConfiguration == nil {
		a.AgenticConfiguration.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cfg := out.AgenticWorkspaceConfiguration
	args, refs := workspaceAgenticConfigurationArgs(a.__id+"/agenticConfiguration", cfg)
	res, err := CreateResource(a.MqlRuntime, ResourceAwsWorkspacesWorkspaceAgenticConfiguration, args)
	if err != nil {
		return nil, err
	}
	mqlCfg := res.(*mqlAwsWorkspacesWorkspaceAgenticConfiguration)
	mqlCfg.cacheRegion = a.Region.Data
	mqlCfg.cacheConnectorIds = refs.connectorIds
	mqlCfg.cacheAgentPolicyId = refs.agentPolicyId
	mqlCfg.cacheWorkspacePolicyId = refs.workspacePolicyId
	return mqlCfg, nil
}

type agenticConfigurationRefs struct {
	connectorIds      []string
	agentPolicyId     string
	workspacePolicyId string
}

// workspaceAgenticConfigurationArgs maps a WorkSpace's agentic configuration.
// The agent health and each policy's sync status are optional in the
// response; absent ones stay null.
func workspaceAgenticConfigurationArgs(id string, cfg *workspacestypes.AgenticWorkspaceConfiguration) (map[string]*llx.RawData, agenticConfigurationRefs) {
	refs := agenticConfigurationRefs{}
	modelIds := make([]any, 0, len(cfg.Models))
	for _, m := range cfg.Models {
		if m.Id != nil {
			modelIds = append(modelIds, *m.Id)
		}
	}
	contextIds := make([]any, 0, len(cfg.Contexts))
	for _, c := range cfg.Contexts {
		if c.Id != nil {
			contextIds = append(contextIds, *c.Id)
		}
	}
	for _, c := range cfg.Connectors {
		if c.Id != nil {
			refs.connectorIds = append(refs.connectorIds, *c.Id)
		}
	}
	args := map[string]*llx.RawData{
		"__id":                              llx.StringData(id),
		"agentRuntimeId":                    llx.NilData,
		"agentRuntimeName":                  llx.NilData,
		"modelIds":                          llx.ArrayData(modelIds, types.String),
		"contextIds":                        llx.ArrayData(contextIds, types.String),
		"agenticManagementMode":             llx.StringDataPtr(nonEmptyEnum(cfg.AgenticManagementMode)),
		"runtimeStatus":                     llx.NilData,
		"runtimeErrorMessage":               llx.NilData,
		"agentEnforcedPolicySyncStatus":     llx.NilData,
		"workspaceEnforcedPolicySyncStatus": llx.NilData,
	}
	if rt := cfg.AgentRuntime; rt != nil {
		args["agentRuntimeId"] = llx.StringDataPtr(rt.Id)
		args["agentRuntimeName"] = llx.StringDataPtr(rt.Name)
	}
	if st := cfg.AgenticRuntimeState; st != nil {
		args["runtimeStatus"] = llx.StringDataPtr(nonEmptyEnum(st.Status))
		args["runtimeErrorMessage"] = llx.StringDataPtr(st.ErrorMessage)
	}
	if p := cfg.AgentEnforcedPolicy; p != nil {
		refs.agentPolicyId = convert.ToValue(p.PolicyId)
		args["agentEnforcedPolicySyncStatus"] = llx.StringDataPtr(nonEmptyEnum(p.SyncStatus))
	}
	if p := cfg.WorkspaceEnforcedPolicy; p != nil {
		refs.workspacePolicyId = convert.ToValue(p.PolicyId)
		args["workspaceEnforcedPolicySyncStatus"] = llx.StringDataPtr(nonEmptyEnum(p.SyncStatus))
	}
	return args, refs
}

type mqlAwsWorkspacesWorkspaceAgenticConfigurationInternal struct {
	cacheRegion            string
	cacheConnectorIds      []string
	cacheAgentPolicyId     string
	cacheWorkspacePolicyId string
}

func (a *mqlAwsWorkspacesWorkspaceAgenticConfiguration) connectors() ([]any, error) {
	return workspacesConnectorsById(a.MqlRuntime, a.cacheRegion, a.cacheConnectorIds)
}

func (a *mqlAwsWorkspacesWorkspaceAgenticConfiguration) agentEnforcedPolicy() (*mqlAwsWorkspacesAgentEnforcedPolicy, error) {
	return workspacesAgentPolicyById(a.MqlRuntime, a.cacheRegion, a.cacheAgentPolicyId, &a.AgentEnforcedPolicy)
}

func (a *mqlAwsWorkspacesWorkspaceAgenticConfiguration) workspaceEnforcedPolicy() (*mqlAwsWorkspacesWorkspaceEnforcedPolicy, error) {
	return workspacesWorkspacePolicyById(a.MqlRuntime, a.cacheRegion, a.cacheWorkspacePolicyId, &a.WorkspaceEnforcedPolicy)
}
