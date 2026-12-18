// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/openai/openai-go/v4"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// toStringMap converts an API string map into the shape a map[string]string
// schema field takes. A map the API left out stays nil so the field reads as
// null rather than as a map that was read and found empty.
func toStringMap(in map[string]string) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// stringMapData wraps an API string map for a map[string]string field, keeping
// an absent map null.
func stringMapData(in map[string]string) *llx.RawData {
	m := toStringMap(in)
	if m == nil {
		return llx.NilData
	}
	return llx.MapData(m, types.String)
}

// sortedKeys returns the keys of a string map in a stable order. Go randomizes
// map iteration, so a list built straight out of a map changes order between
// scans and the values read differently every time.
func sortedKeys(in map[string]string) []string {
	keys := make([]string, 0, len(in))
	for k := range in {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// parseRFC3339 reads an RFC 3339 timestamp the API reports as a string. An
// empty or unreadable value becomes nil so the field is null instead of a
// year-1 timestamp that would read as "expired long ago".
func parseRFC3339(s string) *time.Time {
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil
	}
	return &t
}

// nonZeroInt maps a zero count to nil. The Agents API sends null for a count
// that does not apply, which decodes to 0, and 0 is a meaningful number of
// concurrent subagents to claim when the real answer is "subagents are off".
func nonZeroInt(v int64) *int64 {
	if v == 0 {
		return nil
	}
	return &v
}

// openai.agent

// agentArgs builds the scalar resource args for an openai.agent. The tools
// collection is attached by newAgent, which needs a runtime to build it.
func agentArgs(a openai.Agent) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                   llx.StringData(a.ID),
		"id":                     llx.StringData(a.ID),
		"name":                   llx.StringDataPtr(emptyToNil(a.Name)),
		"model":                  llx.StringData(a.Model),
		"instructions":           llx.StringData(a.Instructions),
		"serviceTier":            llx.StringDataPtr(emptyToNil(string(a.ServiceTier))),
		"metadata":               stringMapData(a.Metadata),
		"multiAgentEnabled":      llx.BoolData(a.MultiAgent.Enabled),
		"maxConcurrentSubagents": llx.IntDataPtr(nonZeroInt(a.MultiAgent.MaxConcurrentSubagents)),
		"reasoningEffort":        llx.StringDataPtr(emptyToNil(string(a.Reasoning.Effort))),
		"reasoningSummary":       llx.StringDataPtr(emptyToNil(string(a.Reasoning.Summary))),
		"textVerbosity":          llx.StringDataPtr(emptyToNil(string(a.Text.Verbosity))),
		"createdAt":              llx.TimeDataPtr(unixToNullableTime(a.CreatedAt)),
		"updatedAt":              llx.TimeDataPtr(unixToNullableTime(a.UpdatedAt)),
	}
}

// agentToolArgs builds the resource args for one entry of an agent's tool
// list, together with the vault credential id the entry names. The list is a
// discriminated union, so every field that belongs to another variant is set
// to null: reporting "" or an empty list would claim a setting the tool does
// not carry.
//
// The mcp variant's request_metadata is deliberately left out. It is
// free-form, it travels with every request the agent makes to the server, and
// a token put there would be copied into scan results verbatim.
func agentToolArgs(agentID string, index int, t openai.PersistedAgentToolUnion) (map[string]*llx.RawData, string) {
	args := map[string]*llx.RawData{
		"__id":                 llx.StringData(agentID + "/tool/" + strconv.Itoa(index)),
		"type":                 llx.StringDataPtr(emptyToNil(t.Type)),
		"name":                 llx.NilData,
		"description":          llx.NilData,
		"parameters":           llx.NilData,
		"deferLoading":         llx.NilData,
		"async":                llx.NilData,
		"enabled":              llx.NilData,
		"serverLabel":          llx.NilData,
		"connectionOrigin":     llx.NilData,
		"allowedTools":         llx.NilData,
		"required":             llx.NilData,
		"transportType":        llx.NilData,
		"transportServerUrl":   llx.NilData,
		"transportHeaderNames": llx.NilData,
		"transportCommand":     llx.NilData,
		"transportArgs":        llx.NilData,
		"transportCwd":         llx.NilData,
		"transportEnvVars":     llx.NilData,
		"allowedDomains":       llx.NilData,
		"mode":                 llx.NilData,
		"contextSize":          llx.NilData,
		"instructions":         llx.NilData,
	}

	credentialID := ""

	switch t.Type {
	case "function":
		fn := t.AsFunction()
		args["name"] = llx.StringData(fn.Name)
		args["description"] = llx.StringData(fn.Description)
		args["parameters"] = llx.DictData(fn.Parameters)
		args["deferLoading"] = llx.BoolData(fn.DeferLoading)
		args["async"] = llx.BoolData(fn.Async)

	case "programmatic_tool_calling":
		ptc := t.AsProgrammaticToolCalling()
		args["enabled"] = llx.BoolData(ptc.Enabled)

	case "mcp":
		mcp := t.AsMcp()
		credentialID = mcp.CredentialID
		args["serverLabel"] = llx.StringData(mcp.ServerLabel)
		args["connectionOrigin"] = llx.StringDataPtr(emptyToNil(mcp.ConnectionOrigin))
		// an empty allowlist means every tool the server publishes is callable,
		// which is the finding, so it stays an empty list rather than null: a
		// check that counts the entries then fails instead of reading as
		// "nothing was measured"
		args["allowedTools"] = llx.ArrayData(convertStringSlice(mcp.AllowedTools), types.String)
		args["required"] = llx.BoolData(mcp.Required)
		args["transportType"] = llx.StringDataPtr(emptyToNil(mcp.Transport.Type))
		switch mcp.Transport.Type {
		case "http":
			http := mcp.Transport.AsHTTP()
			args["transportServerUrl"] = llx.StringData(http.ServerURL)
			// only the header names: a header value is the usual hiding place
			// for an API key, and the schema must not carry one
			args["transportHeaderNames"] = llx.ArrayData(convertStringSlice(sortedKeys(http.Headers)), types.String)
		case "stdio":
			stdio := mcp.Transport.AsStdio()
			args["transportCommand"] = llx.StringData(stdio.Command)
			args["transportArgs"] = llx.ArrayData(convertStringSlice(stdio.Args), types.String)
			args["transportCwd"] = llx.StringDataPtr(emptyToNil(stdio.Cwd))
			args["transportEnvVars"] = llx.ArrayData(convertStringSlice(stdio.EnvVars), types.String)
		}

	case "web_search":
		ws := t.AsWebSearch()
		// same reasoning as allowedTools: an unrestricted search is an empty
		// list, not an absence of measurement
		args["allowedDomains"] = llx.ArrayData(convertStringSlice(ws.AllowedDomains), types.String)
		args["mode"] = llx.StringDataPtr(emptyToNil(ws.Mode))
		args["contextSize"] = llx.StringDataPtr(emptyToNil(ws.ContextSize))

	case "memory":
		args["instructions"] = llx.StringData(t.AsMemory().Instructions)
	}

	return args, credentialID
}

// agentToolStoreIDs returns the memory or history store a tool names. Only
// the memory and history variants carry a store, and a memory tool without
// one creates a fresh store for every session, so both ids are empty for
// every other tool. The deprecated memory_store_id alias is not read.
func agentToolStoreIDs(t openai.PersistedAgentToolUnion) (memoryStoreID, historyStoreID string) {
	switch t.Type {
	case "memory":
		return t.AsMemory().StoreID, ""
	case "history":
		return "", t.AsHistory().StoreID
	}
	return "", ""
}

// newAgent builds an openai.agent along with the tools hanging off it.
func newAgent(runtime *plugin.Runtime, a openai.Agent) (plugin.Resource, error) {
	tools := make([]any, 0, len(a.Tools))
	for i := range a.Tools {
		toolArgs, credentialID := agentToolArgs(a.ID, i, a.Tools[i])
		mqlTool, err := CreateResource(runtime, "openai.agent.tool", toolArgs)
		if err != nil {
			return nil, err
		}
		tool := mqlTool.(*mqlOpenaiAgentTool)
		tool.cacheCredentialID = credentialID
		tool.cacheMemoryStoreID, tool.cacheHistoryStoreID = agentToolStoreIDs(a.Tools[i])
		tools = append(tools, mqlTool)
	}

	args := agentArgs(a)
	args["tools"] = llx.ArrayData(tools, types.Resource("openai.agent.tool"))
	res, err := CreateResource(runtime, "openai.agent", args)
	if err != nil {
		return nil, err
	}
	mqlAgent := res.(*mqlOpenaiAgent)
	env, envErr := a.DefaultEnvironment()
	mqlAgent.defaultEnvironment = readAgentDefaultEnvironment(env)
	if envErr != nil {
		mqlAgent.defaultEnvironmentErr = llx.MalformedData(fmt.Errorf("failed to read the default environment of agent %s: %w", a.ID, envErr))
	}
	return mqlAgent, nil
}

type mqlOpenaiAgentInternal struct {
	defaultEnvironment    agentDefaultEnvironment
	defaultEnvironmentErr error
}

// agentDefaultEnvironment is the environment an agent's sessions start in by
// default, with every block the API leaves out kept as nil. Only an
// openai_hosted environment carries blocks; a none environment has a type
// only.
type agentDefaultEnvironment struct {
	envType           *string
	networkPolicyType *string
	allowedDomains    []any
	npmPackages       []any
	pythonPackages    []any
	systemPackages    []any
	setupCommands     []any
	desktopEnabled    *bool
	containerSize     *string
	skills            []openai.AgentDefaultEnvironmentOpenAIHostedSkill
	hasNetwork        bool
	hasPackages       bool
	hasSetupCommands  bool
	hasSkills         bool
}

// readAgentDefaultEnvironment flattens the agent's default environment. The
// API sends null for a block the agent leaves to the session or the project
// (network, desktop, container size), for setup commands on a project agent,
// and for the skill list when any skill is a private inline archive, so each
// is read only when its JSON field carries a value. An empty list there is a
// real setting (no packages, no allowed domains) and is kept as one.
func readAgentDefaultEnvironment(env *openai.AgentDefaultEnvironmentUnion) agentDefaultEnvironment {
	var res agentDefaultEnvironment
	if env == nil {
		return res
	}
	res.envType = emptyToNil(env.Type)
	if env.Type != "openai_hosted" {
		return res
	}

	h := env.AsOpenAIHosted()
	res.containerSize = emptyToNil(h.ContainerSize)
	if h.JSON.Network.Valid() {
		res.hasNetwork = true
		res.networkPolicyType = emptyToNil(h.Network.Access)
		res.allowedDomains = convertStringSlice(h.Network.AllowedDomains)
	}
	if h.JSON.Desktop.Valid() {
		enabled := h.Desktop.Enabled
		res.desktopEnabled = &enabled
	}
	if h.JSON.Packages.Valid() {
		res.hasPackages = true
		res.npmPackages = convertStringSlice(h.Packages.Npm)
		res.pythonPackages = convertStringSlice(h.Packages.Python)
		res.systemPackages = convertStringSlice(h.Packages.System)
	}
	if h.JSON.SetupCommands.Valid() {
		res.hasSetupCommands = true
		res.setupCommands = make([]any, 0, len(h.SetupCommands))
		for _, c := range h.SetupCommands {
			res.setupCommands = append(res.setupCommands, map[string]any{
				"command": c.Command,
				"cwd":     c.Cwd,
			})
		}
	}
	if h.JSON.Skills.Valid() {
		res.hasSkills = true
		res.skills = h.Skills
	}
	return res
}

func (r *mqlOpenaiAgent) defaultEnvironmentType() (string, error) {
	if r.defaultEnvironmentErr != nil {
		return "", r.defaultEnvironmentErr
	}
	if r.defaultEnvironment.envType == nil {
		r.DefaultEnvironmentType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *r.defaultEnvironment.envType, nil
}

func (r *mqlOpenaiAgent) defaultEnvironmentNetworkPolicyType() (string, error) {
	if r.defaultEnvironmentErr != nil {
		return "", r.defaultEnvironmentErr
	}
	if r.defaultEnvironment.networkPolicyType == nil {
		r.DefaultEnvironmentNetworkPolicyType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *r.defaultEnvironment.networkPolicyType, nil
}

func (r *mqlOpenaiAgent) defaultEnvironmentNetworkPolicyAllowedDomains() ([]any, error) {
	if r.defaultEnvironmentErr != nil {
		return nil, r.defaultEnvironmentErr
	}
	if !r.defaultEnvironment.hasNetwork {
		r.DefaultEnvironmentNetworkPolicyAllowedDomains.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return r.defaultEnvironment.allowedDomains, nil
}

// defaultEnvironmentPackages returns one package list, null when the default
// environment carries no packages block.
func (r *mqlOpenaiAgent) defaultEnvironmentPackages(field *plugin.TValue[[]any], list []any) ([]any, error) {
	if r.defaultEnvironmentErr != nil {
		return nil, r.defaultEnvironmentErr
	}
	if !r.defaultEnvironment.hasPackages {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return list, nil
}

func (r *mqlOpenaiAgent) defaultEnvironmentNpmPackages() ([]any, error) {
	return r.defaultEnvironmentPackages(&r.DefaultEnvironmentNpmPackages, r.defaultEnvironment.npmPackages)
}

func (r *mqlOpenaiAgent) defaultEnvironmentPythonPackages() ([]any, error) {
	return r.defaultEnvironmentPackages(&r.DefaultEnvironmentPythonPackages, r.defaultEnvironment.pythonPackages)
}

func (r *mqlOpenaiAgent) defaultEnvironmentSystemPackages() ([]any, error) {
	return r.defaultEnvironmentPackages(&r.DefaultEnvironmentSystemPackages, r.defaultEnvironment.systemPackages)
}

func (r *mqlOpenaiAgent) defaultEnvironmentSetupCommands() ([]any, error) {
	if r.defaultEnvironmentErr != nil {
		return nil, r.defaultEnvironmentErr
	}
	if !r.defaultEnvironment.hasSetupCommands {
		r.DefaultEnvironmentSetupCommands.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return r.defaultEnvironment.setupCommands, nil
}

func (r *mqlOpenaiAgent) defaultEnvironmentDesktopEnabled() (bool, error) {
	if r.defaultEnvironmentErr != nil {
		return false, r.defaultEnvironmentErr
	}
	if r.defaultEnvironment.desktopEnabled == nil {
		r.DefaultEnvironmentDesktopEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *r.defaultEnvironment.desktopEnabled, nil
}

func (r *mqlOpenaiAgent) defaultEnvironmentContainerSize() (string, error) {
	if r.defaultEnvironmentErr != nil {
		return "", r.defaultEnvironmentErr
	}
	if r.defaultEnvironment.containerSize == nil {
		r.DefaultEnvironmentContainerSize.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *r.defaultEnvironment.containerSize, nil
}

func (r *mqlOpenaiAgent) defaultEnvironmentSkills() ([]any, error) {
	if r.defaultEnvironmentErr != nil {
		return nil, r.defaultEnvironmentErr
	}
	if !r.defaultEnvironment.hasSkills {
		r.DefaultEnvironmentSkills.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	skills := make([]any, 0, len(r.defaultEnvironment.skills))
	for i, s := range r.defaultEnvironment.skills {
		skillArgs, skillID := sandboxSkillArgs(r.Id.Data+"/defaultEnvironment", i, string(s.Type), s.SkillID, s.Version, "", "")
		mqlSkill, err := newSandboxSkill(r.MqlRuntime, skillArgs, skillID)
		if err != nil {
			return nil, err
		}
		skills = append(skills, mqlSkill)
	}
	return skills, nil
}

func (r *mqlOpenai) agents() ([]any, error) {
	conn := openaiConn(r.MqlRuntime)
	client, err := dataPlaneClient(conn, "openai.agents")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}
	ctx := context.Background()

	var res []any
	err = walkPages(
		client.Beta.Agents.ListAutoPaging(ctx, openai.BetaAgentListParams{}),
		func(a openai.Agent) string { return a.ID },
		func(a openai.Agent) error {
			mqlAgent, err := newAgent(r.MqlRuntime, a)
			if err != nil {
				return err
			}
			res = append(res, mqlAgent)
			return nil
		})
	if err != nil {
		if !plugin.StructuredErrors() && isAccessDenied(err) {
			return []any{}, nil
		}
		return nil, classifyError(fmt.Errorf("failed to list agents: %w", err))
	}
	return res, nil
}

func initOpenaiAgent(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	agentID, ok := stringArg(args, "id")
	if !ok {
		return args, nil, nil
	}

	conn := openaiConn(runtime)
	client, err := dataPlaneClient(conn, "openai.agent")
	if err != nil {
		return nil, nil, err
	}
	if client == nil {
		return nil, nil, fmt.Errorf("cannot fetch agent %s: no project API key configured", agentID)
	}
	a, err := client.Beta.Agents.Get(context.Background(), agentID)
	if err != nil {
		// returning (args, nil, nil) here would build a husk carrying nothing
		// but the id, and every field on it would read as a primitive with no
		// type information rather than naming the failure
		return nil, nil, fmt.Errorf("failed to get agent %s: %w", agentID, err)
	}

	mqlAgent, err := newAgent(runtime, *a)
	if err != nil {
		return nil, nil, err
	}
	return nil, mqlAgent, nil
}

// openai.vault

// mapVault builds the resource args for an openai.vault. Both the collection
// path and the single-object init share it so the two paths cannot diverge.
func mapVault(v openai.Vault) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":      llx.StringData(v.ID),
		"id":        llx.StringData(v.ID),
		"name":      llx.StringDataPtr(emptyToNil(v.Name)),
		"metadata":  stringMapData(v.Metadata),
		"createdAt": llx.TimeDataPtr(unixToNullableTime(v.CreatedAt)),
	}
}

func (r *mqlOpenai) vaults() ([]any, error) {
	conn := openaiConn(r.MqlRuntime)
	client, err := dataPlaneClient(conn, "openai.vaults")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}
	ctx := context.Background()

	var res []any
	err = walkPages(
		client.Beta.Agents.Vaults.ListAutoPaging(ctx, openai.BetaAgentVaultListParams{}),
		func(v openai.Vault) string { return v.ID },
		func(v openai.Vault) error {
			mqlVault, err := CreateResource(r.MqlRuntime, "openai.vault", mapVault(v))
			if err != nil {
				return err
			}
			res = append(res, mqlVault)
			return nil
		})
	if err != nil {
		if !plugin.StructuredErrors() && isAccessDenied(err) {
			return []any{}, nil
		}
		return nil, classifyError(fmt.Errorf("failed to list vaults: %w", err))
	}
	return res, nil
}

func initOpenaiVault(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	vaultID, ok := stringArg(args, "id")
	if !ok {
		return args, nil, nil
	}

	conn := openaiConn(runtime)
	client, err := dataPlaneClient(conn, "openai.vault")
	if err != nil {
		return nil, nil, err
	}
	if client == nil {
		return nil, nil, fmt.Errorf("cannot fetch vault %s: no project API key configured", vaultID)
	}
	v, err := client.Beta.Agents.Vaults.Get(context.Background(), vaultID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get vault %s: %w", vaultID, err)
	}
	return mapVault(*v), nil, nil
}

// openai.vault.credential

type mqlOpenaiVaultCredentialInternal struct {
	cacheVaultID string
}

// credentialVaultID returns the vault a credential belongs to. An entry that
// leaves vault_id out still belongs to the vault it was listed from, and
// falling back keeps the resource key whole: without it the key would start at
// "/", and two vaults each holding a credential of that id would collide on it
// so the second one would report the first one's values.
func credentialVaultID(c openai.Credential, parentVaultID string) string {
	if c.VaultID != "" {
		return c.VaultID
	}
	return parentVaultID
}

// mapCredential builds the resource args for an openai.vault.credential.
//
// The auth block is a discriminated union over mcp_oauth and static_bearer.
// Only its non-secret half is carried across: the API documents that tokens
// and client secrets are never returned in a response, and nothing here copies
// a raw response body into a dict, so no key the API may add later can reach a
// scan result without someone naming it first.
func mapCredential(c openai.Credential, parentVaultID string) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		// a credential id is unique to its vault, and the credential is only
		// reachable through one, so the vault is part of the key
		"__id":                         llx.StringData(credentialVaultID(c, parentVaultID) + "/" + c.ID),
		"id":                           llx.StringData(c.ID),
		"name":                         llx.StringData(c.Name),
		"authType":                     llx.StringDataPtr(emptyToNil(c.Auth.Type)),
		"mcpServerUrl":                 llx.StringDataPtr(emptyToNil(c.Auth.McpServerURL)),
		"expiresAt":                    llx.TimeDataPtr(parseRFC3339(c.Auth.ExpiresAt)),
		"refreshClientId":              llx.StringDataPtr(emptyToNil(c.Auth.Refresh.ClientID)),
		"refreshTokenEndpoint":         llx.StringDataPtr(emptyToNil(c.Auth.Refresh.TokenEndpoint)),
		"refreshScope":                 llx.StringDataPtr(emptyToNil(c.Auth.Refresh.Scope)),
		"refreshResource":              llx.StringDataPtr(emptyToNil(c.Auth.Refresh.Resource)),
		"refreshTokenEndpointAuthType": llx.StringDataPtr(emptyToNil(c.Auth.Refresh.TokenEndpointAuth.Type)),
		"secretName":                   llx.NilData,
		"networkingType":               llx.NilData,
		"networkingAllowedHosts":       llx.NilData,
		"metadata":                     stringMapData(c.Metadata),
		"createdAt":                    llx.TimeDataPtr(unixToNullableTime(c.CreatedAt)),
		"updatedAt":                    llx.TimeDataPtr(unixToNullableTime(c.UpdatedAt)),
	}

	// an environment_variable credential names the sandbox variable that
	// receives a placeholder and the hosts the proxy substitutes the secret
	// for; the secret itself is never in the response
	if c.Auth.Type == "environment_variable" {
		args["secretName"] = llx.StringDataPtr(emptyToNil(c.Auth.SecretName))
		args["networkingType"] = llx.StringDataPtr(emptyToNil(c.Auth.Networking.Type))
		if c.Auth.Networking.Type == "limited" {
			args["networkingAllowedHosts"] = llx.ArrayData(convertStringSlice(c.Auth.Networking.AllowedHosts), types.String)
		}
	}
	return args
}

func (r *mqlOpenaiVault) credentials() ([]any, error) {
	conn := openaiConn(r.MqlRuntime)
	client, err := dataPlaneClient(conn, "openai.vault.credentials")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}
	ctx := context.Background()

	vaultID := r.Id.Data
	var res []any
	err = walkPages(
		client.Beta.Agents.Vaults.Credentials.ListAutoPaging(ctx, vaultID, openai.BetaAgentVaultCredentialListParams{}),
		func(c openai.Credential) string { return c.ID },
		func(c openai.Credential) error {
			mqlCred, err := CreateResource(r.MqlRuntime, "openai.vault.credential", mapCredential(c, vaultID))
			if err != nil {
				return err
			}
			mqlCred.(*mqlOpenaiVaultCredential).cacheVaultID = credentialVaultID(c, vaultID)
			res = append(res, mqlCred)
			return nil
		})
	if err != nil {
		if !plugin.StructuredErrors() && isAccessDenied(err) {
			return []any{}, nil
		}
		return nil, classifyError(fmt.Errorf("failed to list credentials in vault %s: %w", vaultID, err))
	}
	return res, nil
}

func (r *mqlOpenaiVaultCredential) vault() (*mqlOpenaiVault, error) {
	v, err := resolveVault(r.MqlRuntime, r.cacheVaultID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		r.Vault.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return v, nil
}

// openaiVaultList returns the project vault collection through the openai
// resource so the underlying list call is made once per scan.
func openaiVaultList(runtime *plugin.Runtime) ([]any, error) {
	root, err := openaiRoot(runtime)
	if err != nil {
		return nil, err
	}
	vaults := root.GetVaults()
	if vaults.Error != nil {
		return nil, vaults.Error
	}
	return vaults.Data, nil
}

// resolveVault finds the vault with the given id in the project vault list.
// A miss is (nil, nil) for the caller to null, because a credential can name a
// vault the key reading it is not allowed to list.
func resolveVault(runtime *plugin.Runtime, vaultID string) (*mqlOpenaiVault, error) {
	if vaultID == "" {
		return nil, nil
	}
	vaults, err := openaiVaultList(runtime)
	if err != nil {
		return nil, err
	}
	for i := range vaults {
		v, ok := vaults[i].(*mqlOpenaiVault)
		if ok && v.Id.Data == vaultID {
			return v, nil
		}
	}
	return nil, nil
}

// resolveVaultCredential finds the credential with the given id by scanning the
// credentials of every vault in the project. Resolving through the cached
// collections keeps a reference from costing a get per referring tool: the
// vault list is read once and each vault's credential list once, no matter how
// many agents point at them.
func resolveVaultCredential(runtime *plugin.Runtime, credentialID string) (*mqlOpenaiVaultCredential, error) {
	if credentialID == "" {
		return nil, nil
	}
	vaults, err := openaiVaultList(runtime)
	if err != nil {
		return nil, err
	}
	for i := range vaults {
		v, ok := vaults[i].(*mqlOpenaiVault)
		if !ok {
			continue
		}
		creds := v.GetCredentials()
		if creds.Error != nil {
			return nil, creds.Error
		}
		for j := range creds.Data {
			c, ok := creds.Data[j].(*mqlOpenaiVaultCredential)
			if ok && c.Id.Data == credentialID {
				return c, nil
			}
		}
	}
	return nil, nil
}

// openai.agent.tool

type mqlOpenaiAgentToolInternal struct {
	cacheCredentialID   string
	cacheMemoryStoreID  string
	cacheHistoryStoreID string
}

func (r *mqlOpenaiAgentTool) memoryStore() (*mqlOpenaiMemoryStore, error) {
	s, err := resolveMemoryStore(r.MqlRuntime, r.cacheMemoryStoreID)
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.MemoryStore.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return s, nil
}

func (r *mqlOpenaiAgentTool) historyStore() (*mqlOpenaiHistoryStore, error) {
	s, err := resolveHistoryStore(r.MqlRuntime, r.cacheHistoryStoreID)
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.HistoryStore.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return s, nil
}

func (r *mqlOpenaiAgentTool) credential() (*mqlOpenaiVaultCredential, error) {
	c, err := resolveVaultCredential(r.MqlRuntime, r.cacheCredentialID)
	if err != nil {
		return nil, err
	}
	if c == nil {
		r.Credential.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return c, nil
}

// openai.environmentTemplate

// environmentTemplateArgs builds the scalar resource args for an
// openai.environmentTemplate. The skill and file collections are attached by
// newEnvironmentTemplate, which needs a runtime to build them.
func environmentTemplateArgs(t openai.EnvironmentTemplate) map[string]*llx.RawData {
	// a template with no network block at all has no policy to report, and an
	// empty allowlist there would read as "restricted to nothing"
	networkPolicyType := llx.NilData
	allowedDomains := llx.NilData
	if t.JSON.Network.Valid() {
		networkPolicyType = llx.StringDataPtr(emptyToNil(t.Network.Access))
		allowedDomains = llx.ArrayData(convertStringSlice(t.Network.AllowedDomains), types.String)
	}

	plugins := make(map[string]string, len(t.Plugins))
	for _, p := range t.Plugins {
		plugins[p.Name] = p.Description
	}

	return map[string]*llx.RawData{
		"__id":                        llx.StringData(t.ID),
		"id":                          llx.StringData(t.ID),
		"name":                        llx.StringDataPtr(emptyToNil(t.Name)),
		"networkPolicyType":           networkPolicyType,
		"networkPolicyAllowedDomains": allowedDomains,
		"capabilityDirectories":       llx.ArrayData(convertStringSlice(t.CapabilityDirectories), types.String),
		"npmPackages":                 llx.ArrayData(convertStringSlice(t.Packages.Npm), types.String),
		"pythonPackages":              llx.ArrayData(convertStringSlice(t.Packages.Python), types.String),
		"systemPackages":              llx.ArrayData(convertStringSlice(t.Packages.System), types.String),
		"plugins":                     llx.MapData(toStringMap(plugins), types.String),
		"createdAt":                   llx.TimeDataPtr(unixToNullableTime(t.CreatedAt)),
		"updatedAt":                   llx.TimeDataPtr(unixToNullableTime(t.UpdatedAt)),
	}
}

// environmentTemplateSkillArgs builds the resource args for one entry of a
// template's skill list, together with the skill id a skill_reference entry
// names.
func environmentTemplateSkillArgs(templateID string, index int, s openai.EnvironmentTemplateSkillUnion) (map[string]*llx.RawData, string) {
	return sandboxSkillArgs(templateID, index, s.Type, s.SkillID, s.Version, s.Name, s.Description)
}

// sandboxSkillArgs builds the resource args for one skill placed in an agent
// sandbox, together with the skill id a skill_reference entry names. Templates
// and automations both carry this list, as differently named SDK types with
// the same fields, so each passes the flat union fields in. An inline skill
// carries a name and description of its own and names no project skill.
func sandboxSkillArgs(ownerID string, index int, typ, skillID, version, name, description string) (map[string]*llx.RawData, string) {
	args := map[string]*llx.RawData{
		"__id":        llx.StringData(ownerID + "/skill/" + strconv.Itoa(index)),
		"type":        llx.StringDataPtr(emptyToNil(typ)),
		"version":     llx.NilData,
		"name":        llx.NilData,
		"description": llx.NilData,
	}

	refID := ""
	switch typ {
	case "skill_reference":
		refID = skillID
		args["version"] = llx.StringDataPtr(emptyToNil(version))
	case "inline":
		args["name"] = llx.StringData(name)
		args["description"] = llx.StringData(description)
	}
	return args, refID
}

// environmentTemplateFileArgs builds the resource args for one entry of a
// template's file list, together with the uploaded file id a file_id entry
// names.
func environmentTemplateFileArgs(templateID string, index int, f openai.EnvironmentTemplateFileUnion) (map[string]*llx.RawData, string) {
	return sandboxFileArgs(templateID, index, f.Type, f.Path, f.FileID, f.SizeBytes)
}

// sandboxFileArgs builds the resource args for one file placed in an agent
// sandbox, together with the uploaded file id a file_id entry names. An inline
// file carries its contents with the template or automation and reports only
// a size.
func sandboxFileArgs(ownerID string, index int, typ, path, fileID string, sizeBytes int64) (map[string]*llx.RawData, string) {
	args := map[string]*llx.RawData{
		"__id":      llx.StringData(ownerID + "/file/" + strconv.Itoa(index)),
		"path":      llx.StringData(path),
		"type":      llx.StringDataPtr(emptyToNil(typ)),
		"sizeBytes": llx.NilData,
	}

	refID := ""
	switch typ {
	case "file_id":
		refID = fileID
	case "inline":
		args["sizeBytes"] = llx.IntData(sizeBytes)
	}
	return args, refID
}

// newSandboxSkill creates one openai.environmentTemplate.skill and remembers
// the project skill it names for the skill accessor.
func newSandboxSkill(runtime *plugin.Runtime, args map[string]*llx.RawData, skillID string) (plugin.Resource, error) {
	res, err := CreateResource(runtime, "openai.environmentTemplate.skill", args)
	if err != nil {
		return nil, err
	}
	res.(*mqlOpenaiEnvironmentTemplateSkill).cacheSkillID = skillID
	return res, nil
}

// newSandboxFile creates one openai.environmentTemplate.file and remembers the
// uploaded file it names for the file accessor.
func newSandboxFile(runtime *plugin.Runtime, args map[string]*llx.RawData, fileID string) (plugin.Resource, error) {
	res, err := CreateResource(runtime, "openai.environmentTemplate.file", args)
	if err != nil {
		return nil, err
	}
	res.(*mqlOpenaiEnvironmentTemplateFile).cacheFileID = fileID
	return res, nil
}

// newEnvironmentTemplate builds an openai.environmentTemplate along with the
// skills and files placed in the sandbox it provisions.
func newEnvironmentTemplate(runtime *plugin.Runtime, t openai.EnvironmentTemplate) (plugin.Resource, error) {
	skills := make([]any, 0, len(t.Skills))
	for i := range t.Skills {
		skillArgs, skillID := environmentTemplateSkillArgs(t.ID, i, t.Skills[i])
		mqlSkill, err := newSandboxSkill(runtime, skillArgs, skillID)
		if err != nil {
			return nil, err
		}
		skills = append(skills, mqlSkill)
	}

	files := make([]any, 0, len(t.Files))
	for i := range t.Files {
		fileArgs, fileID := environmentTemplateFileArgs(t.ID, i, t.Files[i])
		mqlFile, err := newSandboxFile(runtime, fileArgs, fileID)
		if err != nil {
			return nil, err
		}
		files = append(files, mqlFile)
	}

	args := environmentTemplateArgs(t)
	args["skills"] = llx.ArrayData(skills, types.Resource("openai.environmentTemplate.skill"))
	args["files"] = llx.ArrayData(files, types.Resource("openai.environmentTemplate.file"))
	return CreateResource(runtime, "openai.environmentTemplate", args)
}

func (r *mqlOpenai) environmentTemplates() ([]any, error) {
	conn := openaiConn(r.MqlRuntime)
	client, err := dataPlaneClient(conn, "openai.environmentTemplates")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}
	ctx := context.Background()

	var res []any
	err = walkPages(
		client.Beta.Agents.Environments.Templates.ListAutoPaging(ctx, openai.BetaAgentEnvironmentTemplateListParams{}),
		func(t openai.EnvironmentTemplate) string { return t.ID },
		func(t openai.EnvironmentTemplate) error {
			mqlTemplate, err := newEnvironmentTemplate(r.MqlRuntime, t)
			if err != nil {
				return err
			}
			res = append(res, mqlTemplate)
			return nil
		})
	if err != nil {
		if !plugin.StructuredErrors() && isAccessDenied(err) {
			return []any{}, nil
		}
		return nil, classifyError(fmt.Errorf("failed to list environment templates: %w", err))
	}
	return res, nil
}

func initOpenaiEnvironmentTemplate(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	templateID, ok := stringArg(args, "id")
	if !ok {
		return args, nil, nil
	}

	conn := openaiConn(runtime)
	client, err := dataPlaneClient(conn, "openai.environmentTemplate")
	if err != nil {
		return nil, nil, err
	}
	if client == nil {
		return nil, nil, fmt.Errorf("cannot fetch environment template %s: no project API key configured", templateID)
	}
	t, err := client.Beta.Agents.Environments.Templates.Get(context.Background(), templateID)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to get environment template %s: %w", templateID, err)
	}

	mqlTemplate, err := newEnvironmentTemplate(runtime, *t)
	if err != nil {
		return nil, nil, err
	}
	return nil, mqlTemplate, nil
}

// openai.environmentTemplate.skill

type mqlOpenaiEnvironmentTemplateSkillInternal struct {
	cacheSkillID string
}

func (r *mqlOpenaiEnvironmentTemplateSkill) skill() (*mqlOpenaiSkill, error) {
	s, err := resolveSkill(r.MqlRuntime, r.cacheSkillID)
	if err != nil {
		return nil, err
	}
	if s == nil {
		r.Skill.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return s, nil
}

// openaiSkillList returns the project skill collection through the openai
// resource so the underlying list call is made once per scan.
func openaiSkillList(runtime *plugin.Runtime) ([]any, error) {
	root, err := openaiRoot(runtime)
	if err != nil {
		return nil, err
	}
	skills := root.GetSkills()
	if skills.Error != nil {
		return nil, skills.Error
	}
	return skills.Data, nil
}

// resolveSkill finds the registered skill with the given id in the project
// skill list. A template outlives the skill it names, so a miss is (nil, nil)
// for the caller to null rather than an error that would take the whole
// template collection down with it.
func resolveSkill(runtime *plugin.Runtime, skillID string) (*mqlOpenaiSkill, error) {
	if skillID == "" {
		return nil, nil
	}
	skills, err := openaiSkillList(runtime)
	if err != nil {
		return nil, err
	}
	for i := range skills {
		s, ok := skills[i].(*mqlOpenaiSkill)
		if ok && s.Id.Data == skillID {
			return s, nil
		}
	}
	return nil, nil
}

// openai.environmentTemplate.file

type mqlOpenaiEnvironmentTemplateFileInternal struct {
	cacheFileID string
}

func (r *mqlOpenaiEnvironmentTemplateFile) file() (*mqlOpenaiFile, error) {
	if r.cacheFileID == "" {
		r.File.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	f, err := resolveFile(r.MqlRuntime, r.cacheFileID)
	if err != nil {
		return nil, err
	}
	if f == nil {
		r.File.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return f, nil
}
