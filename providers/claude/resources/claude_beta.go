// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// claude.agent

type mqlClaudeAgentInternal struct {
	cacheSubagentIDs []string
}

func (r *mqlClaude) agents() ([]any, error) {
	c := conn(r.MqlRuntime)
	client := c.Client()

	pager := client.Beta.Agents.ListAutoPaging(context.Background(), anthropic.BetaAgentListParams{})

	var res []any
	for pager.Next() {
		a := pager.Current()

		skills, err := agentSkills(r.MqlRuntime, a.ID, a.Skills)
		if err != nil {
			return nil, err
		}
		toolsets, customTools, err := agentTools(r.MqlRuntime, a.ID, a.Tools)
		if err != nil {
			return nil, err
		}

		mcpServers := make(map[string]any, len(a.MCPServers))
		for _, server := range a.MCPServers {
			mcpServers[server.Name] = server.URL
		}

		// The roster mixes agent references, which name another managed
		// agent, with advisors, which only name a model.
		var subagentIDs []string
		advisorModels := []any{}
		for _, entry := range a.Multiagent.Agents {
			switch entry.Type {
			case "agent":
				subagentIDs = append(subagentIDs, entry.ID)
			case "advisor":
				advisorModels = append(advisorModels, entry.Model)
			}
		}

		mqlAgent, err := CreateResource(r.MqlRuntime, "claude.agent", map[string]*llx.RawData{
			"__id":                  llx.StringData(a.ID),
			"id":                    llx.StringData(a.ID),
			"name":                  llx.StringData(a.Name),
			"description":           llx.StringData(a.Description),
			"system":                llx.StringData(a.System),
			"model":                 llx.StringData(string(a.Model.ID)),
			"modelEffort":           llx.StringData(a.Model.Effort.Type),
			"modelInferenceGeo":     llx.StringData(a.Model.InferenceGeo),
			"modelSpeed":            llx.StringData(string(a.Model.Speed)),
			"metadata":              llx.MapData(toInterfaceMap(a.Metadata), types.String),
			"executionIdentityType": llx.StringDataPtr(nullableString(a.ExecutionIdentity.Type)),
			"executionRoleArn":      executionRoleArn(a.ExecutionIdentity.Type, a.ExecutionIdentity.RoleARN),
			"mcpServers":            llx.MapData(mcpServers, types.String),
			"skills":                llx.ArrayData(skills, types.Resource("claude.agent.skill")),
			"toolsets":              llx.ArrayData(toolsets, types.Resource("claude.agent.toolset")),
			"customTools":           llx.ArrayData(customTools, types.Resource("claude.agent.customTool")),
			"multiagentType":        llx.StringData(string(a.Multiagent.Type)),
			"advisorModels":         llx.ArrayData(advisorModels, types.String),
			"version":               llx.IntData(a.Version),
			"createdAt":             llx.TimeDataPtr(nullableTime(a.CreatedAt)),
			"updatedAt":             llx.TimeDataPtr(nullableTime(a.UpdatedAt)),
			"archivedAt":            llx.TimeDataPtr(nullableTime(a.ArchivedAt)),
			"type":                  llx.StringData(string(a.Type)),
		})
		if err != nil {
			return nil, err
		}

		mqlAgent.(*mqlClaudeAgent).cacheSubagentIDs = subagentIDs

		res = append(res, mqlAgent)
	}
	if err := pager.Err(); err != nil {
		return nil, fmt.Errorf("listing agents: %w", err)
	}

	return res, nil
}

func (r *mqlClaudeAgent) subagents() ([]any, error) {
	res := []any{}
	if len(r.cacheSubagentIDs) == 0 {
		return res, nil
	}

	agents, err := claudeChildren(r.MqlRuntime, (*mqlClaude).GetAgents)
	if err != nil {
		return nil, err
	}

	for _, id := range r.cacheSubagentIDs {
		if agent, ok := findByID[*mqlClaudeAgent](agents, id); ok {
			res = append(res, agent)
		}
	}

	return res, nil
}

type mqlClaudeAgentSkillInternal struct {
	cacheSkillID string
}

func agentSkills(runtime *plugin.Runtime, agentID string, skills []anthropic.BetaManagedAgentsAgentSkillUnion) ([]any, error) {
	res := make([]any, 0, len(skills))
	for _, s := range skills {
		mqlSkill, err := CreateResource(runtime, "claude.agent.skill", map[string]*llx.RawData{
			"__id":    llx.StringData(agentID + "/skill/" + s.SkillID + "/" + s.Version),
			"source":  llx.StringData(s.Type),
			"version": llx.StringData(s.Version),
		})
		if err != nil {
			return nil, err
		}

		mqlSkill.(*mqlClaudeAgentSkill).cacheSkillID = s.SkillID

		res = append(res, mqlSkill)
	}
	return res, nil
}

func (r *mqlClaudeAgentSkill) skill() (*mqlClaudeSkill, error) {
	skill, ok, err := lookupClaudeChild[*mqlClaudeSkill](r.MqlRuntime, r.cacheSkillID, (*mqlClaude).GetSkills)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Skill.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return skill, nil
}

// agentTools splits the agent's tool entries into toolsets, which carry a
// default permission policy and the tools configured under it, and custom
// tools, which are declared inline on the agent with a policy of their own.
func agentTools(runtime *plugin.Runtime, agentID string, entries []anthropic.BetaManagedAgentsAgentToolUnion) ([]any, []any, error) {
	toolsets := []any{}
	customTools := []any{}

	for i, entry := range entries {
		switch entry.Type {
		case "agent_toolset_20260401":
			toolset := entry.AsAgentToolset20260401()

			spec := toolsetSpec{
				toolsetType:    string(toolset.Type),
				defaultEnabled: toolset.DefaultConfig.Enabled,
				defaultPolicy:  toolset.DefaultConfig.PermissionPolicy.Type,
				tools:          make([]toolSpec, 0, len(toolset.Configs)),
			}
			for _, cfg := range toolset.Configs {
				spec.tools = append(spec.tools, toolSpec{name: string(cfg.Name), enabled: cfg.Enabled, permissionPolicy: cfg.PermissionPolicy.Type})
			}

			mqlToolset, err := newToolset(runtime, agentID, i, spec)
			if err != nil {
				return nil, nil, err
			}
			toolsets = append(toolsets, mqlToolset)

		case "mcp_toolset":
			toolset := entry.AsMCPToolset()

			spec := toolsetSpec{
				toolsetType:    string(toolset.Type),
				mcpServerName:  toolset.MCPServerName,
				defaultEnabled: toolset.DefaultConfig.Enabled,
				defaultPolicy:  toolset.DefaultConfig.PermissionPolicy.Type,
				tools:          make([]toolSpec, 0, len(toolset.Configs)),
			}
			for _, cfg := range toolset.Configs {
				spec.tools = append(spec.tools, toolSpec{name: cfg.Name, enabled: cfg.Enabled, permissionPolicy: cfg.PermissionPolicy.Type})
			}

			mqlToolset, err := newToolset(runtime, agentID, i, spec)
			if err != nil {
				return nil, nil, err
			}
			toolsets = append(toolsets, mqlToolset)

		case "custom":
			tool := entry.AsCustom()

			inputSchema, err := rawJSONToDict(tool.InputSchema.RawJSON())
			if err != nil {
				return nil, nil, fmt.Errorf("parsing input schema of custom tool %q: %w", tool.Name, err)
			}

			mqlTool, err := CreateResource(runtime, "claude.agent.customTool", map[string]*llx.RawData{
				"__id":             llx.StringData(agentID + "/customTool/" + tool.Name),
				"name":             llx.StringData(tool.Name),
				"description":      llx.StringData(tool.Description),
				"inputSchema":      llx.DictData(inputSchema),
				"permissionPolicy": llx.StringDataPtr(nullableString(tool.PermissionPolicy.Type)),
			})
			if err != nil {
				return nil, nil, err
			}
			customTools = append(customTools, mqlTool)
		}
	}

	return toolsets, customTools, nil
}

// toolSpec is one tool's configuration, normalized across the built-in and MCP
// toolset variants, which carry the same three values under different types.
type toolSpec struct {
	name             string
	enabled          bool
	permissionPolicy string
}

// toolsetSpec is a toolset's configuration, likewise normalized. mcpServerName
// stays empty for a built-in toolset, which has no server behind it.
type toolsetSpec struct {
	toolsetType    string
	mcpServerName  string
	defaultEnabled bool
	defaultPolicy  string
	tools          []toolSpec
}

func newToolset(runtime *plugin.Runtime, agentID string, toolsetIndex int, spec toolsetSpec) (plugin.Resource, error) {
	toolsetID := agentID + "/toolset/" + strconv.Itoa(toolsetIndex)

	tools := make([]any, 0, len(spec.tools))
	for _, tool := range spec.tools {
		mqlTool, err := CreateResource(runtime, "claude.agent.toolset.tool", map[string]*llx.RawData{
			"__id":             llx.StringData(toolsetID + "/" + tool.name),
			"name":             llx.StringData(tool.name),
			"enabled":          llx.BoolData(tool.enabled),
			"permissionPolicy": llx.StringData(tool.permissionPolicy),
		})
		if err != nil {
			return nil, err
		}
		tools = append(tools, mqlTool)
	}

	return CreateResource(runtime, "claude.agent.toolset", map[string]*llx.RawData{
		"__id":                    llx.StringData(toolsetID),
		"type":                    llx.StringData(spec.toolsetType),
		"mcpServerName":           llx.StringData(spec.mcpServerName),
		"defaultEnabled":          llx.BoolData(spec.defaultEnabled),
		"defaultPermissionPolicy": llx.StringData(spec.defaultPolicy),
		"tools":                   llx.ArrayData(tools, types.Resource("claude.agent.toolset.tool")),
	})
}

// claude.environment

func (r *mqlClaude) environments() ([]any, error) {
	c := conn(r.MqlRuntime)
	client := c.Client()

	pager := client.Beta.Environments.ListAutoPaging(context.Background(), anthropic.BetaEnvironmentListParams{})

	var res []any
	for pager.Next() {
		e := pager.Current()

		createdAt, err := parseTime(e.CreatedAt)
		if err != nil {
			return nil, fmt.Errorf("parsing environment createdAt: %w", err)
		}
		updatedAt, err := parseTime(e.UpdatedAt)
		if err != nil {
			return nil, fmt.Errorf("parsing environment updatedAt: %w", err)
		}
		archivedAt, err := parseTime(e.ArchivedAt)
		if err != nil {
			return nil, fmt.Errorf("parsing environment archivedAt: %w", err)
		}

		args := map[string]*llx.RawData{
			"__id":                 llx.StringData(e.ID),
			"id":                   llx.StringData(e.ID),
			"name":                 llx.StringData(e.Name),
			"description":          llx.StringData(e.Description),
			"scope":                llx.StringData(string(e.Scope)),
			"metadata":             llx.MapData(toInterfaceMap(e.Metadata), types.String),
			"configType":           llx.StringData(e.Config.Type),
			"networkingType":       llx.StringData(e.Config.Networking.Type),
			"allowedHosts":         llx.ArrayData(toInterfaceSlice(e.Config.Networking.AllowedHosts), types.String),
			"aptPackages":          llx.ArrayData(toInterfaceSlice(e.Config.Packages.Apt), types.String),
			"cargoPackages":        llx.ArrayData(toInterfaceSlice(e.Config.Packages.Cargo), types.String),
			"gemPackages":          llx.ArrayData(toInterfaceSlice(e.Config.Packages.Gem), types.String),
			"goPackages":           llx.ArrayData(toInterfaceSlice(e.Config.Packages.Go), types.String),
			"npmPackages":          llx.ArrayData(toInterfaceSlice(e.Config.Packages.Npm), types.String),
			"pipPackages":          llx.ArrayData(toInterfaceSlice(e.Config.Packages.Pip), types.String),
			"allowMcpServers":      {Type: types.Bool},
			"allowPackageManagers": {Type: types.Bool},
			"createdAt":            llx.TimeDataPtr(nullableTime(createdAt)),
			"updatedAt":            llx.TimeDataPtr(nullableTime(updatedAt)),
			"archivedAt":           llx.TimeDataPtr(nullableTime(archivedAt)),
			"type":                 llx.StringData(string(e.Type)),
		}

		// The two allow flags only exist on a limited network policy. An
		// unrestricted environment reports neither, so they stay null rather
		// than claiming the traffic is blocked.
		if e.Config.Networking.Type == "limited" {
			args["allowMcpServers"] = llx.BoolData(e.Config.Networking.AllowMCPServers)
			args["allowPackageManagers"] = llx.BoolData(e.Config.Networking.AllowPackageManagers)
		}

		mqlEnv, err := CreateResource(r.MqlRuntime, "claude.environment", args)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlEnv)
	}
	if err := pager.Err(); err != nil {
		return nil, fmt.Errorf("listing environments: %w", err)
	}

	return res, nil
}

// claude.session

type mqlClaudeSessionInternal struct {
	cacheEnvironmentID string
	cacheAgentID       string
	cacheVaultIDs      []string
	cacheDeploymentID  string
}

func (r *mqlClaudeSession) agent() (*mqlClaudeAgent, error) {
	agent, ok, err := lookupClaudeChild[*mqlClaudeAgent](r.MqlRuntime, r.cacheAgentID, (*mqlClaude).GetAgents)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Agent.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return agent, nil
}

func (r *mqlClaudeSession) vaults() ([]any, error) {
	res := []any{}
	if len(r.cacheVaultIDs) == 0 {
		return res, nil
	}

	vaults, err := claudeChildren(r.MqlRuntime, (*mqlClaude).GetVaults)
	if err != nil {
		return nil, err
	}
	for _, id := range r.cacheVaultIDs {
		if vault, ok := findByID[*mqlClaudeVault](vaults, id); ok {
			res = append(res, vault)
		}
	}
	return res, nil
}

// sessionArgs maps a session onto resource arguments, apart from the mounted
// resources, which are resources of their own.
//
// The budget, the list cost, and the server tool counts are each absent until
// the API has them, and read as null rather than zero: a zero budget would
// read as a session that may spend nothing, and a zero cost as a session that
// cost nothing.
func sessionArgs(s anthropic.BetaManagedAgentsSession) (map[string]*llx.RawData, error) {
	args := map[string]*llx.RawData{
		"__id":                     llx.StringData(s.ID),
		"id":                       llx.StringData(s.ID),
		"title":                    llx.StringData(s.Title),
		"status":                   llx.StringData(string(s.Status)),
		"agentVersion":             llx.IntData(s.Agent.Version),
		"executionIdentityType":    llx.StringDataPtr(nullableString(s.Agent.ExecutionIdentity.Type)),
		"executionRoleArn":         executionRoleArn(s.Agent.ExecutionIdentity.Type, s.Agent.ExecutionIdentity.RoleARN),
		"asyncTools":               asyncToolsEnabled(s.AsyncTools),
		"metadata":                 llx.MapData(toInterfaceMap(s.Metadata), types.String),
		"budgetAmount":             llx.NilData,
		"budgetCurrency":           llx.NilData,
		"listCost":                 llx.NilData,
		"listCostCurrency":         llx.NilData,
		"inputTokens":              llx.IntData(s.Usage.InputTokens),
		"outputTokens":             llx.IntData(s.Usage.OutputTokens),
		"cacheReadInputTokens":     llx.IntData(s.Usage.CacheReadInputTokens),
		"cacheCreationInputTokens": llx.IntData(s.Usage.CacheCreation.Ephemeral5mInputTokens + s.Usage.CacheCreation.Ephemeral1hInputTokens),
		"webSearchRequests":        llx.NilData,
		"webFetchRequests":         llx.NilData,
		"activeSeconds":            llx.FloatData(s.Usage.ActiveSeconds),
		"durationSeconds":          llx.FloatData(s.Stats.DurationSeconds),
		"createdAt":                llx.TimeDataPtr(nullableTime(s.CreatedAt)),
		"updatedAt":                llx.TimeDataPtr(nullableTime(s.UpdatedAt)),
		"archivedAt":               llx.TimeDataPtr(nullableTime(s.ArchivedAt)),
		"type":                     llx.StringData(string(s.Type)),
	}

	if s.JSON.Budget.Valid() && s.Budget.JSON.MaxListCost.Valid() {
		amount, err := minorUnits(s.Budget.MaxListCost.Amount)
		if err != nil {
			return nil, fmt.Errorf("session %s budget: %w", s.ID, err)
		}
		args["budgetAmount"] = amount
		args["budgetCurrency"] = llx.StringDataPtr(nullableString(string(s.Budget.MaxListCost.Currency)))
	}
	if s.Usage.JSON.ListCost.Valid() {
		cost, err := minorUnits(s.Usage.ListCost.Amount)
		if err != nil {
			return nil, fmt.Errorf("session %s list cost: %w", s.ID, err)
		}
		args["listCost"] = cost
		args["listCostCurrency"] = llx.StringDataPtr(nullableString(string(s.Usage.ListCost.Currency)))
	}
	if s.Usage.JSON.ServerToolUse.Valid() {
		args["webSearchRequests"] = llx.IntData(s.Usage.ServerToolUse.WebSearchRequests)
		args["webFetchRequests"] = llx.IntData(s.Usage.ServerToolUse.WebFetchRequests)
	}

	return args, nil
}

// asyncToolsEnabled reads the async tools setting of a session or deployment.
// It is null when the API returns no setting or a value it did not have when
// this was written, rather than reading an unknown mode as disabled.
func asyncToolsEnabled(u anthropic.BetaManagedAgentsSessionAsyncToolsUnion) *llx.RawData {
	switch u.Type {
	case "enabled":
		return llx.BoolData(true)
	case "disabled":
		return llx.BoolData(false)
	default:
		return llx.NilData
	}
}

// claude.session.resource

type mqlClaudeSessionResourceInternal struct {
	cacheFileID        string
	cacheMemoryStoreID string
}

// sessionResourceArgs maps a mounted resource onto resource arguments. The
// fields of the other kinds of resource read as null, so a repository's
// checkout is not mistaken for an empty value on a file.
func sessionResourceArgs(sessionID string, res anthropic.BetaManagedAgentsSessionResourceUnion) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":          llx.StringData(sessionID + "/resource/" + res.ID),
		"id":            llx.StringData(res.ID),
		"type":          llx.StringData(res.Type),
		"mountPath":     llx.StringDataPtr(nullableString(res.MountPath)),
		"repositoryUrl": llx.NilData,
		"checkoutType":  llx.NilData,
		"checkoutRef":   llx.NilData,
		"access":        llx.NilData,
		"createdAt":     llx.TimeDataPtr(nullableTime(res.CreatedAt)),
		"updatedAt":     llx.TimeDataPtr(nullableTime(res.UpdatedAt)),
	}

	switch res.Type {
	case "github_repository":
		args["repositoryUrl"] = llx.StringDataPtr(nullableString(res.URL))
		args["checkoutType"] = llx.StringDataPtr(nullableString(res.Checkout.Type))
		switch res.Checkout.Type {
		case "branch":
			args["checkoutRef"] = llx.StringDataPtr(nullableString(res.Checkout.Name))
		case "commit":
			args["checkoutRef"] = llx.StringDataPtr(nullableString(res.Checkout.Sha))
		}
	case "memory_store":
		args["access"] = llx.StringDataPtr(nullableString(string(res.Access)))
	}

	return args
}

func (r *mqlClaudeSessionResource) file() (*mqlClaudeFile, error) {
	f, ok, err := lookupClaudeChild[*mqlClaudeFile](r.MqlRuntime, r.cacheFileID, (*mqlClaude).GetFiles)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.File.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return f, nil
}

func (r *mqlClaudeSessionResource) memoryStore() (*mqlClaudeMemoryStore, error) {
	ms, ok, err := lookupClaudeChild[*mqlClaudeMemoryStore](r.MqlRuntime, r.cacheMemoryStoreID, (*mqlClaude).GetMemoryStores)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.MemoryStore.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return ms, nil
}

func (r *mqlClaudeSession) environment() (*mqlClaudeEnvironment, error) {
	env, ok, err := lookupClaudeChild[*mqlClaudeEnvironment](r.MqlRuntime, r.cacheEnvironmentID, (*mqlClaude).GetEnvironments)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Environment.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return env, nil
}

func (r *mqlClaude) sessions() ([]any, error) {
	c := conn(r.MqlRuntime)
	client := c.Client()

	pager := client.Beta.Sessions.ListAutoPaging(context.Background(), anthropic.BetaSessionListParams{})

	var res []any
	for pager.Next() {
		s := pager.Current()

		args, err := sessionArgs(s)
		if err != nil {
			return nil, err
		}

		resources := make([]any, 0, len(s.Resources))
		for _, mounted := range s.Resources {
			mqlRes, err := CreateResource(r.MqlRuntime, "claude.session.resource", sessionResourceArgs(s.ID, mounted))
			if err != nil {
				return nil, err
			}
			ref := mqlRes.(*mqlClaudeSessionResource)
			ref.cacheFileID = mounted.FileID
			ref.cacheMemoryStoreID = mounted.MemoryStoreID
			resources = append(resources, mqlRes)
		}
		args["resources"] = llx.ArrayData(resources, types.Resource("claude.session.resource"))

		mqlSession, err := CreateResource(r.MqlRuntime, "claude.session", args)
		if err != nil {
			return nil, err
		}

		session := mqlSession.(*mqlClaudeSession)
		session.cacheEnvironmentID = s.EnvironmentID
		session.cacheAgentID = s.Agent.ID
		session.cacheVaultIDs = s.VaultIDs
		session.cacheDeploymentID = s.DeploymentID

		res = append(res, mqlSession)
	}
	if err := pager.Err(); err != nil {
		return nil, fmt.Errorf("listing sessions: %w", err)
	}

	return res, nil
}

// claude.file

func (r *mqlClaude) files() ([]any, error) {
	c := conn(r.MqlRuntime)
	client := c.Client()

	pager := client.Beta.Files.ListAutoPaging(context.Background(), anthropic.BetaFileListParams{})

	var res []any
	for pager.Next() {
		f := pager.Current()

		mqlFile, err := CreateResource(r.MqlRuntime, "claude.file", map[string]*llx.RawData{
			"__id":         llx.StringData(f.ID),
			"id":           llx.StringData(f.ID),
			"filename":     llx.StringData(f.Filename),
			"mimeType":     llx.StringData(f.MimeType),
			"sizeBytes":    llx.IntData(f.SizeBytes),
			"downloadable": llx.BoolData(f.Downloadable),
			"createdAt":    llx.TimeDataPtr(nullableTime(f.CreatedAt)),
			"expiresAt":    llx.TimeDataPtr(nullableTime(f.ExpiresAt)),
			"scopeType":    fileScopeType(f),
			"type":         llx.StringData(string(f.Type)),
		})
		if err != nil {
			return nil, err
		}
		if f.JSON.Scope.Valid() && f.Scope.Type == "session" {
			mqlFile.(*mqlClaudeFile).cacheSessionID = f.Scope.ID
		}
		res = append(res, mqlFile)
	}
	if err := pager.Err(); err != nil {
		return nil, fmt.Errorf("listing files: %w", err)
	}

	return res, nil
}

type mqlClaudeFileInternal struct {
	cacheSessionID string
}

// fileScopeType reports what a file is scoped to, or null for an unscoped
// file, whose scope the API sends as null.
func fileScopeType(f anthropic.BetaFileMetadata) *llx.RawData {
	if !f.JSON.Scope.Valid() {
		return llx.NilData
	}
	return llx.StringDataPtr(nullableString(string(f.Scope.Type)))
}

func (r *mqlClaudeFile) session() (*mqlClaudeSession, error) {
	s, ok, err := lookupClaudeChild[*mqlClaudeSession](r.MqlRuntime, r.cacheSessionID, (*mqlClaude).GetSessions)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Session.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return s, nil
}

// claude.skill

func (r *mqlClaude) skills() ([]any, error) {
	c := conn(r.MqlRuntime)
	client := c.Client()

	pager := client.Beta.Skills.ListAutoPaging(context.Background(), anthropic.BetaSkillListParams{})

	var res []any
	for pager.Next() {
		s := pager.Current()

		mqlSkill, err := CreateResource(r.MqlRuntime, "claude.skill", map[string]*llx.RawData{
			"__id":          llx.StringData(s.ID),
			"id":            llx.StringData(s.ID),
			"displayTitle":  llx.StringData(s.DisplayName),
			"source":        llx.StringData(string(s.Source.Type)),
			"latestVersion": llx.StringData(s.LatestVersionID),
			"createdAt":     llx.TimeDataPtr(nullableTime(s.CreatedAt)),
			"updatedAt":     llx.TimeDataPtr(nullableTime(s.UpdatedAt)),
			"type":          llx.StringData(string(s.Type)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlSkill)
	}
	if err := pager.Err(); err != nil {
		return nil, fmt.Errorf("listing skills: %w", err)
	}

	return res, nil
}

// claude.vault

func (r *mqlClaude) vaults() ([]any, error) {
	c := conn(r.MqlRuntime)
	client := c.Client()

	pager := client.Beta.Vaults.ListAutoPaging(context.Background(), anthropic.BetaVaultListParams{})

	var res []any
	for pager.Next() {
		v := pager.Current()

		mqlVault, err := CreateResource(r.MqlRuntime, "claude.vault", map[string]*llx.RawData{
			"__id":        llx.StringData(v.ID),
			"id":          llx.StringData(v.ID),
			"displayName": llx.StringData(v.DisplayName),
			"metadata":    llx.MapData(toInterfaceMap(v.Metadata), types.String),
			"createdAt":   llx.TimeDataPtr(nullableTime(v.CreatedAt)),
			"updatedAt":   llx.TimeDataPtr(nullableTime(v.UpdatedAt)),
			"archivedAt":  llx.TimeDataPtr(nullableTime(v.ArchivedAt)),
			"type":        llx.StringData(string(v.Type)),
		})
		if err != nil {
			return nil, err
		}

		res = append(res, mqlVault)
	}
	if err := pager.Err(); err != nil {
		return nil, fmt.Errorf("listing vaults: %w", err)
	}

	return res, nil
}

type mqlClaudeVaultCredentialInternal struct {
	cacheVaultID string
}

func (r *mqlClaudeVaultCredential) vault() (*mqlClaudeVault, error) {
	vault, ok, err := lookupClaudeChild[*mqlClaudeVault](r.MqlRuntime, r.cacheVaultID, (*mqlClaude).GetVaults)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Vault.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return vault, nil
}

func (r *mqlClaudeVault) credentials() ([]any, error) {
	c := conn(r.MqlRuntime)
	client := c.Client()

	pager := client.Beta.Vaults.Credentials.ListAutoPaging(context.Background(), r.GetId().Data, anthropic.BetaVaultCredentialListParams{})

	var res []any
	for pager.Next() {
		cred := pager.Current()

		args := credentialAuthArgs(cred.Auth)
		args["__id"] = llx.StringData(cred.ID)
		args["id"] = llx.StringData(cred.ID)
		args["displayName"] = llx.StringData(cred.DisplayName)
		args["metadata"] = llx.MapData(toInterfaceMap(cred.Metadata), types.String)
		args["createdAt"] = llx.TimeDataPtr(nullableTime(cred.CreatedAt))
		args["updatedAt"] = llx.TimeDataPtr(nullableTime(cred.UpdatedAt))
		args["archivedAt"] = llx.TimeDataPtr(nullableTime(cred.ArchivedAt))
		args["type"] = llx.StringData(string(cred.Type))

		mqlCred, err := CreateResource(r.MqlRuntime, "claude.vault.credential", args)
		if err != nil {
			return nil, err
		}

		mqlCred.(*mqlClaudeVaultCredential).cacheVaultID = cred.VaultID

		res = append(res, mqlCred)
	}
	if err := pager.Err(); err != nil {
		return nil, fmt.Errorf("listing vault credentials: %w", err)
	}

	return res, nil
}

// credentialAuthArgs maps how a credential authenticates onto resource
// arguments. The auth object is a union of three kinds, and a field that only
// one kind carries reads as null on the others: an environment variable
// secret has no MCP server, and an MCP token has no injection settings. The
// OAuth refresh settings are null when the credential cannot be refreshed.
func credentialAuthArgs(auth anthropic.BetaManagedAgentsCredentialAuthUnion) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"authType":           llx.StringDataPtr(nullableString(auth.Type)),
		"mcpServerUrl":       llx.StringDataPtr(nullableString(auth.MCPServerURL)),
		"expiresAt":          llx.TimeDataPtr(nullableTime(auth.ExpiresAt)),
		"oauthTokenEndpoint": llx.NilData,
		"oauthClientId":      llx.NilData,
		"oauthScope":         llx.NilData,
		"secretName":         llx.NilData,
		"injectInHeaders":    llx.NilData,
		"injectInBody":       llx.NilData,
		"networkingType":     llx.NilData,
		"allowedHosts":       llx.ArrayData([]any{}, types.String),
	}

	if auth.Type == "mcp_oauth" && auth.JSON.Refresh.Valid() {
		args["oauthTokenEndpoint"] = llx.StringDataPtr(nullableString(auth.Refresh.TokenEndpoint))
		args["oauthClientId"] = llx.StringDataPtr(nullableString(auth.Refresh.ClientID))
		args["oauthScope"] = llx.StringDataPtr(nullableString(auth.Refresh.Scope))
	}

	if auth.Type == "environment_variable" {
		args["secretName"] = llx.StringDataPtr(nullableString(auth.SecretName))
		if auth.JSON.InjectionLocation.Valid() {
			args["injectInHeaders"] = llx.BoolData(auth.InjectionLocation.Header)
			args["injectInBody"] = llx.BoolData(auth.InjectionLocation.Body)
		}
		if auth.JSON.Networking.Valid() {
			args["networkingType"] = llx.StringDataPtr(nullableString(auth.Networking.Type))
			args["allowedHosts"] = llx.ArrayData(toInterfaceSlice(auth.Networking.AllowedHosts), types.String)
		}
	}

	return args
}

// claude.memoryStore

func (r *mqlClaude) memoryStores() ([]any, error) {
	c := conn(r.MqlRuntime)
	client := c.Client()

	pager := client.Beta.MemoryStores.ListAutoPaging(context.Background(), anthropic.BetaMemoryStoreListParams{})

	var res []any
	for pager.Next() {
		ms := pager.Current()

		mqlMS, err := CreateResource(r.MqlRuntime, "claude.memoryStore", map[string]*llx.RawData{
			"__id":        llx.StringData(ms.ID),
			"id":          llx.StringData(ms.ID),
			"name":        llx.StringData(ms.Name),
			"description": llx.StringData(ms.Description),
			"metadata":    llx.MapData(toInterfaceMap(ms.Metadata), types.String),
			"createdAt":   llx.TimeDataPtr(nullableTime(ms.CreatedAt)),
			"updatedAt":   llx.TimeDataPtr(nullableTime(ms.UpdatedAt)),
			"archivedAt":  llx.TimeDataPtr(nullableTime(ms.ArchivedAt)),
			"type":        llx.StringData(string(ms.Type)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlMS)
	}
	if err := pager.Err(); err != nil {
		return nil, fmt.Errorf("listing memory stores: %w", err)
	}

	return res, nil
}

// claude.messageBatch

func (r *mqlClaude) messageBatches() ([]any, error) {
	c := conn(r.MqlRuntime)
	client := c.Client()

	pager := client.Beta.Messages.Batches.ListAutoPaging(context.Background(), anthropic.BetaMessageBatchListParams{})

	var res []any
	for pager.Next() {
		b := pager.Current()

		mqlBatch, err := CreateResource(r.MqlRuntime, "claude.messageBatch", map[string]*llx.RawData{
			"__id":               llx.StringData(b.ID),
			"id":                 llx.StringData(b.ID),
			"processingStatus":   llx.StringData(string(b.ProcessingStatus)),
			"createdAt":          llx.TimeDataPtr(nullableTime(b.CreatedAt)),
			"endedAt":            llx.TimeDataPtr(nullableTime(b.EndedAt)),
			"expiresAt":          llx.TimeDataPtr(nullableTime(b.ExpiresAt)),
			"archivedAt":         llx.TimeDataPtr(nullableTime(b.ArchivedAt)),
			"cancelInitiatedAt":  llx.TimeDataPtr(nullableTime(b.CancelInitiatedAt)),
			"processingRequests": llx.IntData(b.RequestCounts.Processing),
			"succeededRequests":  llx.IntData(b.RequestCounts.Succeeded),
			"erroredRequests":    llx.IntData(b.RequestCounts.Errored),
			"expiredRequests":    llx.IntData(b.RequestCounts.Expired),
			"canceledRequests":   llx.IntData(b.RequestCounts.Canceled),
			"resultsUrl":         llx.StringDataPtr(nullableString(b.ResultsURL)),
			"type":               llx.StringData(string(b.Type)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlBatch)
	}
	if err := pager.Err(); err != nil {
		return nil, fmt.Errorf("listing message batches: %w", err)
	}

	return res, nil
}

// claude.userProfile

type mqlClaudeUserProfileInternal struct {
	cacheEnforcementActions []anthropic.UserProfileEnforcementActionUnion

	programsLock    sync.Mutex
	programsFetched bool
	programs        anthropic.UserProfilePrograms
	programsErr     error
}

// fetchPrograms reads the profile's program standing. A list of profiles does
// not carry it reliably: it reports no Enterprise Frontier Safeguards status
// at all and can understate the Cyber Verification Program status, so the
// profile is retrieved once and the result shared by the four program fields.
func (r *mqlClaudeUserProfile) fetchPrograms() (anthropic.UserProfilePrograms, error) {
	r.programsLock.Lock()
	defer r.programsLock.Unlock()
	if r.programsFetched {
		return r.programs, r.programsErr
	}

	p, err := conn(r.MqlRuntime).Client().UserProfiles.Get(context.Background(), r.Id.Data, anthropic.UserProfileGetParams{})
	r.programsFetched = true
	if err != nil {
		r.programsErr = fmt.Errorf("retrieving user profile %s: %w", r.Id.Data, err)
		return r.programs, r.programsErr
	}
	r.programs = p.Programs
	return r.programs, nil
}

func (r *mqlClaudeUserProfile) cyberProgramStatus() (string, error) {
	programs, err := r.fetchPrograms()
	if err != nil {
		return "", err
	}
	status, ok := cyberProgramStatus(programs)
	if !ok {
		r.CyberProgramStatus.State = plugin.StateIsNull | plugin.StateIsSet
	}
	return status, nil
}

func (r *mqlClaudeUserProfile) cyberProgramTiers() (map[string]any, error) {
	programs, err := r.fetchPrograms()
	if err != nil {
		return nil, err
	}
	tiers := cyberProgramTiers(programs)
	if tiers == nil {
		r.CyberProgramTiers.State = plugin.StateIsNull | plugin.StateIsSet
	}
	return tiers, nil
}

func (r *mqlClaudeUserProfile) efsProgramStatus() (string, error) {
	programs, err := r.fetchPrograms()
	if err != nil {
		return "", err
	}
	status, ok := efsProgramStatus(programs)
	if !ok {
		r.EfsProgramStatus.State = plugin.StateIsNull | plugin.StateIsSet
	}
	return status, nil
}

func (r *mqlClaudeUserProfile) efsProgramFeatures() (map[string]any, error) {
	programs, err := r.fetchPrograms()
	if err != nil {
		return nil, err
	}
	features := efsProgramFeatures(programs)
	if features == nil {
		r.EfsProgramFeatures.State = plugin.StateIsNull | plugin.StateIsSet
	}
	return features, nil
}

// cyberProgramStatus reports the profile's Cyber Verification Program status.
// ok is false when the API sends the program as null, meaning the profile has
// no status in it.
func cyberProgramStatus(p anthropic.UserProfilePrograms) (string, bool) {
	if !p.JSON.Cyber.Valid() || p.Cyber.Status == "" {
		return "", false
	}
	return string(p.Cyber.Status), true
}

// cyberProgramTiers maps each Cyber Verification Program tier to its status.
// A response that does not report tiers sends `{}`, which does not mean the
// tiers are inactive, so it reads as nil (null) like an absent program.
func cyberProgramTiers(p anthropic.UserProfilePrograms) map[string]any {
	if !p.JSON.Cyber.Valid() || len(p.Cyber.Tiers) == 0 {
		return nil
	}
	res := make(map[string]any, len(p.Cyber.Tiers))
	for tier, v := range p.Cyber.Tiers {
		res[tier] = string(v.Status)
	}
	return res
}

// efsProgramStatus reports the profile's Enterprise Frontier Safeguards
// status. ok is false when the program is null.
func efsProgramStatus(p anthropic.UserProfilePrograms) (string, bool) {
	if !p.JSON.Efs.Valid() || p.Efs.Status == "" {
		return "", false
	}
	return string(p.Efs.Status), true
}

// efsProgramFeatures maps each Enterprise Frontier Safeguards feature to its
// status, or nil when the program is null.
func efsProgramFeatures(p anthropic.UserProfilePrograms) map[string]any {
	if !p.JSON.Efs.Valid() {
		return nil
	}
	res := make(map[string]any, len(p.Efs.Features))
	for feature, v := range p.Efs.Features {
		res[feature] = string(v.Status)
	}
	return res
}

func (r *mqlClaude) userProfiles() ([]any, error) {
	c := conn(r.MqlRuntime)
	client := c.Client()

	pager := client.UserProfiles.ListAutoPaging(context.Background(), anthropic.UserProfileListParams{Limit: anthropic.Int(100)})

	var res []any
	for pager.Next() {
		p := pager.Current()

		mqlProfile, err := CreateResource(r.MqlRuntime, "claude.userProfile", userProfileArgs(p))
		if err != nil {
			return nil, err
		}
		mqlProfile.(*mqlClaudeUserProfile).cacheEnforcementActions = p.EnforcementActions
		res = append(res, mqlProfile)
	}
	if err := pager.Err(); err != nil {
		return nil, fmt.Errorf("listing user profiles: %w", err)
	}

	return res, nil
}

// userProfileArgs maps a user profile onto resource arguments.
//
// The platform's own reference and onboarding time moved under
// external_user_details when user profiles left beta. They are the same
// values the beta served at the top level as external_id and
// external_user_onboarded_at, so the shipped fields keep their meaning.
func userProfileArgs(p anthropic.UserProfile) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                    llx.StringData(p.ID),
		"id":                      llx.StringData(p.ID),
		"name":                    llx.StringData(p.Name),
		"externalId":              llx.StringData(p.ExternalUserDetails.ReferenceID),
		"relationship":            llx.NilData,
		"accessType":              claudeAccessType(p.AccessType),
		"externalUserOnboardedAt": llx.TimeDataPtr(nullableTime(p.ExternalUserDetails.OnboardedAt)),
		"externalAccountStatus":   llx.StringDataPtr(nullableString(string(p.ExternalUserDetails.AccountStatus))),
		"externalCountry":         llx.StringDataPtr(nullableString(p.ExternalUserDetails.Country)),
		"externalEntityType":      llx.StringDataPtr(nullableString(string(p.ExternalUserDetails.EntityType))),
		"metadata":                llx.MapData(toInterfaceMap(p.Metadata), types.String),
		"createdAt":               llx.TimeDataPtr(nullableTime(p.CreatedAt)),
		"updatedAt":               llx.TimeDataPtr(nullableTime(p.UpdatedAt)),
		"type":                    llx.StringData(string(p.Type)),
		"enforcementStatus":       llx.StringDataPtr(nullableString(string(p.EnforcementStatus))),
	}
}

func (r *mqlClaudeUserProfile) enforcementActions() ([]any, error) {
	res := make([]any, 0, len(r.cacheEnforcementActions))
	for _, a := range r.cacheEnforcementActions {
		mqlAction, err := CreateResource(r.MqlRuntime, "claude.userProfile.enforcementAction",
			enforcementActionArgs(r.Id.Data, a))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlAction)
	}
	return res, nil
}

// policyAttestations reads the profile's policy attestations. The profile
// returns them only when the request sends the attestation beta header;
// without it the API may answer `{}` whatever the profile holds, so neither
// the profile list nor the program fetch can be reused.
func (r *mqlClaudeUserProfile) policyAttestations() ([]any, error) {
	p, err := conn(r.MqlRuntime).Client().Beta.UserProfiles.Get(context.Background(), r.Id.Data,
		anthropic.BetaUserProfileGetParams{
			Betas: []anthropic.AnthropicBeta{anthropic.AnthropicBetaPlatformEFSAttestation2026_11_05},
		})
	if err != nil {
		return nil, fmt.Errorf("retrieving policy attestations of user profile %s: %w", r.Id.Data, err)
	}

	res := make([]any, 0, len(p.PolicyAttestations))
	for _, key := range slices.Sorted(maps.Keys(p.PolicyAttestations)) {
		mqlAttestation, err := CreateResource(r.MqlRuntime, "claude.userProfile.policyAttestation",
			policyAttestationArgs(r.Id.Data, key, p.PolicyAttestations[key]))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlAttestation)
	}
	return res, nil
}

// policyAttestationArgs maps one attestation onto resource arguments. Only a
// list match names an eligibility list version.
func policyAttestationArgs(profileID, key string, a anthropic.BetaUserProfilePolicyAttestationUnion) map[string]*llx.RawData {
	listID := llx.NilData
	if a.Type == "list" && a.EligibilityListID != "" {
		listID = llx.StringData(a.EligibilityListID)
	}
	return map[string]*llx.RawData{
		"__id":              llx.StringData(profileID + "/policyAttestation/" + key),
		"key":               llx.StringData(key),
		"type":              llx.StringDataPtr(nullableString(a.Type)),
		"eligibilityListId": listID,
	}
}

// lookupUserProfile resolves a user profile id against the profile list.
func lookupUserProfile(runtime *plugin.Runtime, id string) (*mqlClaudeUserProfile, bool, error) {
	return lookupClaudeChild[*mqlClaudeUserProfile](runtime, id, (*mqlClaude).GetUserProfiles)
}

// userProfileBound is a resource that may be tied to one user profile.
type userProfileBound interface {
	boundUserProfileID() string
}

func (r *mqlClaudeOrganizationWorkspace) boundUserProfileID() string {
	return r.cacheUserProfileID
}

func (r *mqlClaudeOrganizationExternalKey) boundUserProfileID() string {
	return r.cacheUserProfileID
}

// boundToUserProfile keeps the entries of all that are tied to profileID. An
// empty profileID matches nothing, so a resource with no profile is never
// listed under one.
func boundToUserProfile(all []any, profileID string) []any {
	res := []any{}
	if profileID == "" {
		return res
	}
	for _, item := range all {
		b, ok := item.(userProfileBound)
		if ok && b.boundUserProfileID() == profileID {
			res = append(res, item)
		}
	}
	return res
}

func (r *mqlClaudeUserProfile) workspaces() ([]any, error) {
	all, err := organizationList(r.MqlRuntime, (*mqlClaudeOrganization).GetWorkspaces)
	if err != nil {
		return nil, err
	}
	return boundToUserProfile(all, r.Id.Data), nil
}

func (r *mqlClaudeUserProfile) externalKeys() ([]any, error) {
	all, err := organizationList(r.MqlRuntime, (*mqlClaudeOrganization).GetExternalKeys)
	if err != nil {
		return nil, err
	}
	return boundToUserProfile(all, r.Id.Data), nil
}

// enforcementActionArgs maps an enforcement action onto resource arguments.
// The action id is only promised stable while the action is open, so the
// profile id is part of the cache key.
func enforcementActionArgs(profileID string, a anthropic.UserProfileEnforcementActionUnion) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":      llx.StringData(profileID + "/enforcementAction/" + a.ID),
		"id":        llx.StringData(a.ID),
		"type":      llx.StringDataPtr(nullableString(a.Type)),
		"reason":    llx.StringDataPtr(nullableString(string(a.Reason))),
		"nextStep":  llx.StringDataPtr(nullableString(string(a.Action))),
		"openedAt":  llx.TimeDataPtr(nullableTime(a.OpenedAt)),
		"expiresAt": llx.TimeDataPtr(nullableTime(a.ExpiresAt)),
	}
}

// claudeAccessType maps a profile's access type into MQL data, reporting null
// when the API omits it. The field is optional on the profile payload, and an
// empty string would read as a real access type that is neither `application`
// nor `passthrough`.
func claudeAccessType(t anthropic.UserProfileAccessType) *llx.RawData {
	if t == "" {
		return llx.NilData
	}
	return llx.StringData(string(t))
}
