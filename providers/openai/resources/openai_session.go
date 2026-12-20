// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/openai/openai-go/v4"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// openai.agent.session

type mqlOpenaiAgentSessionInternal struct {
	cacheAgentID       string
	cacheVaultIDs      []string
	cacheEnvironmentID string
	cacheOutcomeID     string
}

// sessionRefs carries the ids a session names, which the typed accessors
// resolve against the project's cached collections.
type sessionRefs struct {
	agentID       string
	vaultIDs      []string
	environmentID string
	outcomeID     string
}

// agentSessionArgs builds the resource args for an openai.agent.session and
// returns the ids its accessors resolve. Only the session's state is carried:
// its turns, items and the content in them stay out of the scan.
//
// The API sends null for an unlimited spend limit, for consumption it has no
// figure for, and for usage it does not know, so each of those is read only
// when its JSON field is valid: a 0 there would claim a limit of zero cents or
// a session that used no tokens.
func agentSessionArgs(s openai.AgentSession) (map[string]*llx.RawData, sessionRefs) {
	refs := sessionRefs{agentID: s.Agent.ID, vaultIDs: s.VaultIDs}

	args := map[string]*llx.RawData{
		"__id":                       llx.StringData(s.ID),
		"id":                         llx.StringData(s.ID),
		"agentName":                  llx.StringDataPtr(emptyToNil(s.Agent.Name)),
		"model":                      llx.StringDataPtr(emptyToNil(s.Agent.Model)),
		"status":                     llx.StringDataPtr(emptyToNil(string(s.Status))),
		"error":                      llx.StringDataPtr(emptyToNil(s.Error)),
		"review":                     llx.StringDataPtr(emptyToNil(string(s.Review))),
		"spendControlLimit":          llx.NilData,
		"spendControlConsumed":       llx.NilData,
		"accessProgramCyber":         llx.StringDataPtr(emptyToNil(s.AccessPrograms.Cyber)),
		"inputTokens":                llx.NilData,
		"cachedInputTokens":          llx.NilData,
		"outputTokens":               llx.NilData,
		"reasoningOutputTokens":      llx.NilData,
		"totalTokens":                llx.NilData,
		"environmentType":            llx.StringDataPtr(emptyToNil(s.Environment.Type)),
		"metadata":                   stringMapData(s.Metadata),
		"createdAt":                  llx.TimeDataPtr(unixToNullableTime(s.CreatedAt)),
		"lastActiveAt":               llx.TimeDataPtr(unixToNullableTime(s.LastActiveAt)),
		"expiresAfterMinutes":        llx.NilData,
		"outcomeModel":               llx.NilData,
		"outcomeMaxIterations":       llx.NilData,
		"outcomeRemainingIterations": llx.NilData,
	}

	// expires_after and outcome are null when the session never expires and
	// when no outcome is configured, so neither is read out of the zero value
	if s.JSON.ExpiresAfter.Valid() {
		args["expiresAfterMinutes"] = llx.IntDataPtr(nullableInt(s.ExpiresAfter.Minutes, s.ExpiresAfter.JSON.Minutes.Valid()))
	}
	if s.JSON.Outcome.Valid() {
		o := s.Outcome
		refs.outcomeID = o.ID
		args["outcomeModel"] = llx.StringDataPtr(emptyToNil(o.Model))
		args["outcomeMaxIterations"] = llx.IntDataPtr(nullableInt(o.MaxIterations, o.JSON.MaxIterations.Valid()))
		args["outcomeRemainingIterations"] = llx.IntDataPtr(nullableInt(o.RemainingIterations, o.JSON.RemainingIterations.Valid()))
	}

	// review is omitted when it is none, and the API documents the omission
	// as none, so an absent value is reported as such rather than as null
	if !s.JSON.Review.Valid() {
		args["review"] = llx.StringData("none")
	}

	if s.SpendControl.JSON.Limit.Valid() {
		args["spendControlLimit"] = llx.IntData(s.SpendControl.Limit)
	}
	if s.SpendControl.JSON.Consumed.Valid() {
		args["spendControlConsumed"] = llx.IntData(s.SpendControl.Consumed)
	}

	if s.JSON.Usage.Valid() {
		args["inputTokens"] = llx.IntData(s.Usage.InputTokens)
		args["cachedInputTokens"] = llx.IntData(s.Usage.InputTokensDetails.CachedTokens)
		args["outputTokens"] = llx.IntData(s.Usage.OutputTokens)
		args["reasoningOutputTokens"] = llx.IntData(s.Usage.OutputTokensDetails.ReasoningTokens)
		args["totalTokens"] = llx.IntData(s.Usage.TotalTokens)
	}

	if s.Environment.Type == "openai_hosted" {
		refs.environmentID = s.Environment.ID
	}

	return args, refs
}

func newAgentSession(runtime *plugin.Runtime, s openai.AgentSession) (plugin.Resource, error) {
	args, refs := agentSessionArgs(s)
	res, err := CreateResource(runtime, "openai.agent.session", args)
	if err != nil {
		return nil, err
	}
	mqlSession := res.(*mqlOpenaiAgentSession)
	mqlSession.cacheAgentID = refs.agentID
	mqlSession.cacheVaultIDs = refs.vaultIDs
	mqlSession.cacheEnvironmentID = refs.environmentID
	mqlSession.cacheOutcomeID = refs.outcomeID
	return mqlSession, nil
}

func (r *mqlOpenai) agentSessions() ([]any, error) {
	conn := openaiConn(r.MqlRuntime)
	client, err := dataPlaneClient(conn, "openai.agentSessions")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}
	ctx := context.Background()

	res := []any{}
	err = walkPages(
		client.Beta.Agents.Sessions.ListAutoPaging(ctx, openai.BetaAgentSessionListParams{Limit: openai.Int(100)}),
		func(s openai.AgentSession) string { return s.ID },
		func(s openai.AgentSession) error {
			mqlSession, err := newAgentSession(r.MqlRuntime, s)
			if err != nil {
				return err
			}
			res = append(res, mqlSession)
			return nil
		})
	if err != nil {
		return nil, classifyReportError(err, "agent session list")
	}
	return res, nil
}

func initOpenaiAgentSession(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	sessionID, ok := stringArg(args, "id")
	if !ok {
		return args, nil, nil
	}

	conn := openaiConn(runtime)
	client, err := dataPlaneClient(conn, "openai.agent.session")
	if err != nil {
		return nil, nil, err
	}
	if client == nil {
		return nil, nil, fmt.Errorf("cannot fetch agent session %s: no project API key configured", sessionID)
	}
	s, err := client.Beta.Agents.Sessions.Get(context.Background(), sessionID)
	if err != nil {
		return nil, nil, classifyReportError(err, "agent session "+sessionID)
	}

	mqlSession, err := newAgentSession(runtime, *s)
	if err != nil {
		return nil, nil, err
	}
	return nil, mqlSession, nil
}

func (r *mqlOpenaiAgentSession) agent() (*mqlOpenaiAgent, error) {
	a, err := resolveAgent(r.MqlRuntime, r.cacheAgentID)
	if err != nil {
		return nil, err
	}
	if a == nil {
		r.Agent.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return a, nil
}

func (r *mqlOpenaiAgentSession) vaults() ([]any, error) {
	res := []any{}
	for _, id := range r.cacheVaultIDs {
		v, err := resolveVault(r.MqlRuntime, id)
		if err != nil {
			return nil, err
		}
		if v == nil {
			log.Debug().Str("session", r.Id.Data).Str("vault", id).
				Msg("openai> session names a vault the project does not list, leaving it out")
			continue
		}
		res = append(res, v)
	}
	return res, nil
}

func (r *mqlOpenaiAgentSession) environment() (*mqlOpenaiAgentEnvironment, error) {
	e, err := resolveAgentEnvironment(r.MqlRuntime, r.cacheEnvironmentID)
	if err != nil {
		return nil, err
	}
	if e == nil {
		r.Environment.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return e, nil
}

// openaiAgentSessionList returns the project session collection through the
// openai resource so the underlying list call is made once per scan.
func openaiAgentSessionList(runtime *plugin.Runtime) ([]any, error) {
	root, err := openaiRoot(runtime)
	if err != nil {
		return nil, err
	}
	list := root.GetAgentSessions()
	if list.Error != nil {
		return nil, list.Error
	}
	return list.Data, nil
}

// resolveAgentSession finds the session with the given id in the project
// session list. A deleted session leaves its id behind on the invocations that
// delivered to it, so a miss is (nil, nil) for the caller to null.
func resolveAgentSession(runtime *plugin.Runtime, sessionID string) (*mqlOpenaiAgentSession, error) {
	if sessionID == "" {
		return nil, nil
	}
	sessions, err := openaiAgentSessionList(runtime)
	if err != nil {
		return nil, err
	}
	for i := range sessions {
		s, ok := sessions[i].(*mqlOpenaiAgentSession)
		if ok && s.Id.Data == sessionID {
			return s, nil
		}
	}
	return nil, nil
}

// openai.agent.sessions

func (r *mqlOpenaiAgent) sessions() ([]any, error) {
	all, err := openaiAgentSessionList(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := []any{}
	for i := range all {
		s, ok := all[i].(*mqlOpenaiAgentSession)
		if ok && s.cacheAgentID == r.Id.Data {
			res = append(res, s)
		}
	}
	return res, nil
}

// openai.agentEnvironment

// newAgentEnvironment builds an openai.agentEnvironment along with the skills
// and files installed in it. The skill and file entries share their resource
// type with the ones an environment template places in a sandbox.
func newAgentEnvironment(runtime *plugin.Runtime, e openai.EnvironmentInfo) (plugin.Resource, error) {
	skills := make([]any, 0, len(e.Skills))
	for i, s := range e.Skills {
		skillArgs, skillID := sandboxSkillArgs(e.ID, i, s.Type, s.SkillID, s.Version, s.Name, s.Description)
		mqlSkill, err := newSandboxSkill(runtime, skillArgs, skillID)
		if err != nil {
			return nil, err
		}
		skills = append(skills, mqlSkill)
	}

	files := make([]any, 0, len(e.Files))
	for i, f := range e.Files {
		fileArgs, fileID := sandboxFileArgs(e.ID, i, f.Type, f.Path, f.FileID, f.SizeBytes)
		mqlFile, err := newSandboxFile(runtime, fileArgs, fileID)
		if err != nil {
			return nil, err
		}
		files = append(files, mqlFile)
	}

	args := agentEnvironmentArgs(e)
	args["skills"] = llx.ArrayData(skills, types.Resource("openai.environmentTemplate.skill"))
	args["files"] = llx.ArrayData(files, types.Resource("openai.environmentTemplate.file"))
	return CreateResource(runtime, "openai.agentEnvironment", args)
}

// agentEnvironmentArgs builds the scalar resource args for an
// openai.agentEnvironment.
func agentEnvironmentArgs(e openai.EnvironmentInfo) map[string]*llx.RawData {
	plugins := make(map[string]string, len(e.Plugins))
	for _, p := range e.Plugins {
		plugins[p.Name] = p.Description
	}
	return map[string]*llx.RawData{
		"__id":    llx.StringData(e.ID),
		"id":      llx.StringData(e.ID),
		"type":    llx.StringDataPtr(emptyToNil(string(e.Type))),
		"status":  llx.StringDataPtr(emptyToNil(string(e.Status))),
		"plugins": stringMapData(plugins),
	}
}

func (r *mqlOpenai) agentEnvironments() ([]any, error) {
	conn := openaiConn(r.MqlRuntime)
	client, err := dataPlaneClient(conn, "openai.agentEnvironments")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}
	ctx := context.Background()

	res := []any{}
	err = walkPages(
		client.Beta.Agents.Environments.ListAutoPaging(ctx, openai.BetaAgentEnvironmentListParams{Limit: openai.Int(100)}),
		func(e openai.EnvironmentInfo) string { return e.ID },
		func(e openai.EnvironmentInfo) error {
			mqlEnv, err := newAgentEnvironment(r.MqlRuntime, e)
			if err != nil {
				return err
			}
			res = append(res, mqlEnv)
			return nil
		})
	if err != nil {
		return nil, classifyReportError(err, "agent environment list")
	}
	return res, nil
}

func initOpenaiAgentEnvironment(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	envID, ok := stringArg(args, "id")
	if !ok {
		return args, nil, nil
	}

	conn := openaiConn(runtime)
	client, err := dataPlaneClient(conn, "openai.agentEnvironment")
	if err != nil {
		return nil, nil, err
	}
	if client == nil {
		return nil, nil, fmt.Errorf("cannot fetch agent environment %s: no project API key configured", envID)
	}
	e, err := client.Beta.Agents.Environments.Get(context.Background(), envID)
	if err != nil {
		return nil, nil, classifyReportError(err, "agent environment "+envID)
	}

	mqlEnv, err := newAgentEnvironment(runtime, *e)
	if err != nil {
		return nil, nil, err
	}
	return nil, mqlEnv, nil
}

// resolveAgentEnvironment finds the environment with the given id in the
// project environment list. The list holds OpenAI-hosted environments only,
// and an environment can expire while a session or automation still names
// it, so a miss is (nil, nil) for the caller to null.
func resolveAgentEnvironment(runtime *plugin.Runtime, envID string) (*mqlOpenaiAgentEnvironment, error) {
	if envID == "" {
		return nil, nil
	}
	root, err := openaiRoot(runtime)
	if err != nil {
		return nil, err
	}
	envs := root.GetAgentEnvironments()
	if envs.Error != nil {
		return nil, envs.Error
	}
	for i := range envs.Data {
		e, ok := envs.Data[i].(*mqlOpenaiAgentEnvironment)
		if ok && e.Id.Data == envID {
			return e, nil
		}
	}
	return nil, nil
}

// openai.agent.session.subagent

type mqlOpenaiAgentSessionSubagentInternal struct {
	cacheParentAgentID string
}

// subagentArgs maps a subagent without the instructions it was started with,
// which carry the task content. Usage is sent as null when the API has no
// subtotal for the subagent, so the token fields are read only when it is
// valid: a 0 there would claim the subagent used no tokens.
func subagentArgs(sessionID string, s openai.Subagent) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":                  llx.StringData(sessionID + "/subagent/" + s.ID),
		"id":                    llx.StringData(s.ID),
		"name":                  llx.StringDataPtr(emptyToNil(s.Name)),
		"status":                llx.StringDataPtr(emptyToNil(string(s.Status))),
		"openedAt":              llx.TimeDataPtr(unixToNullableTime(s.OpenedAt)),
		"closedAt":              llx.TimeDataPtr(unixToNullableTime(s.ClosedAt)),
		"inputTokens":           llx.NilData,
		"cachedInputTokens":     llx.NilData,
		"outputTokens":          llx.NilData,
		"reasoningOutputTokens": llx.NilData,
		"totalTokens":           llx.NilData,
	}
	if s.JSON.Usage.Valid() {
		args["inputTokens"] = llx.IntData(s.Usage.InputTokens)
		args["cachedInputTokens"] = llx.IntData(s.Usage.InputTokensDetails.CachedTokens)
		args["outputTokens"] = llx.IntData(s.Usage.OutputTokens)
		args["reasoningOutputTokens"] = llx.IntData(s.Usage.OutputTokensDetails.ReasoningTokens)
		args["totalTokens"] = llx.IntData(s.Usage.TotalTokens)
	}
	return args
}

func (r *mqlOpenaiAgentSession) subagents() ([]any, error) {
	client, err := dataPlaneClient(openaiConn(r.MqlRuntime), "openai.agent.session.subagents")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}

	res := []any{}
	err = walkPages(
		client.Beta.Agents.Sessions.Subagents.ListAutoPaging(context.Background(), r.Id.Data,
			openai.BetaAgentSessionSubagentListParams{Limit: openai.Int(100)}),
		func(s openai.Subagent) string { return s.ID },
		func(s openai.Subagent) error {
			mqlSubagent, err := CreateResource(r.MqlRuntime, "openai.agent.session.subagent", subagentArgs(r.Id.Data, s))
			if err != nil {
				return err
			}
			mqlSubagent.(*mqlOpenaiAgentSessionSubagent).cacheParentAgentID = s.ParentAgentID
			res = append(res, mqlSubagent)
			return nil
		})
	if err != nil {
		return nil, classifyReportError(err, "subagents of agent session "+r.Id.Data)
	}
	return res, nil
}

func (r *mqlOpenaiAgentSessionSubagent) parentAgent() (*mqlOpenaiAgent, error) {
	a, err := resolveAgent(r.MqlRuntime, r.cacheParentAgentID)
	if err != nil {
		return nil, err
	}
	if a == nil {
		r.ParentAgent.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return a, nil
}

// openai.agent.session.outcomeEvaluation

// outcomeEvaluationArgs maps one evaluation of a session outcome without the
// feedback the outcome model wrote, which quotes the session's work. The API
// sends error and usage as null when the evaluation has no error or no usage
// figure, and verdict as null until it completes, so none of them is read out
// of the zero value.
func outcomeEvaluationArgs(sessionID string, e openai.OutcomeEvaluation) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":                  llx.StringData(sessionID + "/outcomeEvaluation/" + e.ID),
		"id":                    llx.StringData(e.ID),
		"iteration":             llx.IntData(e.Iteration),
		"status":                llx.StringDataPtr(emptyToNil(string(e.Status))),
		"verdict":               llx.StringDataPtr(emptyToNil(string(e.Verdict))),
		"errorCode":             llx.NilData,
		"errorMessage":          llx.NilData,
		"inputTokens":           llx.NilData,
		"cachedInputTokens":     llx.NilData,
		"outputTokens":          llx.NilData,
		"reasoningOutputTokens": llx.NilData,
		"totalTokens":           llx.NilData,
	}
	if e.JSON.Error.Valid() {
		args["errorCode"] = llx.StringDataPtr(emptyToNil(e.Error.Code))
		args["errorMessage"] = llx.StringDataPtr(emptyToNil(e.Error.Message))
	}
	if e.JSON.Usage.Valid() {
		args["inputTokens"] = llx.IntData(e.Usage.InputTokens)
		args["cachedInputTokens"] = llx.IntData(e.Usage.InputTokensDetails.CachedTokens)
		args["outputTokens"] = llx.IntData(e.Usage.OutputTokens)
		args["reasoningOutputTokens"] = llx.IntData(e.Usage.OutputTokensDetails.ReasoningTokens)
		args["totalTokens"] = llx.IntData(e.Usage.TotalTokens)
	}
	return args
}

func (r *mqlOpenaiAgentSession) outcomeEvaluations() ([]any, error) {
	if r.cacheOutcomeID == "" {
		r.OutcomeEvaluations.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	client, err := dataPlaneClient(openaiConn(r.MqlRuntime), "openai.agent.session.outcomeEvaluations")
	if err != nil {
		return nil, err
	}
	if client == nil {
		return []any{}, nil
	}

	res := []any{}
	err = walkPages(
		client.Beta.Agents.Sessions.OutcomeEvaluations.ListAutoPaging(context.Background(), r.Id.Data, r.cacheOutcomeID,
			openai.BetaAgentSessionOutcomeEvaluationListParams{Limit: openai.Int(100)}),
		func(e openai.OutcomeEvaluation) string { return e.ID },
		func(e openai.OutcomeEvaluation) error {
			mqlEvaluation, err := CreateResource(r.MqlRuntime, "openai.agent.session.outcomeEvaluation", outcomeEvaluationArgs(r.Id.Data, e))
			if err != nil {
				return err
			}
			res = append(res, mqlEvaluation)
			return nil
		})
	if err != nil {
		return nil, classifyReportError(err, "outcome evaluations of agent session "+r.Id.Data)
	}
	return res, nil
}
