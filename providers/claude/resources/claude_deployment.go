// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// claude.deployment

type mqlClaudeDeploymentInternal struct {
	cacheAgentID       string
	cacheEnvironmentID string
	cacheVaultIDs      []string
}

func (r *mqlClaude) deployments() ([]any, error) {
	client := conn(r.MqlRuntime).Client()
	deployments, err := collectCursorPages(client.Beta.Deployments.List(context.Background(),
		anthropic.BetaDeploymentListParams{Limit: anthropic.Int(100), IncludeArchived: anthropic.Bool(true)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing deployments: %w", err), endpointUnavailable)
	}

	res := make([]any, 0, len(deployments))
	for _, d := range deployments {
		args, err := deploymentArgs(d)
		if err != nil {
			return nil, err
		}
		mqlDeployment, err := CreateResource(r.MqlRuntime, "claude.deployment", args)
		if err != nil {
			return nil, err
		}
		dep := mqlDeployment.(*mqlClaudeDeployment)
		dep.cacheAgentID = d.Agent.ID
		dep.cacheEnvironmentID = d.EnvironmentID
		dep.cacheVaultIDs = d.VaultIDs
		res = append(res, mqlDeployment)
	}
	return res, nil
}

// deploymentArgs maps a deployment onto resource arguments. The initial
// events sent to each session are left out: they are the prompt content of
// the sessions, not configuration.
//
// A deployment that only runs on demand has no schedule, and its schedule
// fields read as null rather than as an empty expression. The paused reason
// and the budget are likewise null when absent.
func deploymentArgs(d anthropic.BetaManagedAgentsDeployment) (map[string]*llx.RawData, error) {
	args := map[string]*llx.RawData{
		"__id":            llx.StringData(d.ID),
		"id":              llx.StringData(d.ID),
		"name":            llx.StringData(d.Name),
		"description":     llx.StringData(d.Description),
		"agentVersion":    llx.IntData(d.Agent.Version),
		"cronExpression":  llx.NilData,
		"timezone":        llx.NilData,
		"lastRunAt":       llx.NilData,
		"upcomingRunsAt":  llx.ArrayData([]any{}, types.Time),
		"status":          llx.StringData(string(d.Status)),
		"pausedReason":    llx.NilData,
		"pausedErrorType": llx.NilData,
		"asyncTools":      asyncToolsEnabled(d.AsyncTools),
		"budgetAmount":    llx.NilData,
		"budgetCurrency":  llx.NilData,
		"metadata":        llx.MapData(toInterfaceMap(d.Metadata), types.String),
		"createdAt":       llx.TimeDataPtr(nullableTime(d.CreatedAt)),
		"updatedAt":       llx.TimeDataPtr(nullableTime(d.UpdatedAt)),
		"archivedAt":      llx.TimeDataPtr(nullableTime(d.ArchivedAt)),
	}

	if d.JSON.Schedule.Valid() {
		args["cronExpression"] = llx.StringDataPtr(nullableString(d.Schedule.Expression))
		args["timezone"] = llx.StringDataPtr(nullableString(d.Schedule.Timezone))
		args["lastRunAt"] = llx.TimeDataPtr(nullableTime(d.Schedule.LastRunAt))
		upcoming := make([]any, 0, len(d.Schedule.UpcomingRunsAt))
		for _, t := range d.Schedule.UpcomingRunsAt {
			upcoming = append(upcoming, &t)
		}
		args["upcomingRunsAt"] = llx.ArrayData(upcoming, types.Time)
	}

	if d.JSON.PausedReason.Valid() && d.PausedReason.Type != "" {
		args["pausedReason"] = llx.StringData(d.PausedReason.Type)
		if d.PausedReason.Type == "error" {
			args["pausedErrorType"] = llx.StringDataPtr(nullableString(d.PausedReason.Error.Type))
		}
	}

	if d.JSON.Budget.Valid() && d.Budget.JSON.MaxListCost.Valid() {
		amount, err := minorUnits(d.Budget.MaxListCost.Amount)
		if err != nil {
			return nil, fmt.Errorf("deployment %s budget: %w", d.ID, err)
		}
		args["budgetAmount"] = amount
		args["budgetCurrency"] = llx.StringDataPtr(nullableString(string(d.Budget.MaxListCost.Currency)))
	}

	return args, nil
}

func (r *mqlClaudeDeployment) agent() (*mqlClaudeAgent, error) {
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

func (r *mqlClaudeDeployment) environment() (*mqlClaudeEnvironment, error) {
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

func (r *mqlClaudeDeployment) vaults() ([]any, error) {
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

func (r *mqlClaudeDeployment) runs() ([]any, error) {
	client := conn(r.MqlRuntime).Client()
	runs, err := collectCursorPages(client.Beta.DeploymentRuns.List(context.Background(),
		anthropic.BetaDeploymentRunListParams{Limit: anthropic.Int(100), DeploymentID: anthropic.String(r.Id.Data)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing runs of deployment %s: %w", r.Id.Data, err), parentMissing)
	}

	res := make([]any, 0, len(runs))
	for _, run := range runs {
		mqlRun, err := CreateResource(r.MqlRuntime, "claude.deployment.run", deploymentRunArgs(run))
		if err != nil {
			return nil, err
		}
		mqlRun.(*mqlClaudeDeploymentRun).cacheSessionID = run.SessionID
		res = append(res, mqlRun)
	}
	return res, nil
}

// claude.deployment.run

type mqlClaudeDeploymentRunInternal struct {
	cacheSessionID string
}

// deploymentRunArgs maps a deployment run onto resource arguments. Exactly one
// of a session and an error is set on a run, so the error type is null for a
// run that created its session.
func deploymentRunArgs(run anthropic.BetaManagedAgentsDeploymentRun) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":         llx.StringData(run.ID),
		"id":           llx.StringData(run.ID),
		"triggerType":  llx.StringDataPtr(nullableString(run.TriggerContext.Type)),
		"errorType":    llx.StringDataPtr(nullableString(run.Error.Type)),
		"agentVersion": llx.IntData(run.Agent.Version),
		"createdAt":    llx.TimeDataPtr(nullableTime(run.CreatedAt)),
	}
}

func (r *mqlClaudeDeploymentRun) session() (*mqlClaudeSession, error) {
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

// claude.session.deployment

func (r *mqlClaudeSession) deployment() (*mqlClaudeDeployment, error) {
	d, ok, err := lookupClaudeChild[*mqlClaudeDeployment](r.MqlRuntime, r.cacheDeploymentID, (*mqlClaude).GetDeployments)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Deployment.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return d, nil
}
