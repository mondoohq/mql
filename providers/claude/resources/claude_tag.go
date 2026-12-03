// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// claudeTagSettingsArgs maps the Claude in Slack settings in effect onto
// resource arguments shared by workspaces and channels. Settings are read
// with include_inherited, so enabled and guest policy are always set, and
// model, environment and instructions are null only when no settings level
// sets them.
func claudeTagSettingsArgs(s anthropic.BetaClaudeTagSettings, args map[string]*llx.RawData) {
	args["enabled"] = llx.BoolData(s.Enabled)
	args["model"] = llx.StringDataPtr(nullableString(s.Model))
	args["guestPolicy"] = llx.StringDataPtr(nullableString(s.GuestPolicy.Type))
	args["instructions"] = llx.StringDataPtr(nullableString(s.Instructions))
}

// claudeTagEnvironment resolves the environment Claude's sessions run in. A
// self-hosted runner pool (ccpool_) is not an environment and reads as null.
func claudeTagEnvironment(runtime *plugin.Runtime, id string, field *plugin.TValue[*mqlClaudeEnvironment]) (*mqlClaudeEnvironment, error) {
	env, ok, err := lookupClaudeChild[*mqlClaudeEnvironment](runtime, id, (*mqlClaude).GetEnvironments)
	if err != nil {
		return nil, err
	}
	if !ok {
		field.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return env, nil
}

// claude.organization.slackWorkspace

type mqlClaudeOrganizationSlackWorkspaceInternal struct {
	cacheEnvironmentID string
}

func (r *mqlClaudeOrganization) slackWorkspaces() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	workspaces, err := collectCursorPages(client.Beta.Organization.ClaudeTag.SlackWorkspaces.List(context.Background(),
		anthropic.BetaOrganizationClaudeTagSlackWorkspaceListParams{Limit: anthropic.Int(100), IncludeInherited: anthropic.Bool(true)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing Claude in Slack workspaces: %w", err), endpointUnavailable)
	}

	res := make([]any, 0, len(workspaces))
	for _, w := range workspaces {
		mqlWs, err := CreateResource(r.MqlRuntime, "claude.organization.slackWorkspace", slackWorkspaceArgs(w))
		if err != nil {
			return nil, err
		}
		mqlWs.(*mqlClaudeOrganizationSlackWorkspace).cacheEnvironmentID = w.Settings.EnvironmentID
		res = append(res, mqlWs)
	}
	return res, nil
}

func slackWorkspaceArgs(w anthropic.BetaClaudeTagSlackWorkspace) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":             llx.StringData(w.ID),
		"id":               llx.StringData(w.ID),
		"slackWorkspaceId": llx.StringData(w.Slack.WorkspaceID),
		"createdAt":        llx.TimeDataPtr(nullableTime(w.CreatedAt)),
		"updatedAt":        llx.TimeDataPtr(nullableTime(w.UpdatedAt)),
	}
	claudeTagSettingsArgs(w.Settings, args)
	return args
}

func (r *mqlClaudeOrganizationSlackWorkspace) environment() (*mqlClaudeEnvironment, error) {
	return claudeTagEnvironment(r.MqlRuntime, r.cacheEnvironmentID, &r.Environment)
}

func (r *mqlClaudeOrganizationSlackWorkspace) channels() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	channels, err := collectCursorPages(client.Beta.Organization.ClaudeTag.SlackChannels.List(context.Background(),
		anthropic.BetaOrganizationClaudeTagSlackChannelListParams{
			SlackWorkspaceID: r.SlackWorkspaceId.Data,
			Limit:            anthropic.Int(100),
			IncludeInherited: anthropic.Bool(true),
		}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing Claude in Slack channels of %s: %w", r.SlackWorkspaceId.Data, err), parentMissing)
	}

	res := make([]any, 0, len(channels))
	for _, c := range channels {
		mqlCh, err := CreateResource(r.MqlRuntime, "claude.organization.slackWorkspace.channel", slackChannelArgs(c))
		if err != nil {
			return nil, err
		}
		mqlCh.(*mqlClaudeOrganizationSlackWorkspaceChannel).cacheEnvironmentID = c.Settings.EnvironmentID
		res = append(res, mqlCh)
	}
	return res, nil
}

// claude.organization.slackWorkspace.channel

type mqlClaudeOrganizationSlackWorkspaceChannelInternal struct {
	cacheEnvironmentID string
}

func slackChannelArgs(c anthropic.BetaClaudeTagSlackChannel) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":           llx.StringData(c.ID),
		"id":             llx.StringData(c.ID),
		"slackChannelId": llx.StringData(c.Slack.ChannelID),
		"replyMode":      llx.StringDataPtr(nullableString(c.Settings.ReplyMode.Type)),
		"createdAt":      llx.TimeDataPtr(nullableTime(c.CreatedAt)),
		"updatedAt":      llx.TimeDataPtr(nullableTime(c.UpdatedAt)),
	}
	claudeTagSettingsArgs(c.Settings, args)
	return args
}

func (r *mqlClaudeOrganizationSlackWorkspaceChannel) environment() (*mqlClaudeEnvironment, error) {
	return claudeTagEnvironment(r.MqlRuntime, r.cacheEnvironmentID, &r.Environment)
}
