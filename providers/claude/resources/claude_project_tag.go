// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
)

const projectTagsScope = "read:project_tags"

// claude.organization.projectTagKey

func (r *mqlClaudeOrganization) projectTagKeys() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	keys, err := collectCursorPages(client.Beta.Organization.Apps.ProjectTagKeys.List(
		context.Background(), anthropic.BetaOrganizationAppProjectTagKeyListParams{
			Limit:           anthropic.Int(100),
			IncludeArchived: anthropic.Bool(true),
		}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing project tag keys: %w", err), endpointUnavailable, projectTagsScope)
	}

	res := make([]any, 0, len(keys))
	for _, k := range keys {
		mqlKey, err := CreateResource(r.MqlRuntime, "claude.organization.projectTagKey", projectTagKeyArgs(k))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlKey)
	}
	return res, nil
}

// projectTagKeyArgs maps a project tag key onto resource arguments. The API
// sends archived_at as null while the key is active. A response without
// allow_on_chats_and_sessions leaves that field null rather than false.
func projectTagKeyArgs(k anthropic.BetaProjectTagKey) map[string]*llx.RawData {
	onChats := llx.NilData
	if k.JSON.AllowOnChatsAndSessions.Valid() {
		onChats = llx.BoolData(k.AllowOnChatsAndSessions)
	}
	return map[string]*llx.RawData{
		"__id":                    llx.StringData(k.ID),
		"id":                      llx.StringData(k.ID),
		"key":                     llx.StringData(k.Key),
		"allowAnyValue":           llx.BoolData(k.AllowAnyValue),
		"allowOnChatsAndSessions": onChats,
		"archived":                llx.BoolData(!k.ArchivedAt.IsZero()),
		"archivedAt":              llx.TimeDataPtr(nullableTime(k.ArchivedAt)),
		"createdAt":               llx.TimeDataPtr(nullableTime(k.CreatedAt)),
	}
}

func (r *mqlClaudeOrganizationProjectTagKey) values() ([]any, error) {
	// A key that allows any value has no list, and the API refuses to list
	// one (tag_key_not_list), even when a list remains from before the switch.
	if r.AllowAnyValue.Data {
		return []any{}, nil
	}

	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	values, err := collectCursorPages(client.Beta.Organization.Apps.ProjectTagKeys.Values.List(
		context.Background(), r.Id.Data, anthropic.BetaOrganizationAppProjectTagKeyValueListParams{
			Limit:           anthropic.Int(100),
			IncludeArchived: anthropic.Bool(true),
		}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing values of project tag key %s: %w", r.Id.Data, err), parentMissing, projectTagsScope)
	}

	res := make([]any, 0, len(values))
	for _, v := range values {
		mqlValue, err := CreateResource(r.MqlRuntime, "claude.organization.projectTagValue", projectTagValueArgs(r.Id.Data, v))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlValue)
	}
	return res, nil
}

// projectTagValueArgs maps a listed tag value onto resource arguments. A
// value is unique only within its key, so the key's id is part of __id.
func projectTagValueArgs(keyID string, v anthropic.BetaProjectTagValue) map[string]*llx.RawData {
	if v.ProjectTagKeyID != "" {
		keyID = v.ProjectTagKeyID
	}
	return map[string]*llx.RawData{
		"__id":       llx.StringData(keyID + "/" + v.Value),
		"value":      llx.StringData(v.Value),
		"archived":   llx.BoolData(!v.ArchivedAt.IsZero()),
		"archivedAt": llx.TimeDataPtr(nullableTime(v.ArchivedAt)),
		"createdAt":  llx.TimeDataPtr(nullableTime(v.CreatedAt)),
	}
}
