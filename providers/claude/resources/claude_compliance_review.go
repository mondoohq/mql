// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"slices"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

const complianceReviewScope = "read:compliance_review_cases"

// claude.organization.complianceReviewCase

type mqlClaudeOrganizationComplianceReviewCaseInternal struct {
	cacheWorkspaceID    string
	cacheUserProfileIDs []string
}

func (r *mqlClaudeOrganization) complianceReviewCases() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cases, err := collectCursorPages(client.Beta.Compliance.Review.Cases.List(
		context.Background(), anthropic.BetaComplianceReviewCaseListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing compliance review cases: %w", err), endpointUnavailable, complianceReviewScope)
	}

	res := make([]any, 0, len(cases))
	for _, c := range cases {
		mqlCase, err := CreateResource(r.MqlRuntime, "claude.organization.complianceReviewCase", complianceReviewCaseArgs(c))
		if err != nil {
			return nil, err
		}
		rc := mqlCase.(*mqlClaudeOrganizationComplianceReviewCase)
		rc.cacheWorkspaceID = c.WorkspaceID
		rc.cacheUserProfileIDs = caseUserProfileIDs(c)
		res = append(res, mqlCase)
	}
	return res, nil
}

// complianceReviewCaseArgs maps a review case onto resource arguments. The
// flagged messages are counted, never read: a transcript names only a message
// and its user profile.
func complianceReviewCaseArgs(c anthropic.BetaComplianceReviewCase) map[string]*llx.RawData {
	categories := make([]any, 0, len(c.PolicyCategories))
	for _, p := range c.PolicyCategories {
		categories = append(categories, string(p))
	}

	closeReason := llx.NilData
	if c.Status.Type == "closed" {
		closeReason = llx.StringDataPtr(nullableString(string(c.Status.Reason.Type)))
	}

	enforcement := llx.NilData
	if c.JSON.EnforcementAction.Valid() {
		enforcement = llx.StringDataPtr(nullableString(c.EnforcementAction.Type))
	}

	return map[string]*llx.RawData{
		"__id":                llx.StringData(c.ID),
		"id":                  llx.StringData(c.ID),
		"status":              llx.StringDataPtr(nullableString(c.Status.Type)),
		"closeReason":         closeReason,
		"policyCategories":    llx.ArrayData(categories, types.String),
		"enforcementAction":   enforcement,
		"flaggedMessageCount": llx.IntData(int64(len(c.Transcripts))),
		"createdAt":           llx.TimeDataPtr(nullableTime(c.CreatedAt)),
		"updatedAt":           llx.TimeDataPtr(nullableTime(c.UpdatedAt)),
	}
}

// caseUserProfileIDs returns the distinct user profiles the flagged messages
// belong to, in the order they first appear.
func caseUserProfileIDs(c anthropic.BetaComplianceReviewCase) []string {
	var ids []string
	for _, t := range c.Transcripts {
		if t.UserProfileID != "" && !slices.Contains(ids, t.UserProfileID) {
			ids = append(ids, t.UserProfileID)
		}
	}
	return ids
}

func (r *mqlClaudeOrganizationComplianceReviewCase) workspace() (*mqlClaudeOrganizationWorkspace, error) {
	ws, ok, err := lookupWorkspace(r.MqlRuntime, r.cacheWorkspaceID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Workspace.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return ws, nil
}

func (r *mqlClaudeOrganizationComplianceReviewCase) userProfiles() ([]any, error) {
	res := []any{}
	for _, id := range r.cacheUserProfileIDs {
		p, ok, err := lookupUserProfile(r.MqlRuntime, id)
		if err != nil {
			return nil, err
		}
		if ok {
			res = append(res, p)
		}
	}
	return res, nil
}

func (r *mqlClaudeOrganizationComplianceReviewCase) notices() ([]any, error) {
	all, err := organizationList(r.MqlRuntime, (*mqlClaudeOrganization).GetComplianceReviewNotices)
	if err != nil {
		return nil, err
	}
	return noticesForCase(all, r.Id.Data), nil
}

// noticesForCase picks the notices whose case list names the case.
func noticesForCase(notices []any, caseID string) []any {
	res := []any{}
	for _, n := range notices {
		notice, ok := n.(*mqlClaudeOrganizationComplianceReviewNotice)
		if ok && slices.Contains(notice.cacheCaseIDs, caseID) {
			res = append(res, notice)
		}
	}
	return res
}

// claude.organization.complianceReviewNotice

type mqlClaudeOrganizationComplianceReviewNoticeInternal struct {
	cacheCaseIDs []string
}

func (r *mqlClaudeOrganization) complianceReviewNotices() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	notices, err := collectCursorPages(client.Beta.Compliance.Review.Notices.List(
		context.Background(), anthropic.BetaComplianceReviewNoticeListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing compliance review notices: %w", err), endpointUnavailable, complianceReviewScope)
	}

	res := make([]any, 0, len(notices))
	for _, n := range notices {
		mqlNotice, err := CreateResource(r.MqlRuntime, "claude.organization.complianceReviewNotice", complianceReviewNoticeArgs(n))
		if err != nil {
			return nil, err
		}
		mqlNotice.(*mqlClaudeOrganizationComplianceReviewNotice).cacheCaseIDs = n.CaseIDs
		res = append(res, mqlNotice)
	}
	return res, nil
}

func complianceReviewNoticeArgs(n anthropic.BetaComplianceReviewNotice) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":      llx.StringData(n.ID),
		"id":        llx.StringData(n.ID),
		"kind":      llx.StringDataPtr(nullableString(string(n.Kind.Type))),
		"message":   llx.StringData(n.Message),
		"respondBy": llx.TimeDataPtr(nullableTime(n.RespondBy)),
		"createdAt": llx.TimeDataPtr(nullableTime(n.CreatedAt)),
	}
}

func (r *mqlClaudeOrganizationComplianceReviewNotice) cases() ([]any, error) {
	return organizationChildrenByID[*mqlClaudeOrganizationComplianceReviewCase](
		r.MqlRuntime, r.cacheCaseIDs, (*mqlClaudeOrganization).GetComplianceReviewCases)
}
