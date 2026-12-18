// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"strconv"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// The spend limit list is a beta read that must name its beta header.
const spendLimitReadsBeta anthropic.AnthropicBeta = "spend-limit-reads-2026-09-26"

// claude.organization.spendLimit

type mqlClaudeOrganizationSpendLimitInternal struct {
	cacheUserID             string
	cacheRbacGroupID        string
	cacheWorkspaceID        string
	cacheAutoRaiseRequestID string
}

func (r *mqlClaudeOrganization) spendLimits() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	limits, err := collectCursorPages(client.Beta.Organization.SpendLimits.List(
		context.Background(), anthropic.BetaOrganizationSpendLimitListParams{
			Limit: anthropic.Int(100),
			Betas: []anthropic.AnthropicBeta{spendLimitReadsBeta},
		}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing spend limits: %w", err), endpointUnavailable)
	}

	res := make([]any, 0, len(limits))
	for _, l := range limits {
		args, err := spendLimitArgs(l)
		if err != nil {
			return nil, err
		}
		mqlLimit, err := CreateResource(r.MqlRuntime, "claude.organization.spendLimit", args)
		if err != nil {
			return nil, err
		}
		ref := mqlLimit.(*mqlClaudeOrganizationSpendLimit)
		ref.cacheUserID = l.Scope.UserID
		ref.cacheRbacGroupID = l.Scope.RBACGroupID
		ref.cacheWorkspaceID = l.Scope.WorkspaceID
		ref.cacheAutoRaiseRequestID = l.AutoRaise.SpendLimitIncreaseRequestID
		res = append(res, mqlLimit)
	}
	return res, nil
}

// spendLimitArgs maps a configured spend limit onto resource arguments. A
// null amount means the scope has no numeric cap and stays null: zero would
// read as a cap that blocks all spend.
func spendLimitArgs(l anthropic.BetaSpendLimit) (map[string]*llx.RawData, error) {
	amount, err := minorUnits(l.Amount)
	if err != nil {
		return nil, fmt.Errorf("spend limit %s: %w", l.ID, err)
	}
	raise, err := autoRaiseArgs(l.AutoRaise, l.JSON.AutoRaise.Valid())
	if err != nil {
		return nil, fmt.Errorf("spend limit %s: %w", l.ID, err)
	}
	return mergeArgs(raise, map[string]*llx.RawData{
		"__id":      llx.StringData(l.ID),
		"id":        llx.StringData(l.ID),
		"amount":    amount,
		"currency":  llx.StringData(l.Currency),
		"enabled":   llx.BoolData(l.IsEnabled),
		"period":    llx.StringData(string(l.Period)),
		"scopeType": llx.StringDataPtr(nullableString(l.Scope.Type)),
		"seatTier":  llx.StringDataPtr(nullableString(l.Scope.SeatTier)),
		"service":   llx.StringDataPtr(nullableString(l.Scope.Service)),
		"createdAt": llx.TimeDataPtr(nullableTime(l.CreatedAt)),
		"updatedAt": llx.TimeDataPtr(nullableTime(l.UpdatedAt)),
	}), nil
}

// mergeArgs copies extra into args and returns args.
func mergeArgs(extra, args map[string]*llx.RawData) map[string]*llx.RawData {
	for k, v := range extra {
		args[k] = v
	}
	return args
}

// autoRaiseArgs maps the automatic raise of a limit onto the autoRaise*
// fields, all null when the limit was not raised automatically.
func autoRaiseArgs(ar anthropic.BetaSpendLimitAutoRaise, present bool) (map[string]*llx.RawData, error) {
	args := map[string]*llx.RawData{
		"autoRaiseExpiresAt":       llx.NilData,
		"autoRaiseRevertsTo":       llx.NilData,
		"autoRaiseRevertsToAmount": llx.NilData,
	}
	if !present {
		return args, nil
	}
	args["autoRaiseExpiresAt"] = llx.TimeDataPtr(nullableTime(ar.ExpiresAt))
	args["autoRaiseRevertsTo"] = llx.StringDataPtr(nullableString(ar.RevertsTo.Type))
	if ar.RevertsTo.Type == "amount" {
		amount, err := minorUnits(ar.RevertsTo.Amount)
		if err != nil {
			return nil, err
		}
		args["autoRaiseRevertsToAmount"] = amount
	}
	return args, nil
}

// lookupSpendLimitIncreaseRequest resolves an increase request id through the
// organization's cached request list.
func lookupSpendLimitIncreaseRequest(runtime *plugin.Runtime, id string) (*mqlClaudeOrganizationSpendLimitIncreaseRequest, bool, error) {
	return lookupOrganizationChild[*mqlClaudeOrganizationSpendLimitIncreaseRequest](
		runtime, id, (*mqlClaudeOrganization).GetSpendLimitIncreaseRequests)
}

func (r *mqlClaudeOrganizationSpendLimit) autoRaiseIncreaseRequest() (*mqlClaudeOrganizationSpendLimitIncreaseRequest, error) {
	req, ok, err := lookupSpendLimitIncreaseRequest(r.MqlRuntime, r.cacheAutoRaiseRequestID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.AutoRaiseIncreaseRequest.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return req, nil
}

func (r *mqlClaudeOrganizationSpendLimit) user() (*mqlClaudeOrganizationMember, error) {
	member, ok, err := lookupMember(r.MqlRuntime, r.cacheUserID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.User.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return member, nil
}

func (r *mqlClaudeOrganizationSpendLimit) rbacGroup() (*mqlClaudeOrganizationRbacGroup, error) {
	group, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationRbacGroup](
		r.MqlRuntime, r.cacheRbacGroupID, (*mqlClaudeOrganization).GetRbacGroups)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.RbacGroup.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return group, nil
}

func (r *mqlClaudeOrganizationSpendLimit) workspace() (*mqlClaudeOrganizationWorkspace, error) {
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

func (r *mqlClaudeOrganizationEffectiveSpendLimit) spendLimit() (*mqlClaudeOrganizationSpendLimit, error) {
	limit, ok, err := lookupOrganizationChild[*mqlClaudeOrganizationSpendLimit](
		r.MqlRuntime, r.cacheSpendLimitID, (*mqlClaudeOrganization).GetSpendLimits)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.SpendLimit.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return limit, nil
}

// claude.organization.spendLimitIncreaseRequest

type mqlClaudeOrganizationSpendLimitIncreaseRequestInternal struct {
	cacheRequesterID string
	cacheResolverID  string
}

func (r *mqlClaudeOrganization) spendLimitIncreaseRequests() ([]any, error) {
	client, err := adminSDKClient(r.MqlRuntime)
	if err != nil {
		return nil, err
	}

	requests, err := collectCursorPages(client.Beta.Organization.SpendLimits.IncreaseRequests.List(
		context.Background(), anthropic.BetaOrganizationSpendLimitIncreaseRequestListParams{Limit: anthropic.Int(100)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing spend limit increase requests: %w", err), endpointUnavailable)
	}

	res := make([]any, 0, len(requests))
	for _, req := range requests {
		args, err := spendLimitIncreaseRequestArgs(req)
		if err != nil {
			return nil, err
		}
		mqlReq, err := CreateResource(r.MqlRuntime, "claude.organization.spendLimitIncreaseRequest", args)
		if err != nil {
			return nil, err
		}
		ref := mqlReq.(*mqlClaudeOrganizationSpendLimitIncreaseRequest)
		ref.cacheRequesterID = req.Actor.UserID
		ref.cacheResolverID = req.ResolvedBy.UserID
		res = append(res, mqlReq)
	}
	return res, nil
}

// spendLimitIncreaseRequestArgs maps an increase request onto resource
// arguments. A pending request has no resolver, so the resolver fields read
// as null rather than as an empty actor.
func spendLimitIncreaseRequestArgs(req anthropic.BetaSpendLimitIncreaseRequest) (map[string]*llx.RawData, error) {
	limit := llx.NilData
	if req.SpendSummary.JSON.Amount.Valid() {
		v, err := minorUnits(req.SpendSummary.Amount)
		if err != nil {
			return nil, fmt.Errorf("spend limit increase request %s: %w", req.ID, err)
		}
		limit = v
	}

	spend := llx.NilData
	if req.SpendSummary.JSON.PeriodToDateSpend.Valid() && req.SpendSummary.PeriodToDateSpend != "" {
		v, err := strconv.ParseFloat(req.SpendSummary.PeriodToDateSpend, 64)
		if err != nil {
			return nil, llx.MalformedData(fmt.Errorf("parsing period-to-date spend %q: %w", req.SpendSummary.PeriodToDateSpend, err))
		}
		spend = llx.FloatData(v)
	}

	resolverType := llx.NilData
	if req.JSON.ResolvedBy.Valid() {
		resolverType = llx.StringDataPtr(nullableString(req.ResolvedBy.Type))
	}

	resolutionType := llx.NilData
	autoAmount, autoIncrease := llx.NilData, llx.NilData
	if req.JSON.Resolution.Valid() {
		resolutionType = llx.StringDataPtr(nullableString(req.Resolution.Type))
		if req.Resolution.Type == "auto_approval" {
			var err error
			if autoAmount, err = minorUnits(req.Resolution.Amount); err != nil {
				return nil, fmt.Errorf("spend limit increase request %s: %w", req.ID, err)
			}
			if autoIncrease, err = minorUnits(req.Resolution.IncreaseAmount); err != nil {
				return nil, fmt.Errorf("spend limit increase request %s: %w", req.ID, err)
			}
		}
	}

	return map[string]*llx.RawData{
		"resolutionType":             resolutionType,
		"autoApprovedAmount":         autoAmount,
		"autoApprovedIncreaseAmount": autoIncrease,
		"__id":                       llx.StringData(req.ID),
		"id":                         llx.StringData(req.ID),
		"status":                     llx.StringData(string(req.Status)),
		"period":                     llx.StringData(string(req.Period)),
		"requesterType":              llx.StringDataPtr(nullableString(req.Actor.Type)),
		"resolverType":               resolverType,
		"resolvedAt":                 llx.TimeDataPtr(nullableTime(req.ResolvedAt)),
		"limitAmount":                limit,
		"periodToDateSpend":          spend,
		"currency":                   llx.StringDataPtr(nullableString(req.SpendSummary.Currency)),
		"createdAt":                  llx.TimeDataPtr(nullableTime(req.CreatedAt)),
	}, nil
}

func (r *mqlClaudeOrganizationSpendLimitIncreaseRequest) requester() (*mqlClaudeOrganizationMember, error) {
	member, ok, err := lookupMember(r.MqlRuntime, r.cacheRequesterID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.Requester.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return member, nil
}

func (r *mqlClaudeOrganizationSpendLimitIncreaseRequest) resolvedBy() (*mqlClaudeOrganizationMember, error) {
	member, ok, err := lookupMember(r.MqlRuntime, r.cacheResolverID)
	if err != nil {
		return nil, err
	}
	if !ok {
		r.ResolvedBy.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	return member, nil
}
