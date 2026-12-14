// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"net/http"
	"sync"

	abstractions "github.com/microsoft/kiota-abstractions-go"
	msgraphsdkgo "github.com/microsoftgraph/msgraph-sdk-go"
	igmodels "github.com/microsoftgraph/msgraph-sdk-go/models/identitygovernance"
	"github.com/microsoftgraph/msgraph-sdk-go/users"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/ms365/connection"
	"go.mondoo.com/mql/types"
)

// lifecyclePolicyKind* name the lifecycle policy subtypes this provider
// models. lifecyclePolicyKindUnknown is reported for a subtype Microsoft Graph
// added after this code was written.
const (
	lifecyclePolicyKindGuest         = "guest"
	lifecyclePolicyKindAgentIdentity = "agentIdentity"
	lifecyclePolicyKindUnknown       = "unknown"
)

// lifecyclePolicyKind names the identities a lifecycle policy governs, from
// the concrete type Microsoft Graph deserialized.
func lifecyclePolicyKind(policy igmodels.LifecyclePolicyable) string {
	switch policy.(type) {
	case *igmodels.GuestLifecyclePolicy:
		return lifecyclePolicyKindGuest
	case *igmodels.AgentIdentityLifecyclePolicy:
		return lifecyclePolicyKindAgentIdentity
	}
	return lifecyclePolicyKindUnknown
}

// lifecycleEnforcementAction names the enforcement action of a lifecycle
// policy and, for disableThenDelete, the days between disabling and deleting.
// No action reads as null; an action this provider does not model reads as
// unknown.
func lifecycleEnforcementAction(action igmodels.LifecyclePolicyEnforcementActionable) (*string, *int64) {
	var kind string
	var deletionGrace *int64
	switch a := action.(type) {
	case nil:
		return nil, nil
	case *igmodels.DisableOnlyEnforcementAction:
		kind = "disableOnly"
	case *igmodels.DeleteOnlyEnforcementAction:
		kind = "deleteOnly"
	case *igmodels.DisableThenDeleteEnforcementAction:
		kind = "disableThenDelete"
		deletionGrace = int32PtrToInt64(a.GetDeletionGracePeriodInDays())
	default:
		kind = lifecyclePolicyKindUnknown
	}
	return &kind, deletionGrace
}

// lifecycleRuleType names the check a lifecycle policy rule performs, from
// the concrete type Microsoft Graph deserialized.
func lifecycleRuleType(rule igmodels.LifecyclePolicyRuleable) string {
	switch rule.(type) {
	case *igmodels.InactivityRule:
		return "inactivity"
	case *igmodels.SponsorPresenceRule:
		return "sponsorPresence"
	case *igmodels.InvitationRedemptionRule:
		return "invitationRedemption"
	case *igmodels.PeriodicAttestationRule:
		return "periodicAttestation"
	case *igmodels.AccessPackageAssignmentRequiredRule:
		return "accessPackageAssignmentRequired"
	}
	return lifecyclePolicyKindUnknown
}

func int32PtrToInt64(v *int32) *int64 {
	if v == nil {
		return nil
	}
	vv := int64(*v)
	return &vv
}

func int32SliceToAny(values []int32) []any {
	res := make([]any, 0, len(values))
	for _, v := range values {
		res = append(res, int64(v))
	}
	return res
}

type mqlMicrosoftIdentityAndAccessLifecyclePolicyInternal struct {
	reportOnce sync.Once
	report     igmodels.LifecyclePolicyReportable
	reportErr  error
}

func (a *mqlMicrosoftIdentityAndAccess) lifecyclePolicies() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.Ms365Connection)
	graphClient, err := conn.GraphClient()
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	resp, err := graphClient.IdentityGovernance().LifecycleWorkflows().LifecyclePolicies().Get(ctx, nil)
	if err != nil {
		return nil, classifyLifecycleWorkflowsError(err)
	}
	if resp == nil {
		return []any{}, nil
	}
	policies, err := iterate[igmodels.LifecyclePolicyable](ctx, resp, graphClient.GetAdapter(), igmodels.CreateLifecyclePolicyCollectionResponseFromDiscriminatorValue)
	if err != nil {
		return nil, classifyLifecycleWorkflowsError(err)
	}

	res := []any{}
	for _, policy := range policies {
		if policy == nil || policy.GetId() == nil {
			continue
		}
		args, err := newLifecyclePolicyArgs(policy)
		if err != nil {
			return nil, err
		}
		mqlPolicy, err := CreateResource(a.MqlRuntime, ResourceMicrosoftIdentityAndAccessLifecyclePolicy, args)
		if err != nil {
			return nil, err
		}
		res = append(res, mqlPolicy)
	}
	return res, nil
}

// newLifecyclePolicyArgs maps one lifecycle policy onto the arguments of the
// lifecycle policy resource.
func newLifecyclePolicyArgs(policy igmodels.LifecyclePolicyable) (map[string]*llx.RawData, error) {
	scope, err := kiotaToDict(policy.GetScope())
	if err != nil {
		return nil, err
	}
	scopeData := llx.NilData
	if scope != nil {
		scopeData = llx.DictData(scope)
	}

	enforcementAction, deletionGrace := lifecycleEnforcementAction(policy.GetEnforcementAction())

	offsets := llx.NilData
	recipients := llx.NilData
	if n := policy.GetNotificationSchedule(); n != nil {
		offsets = llx.ArrayData(int32SliceToAny(n.GetOffsetsAfterNonComplianceInDays()), types.Int)
		recipients = llx.ArrayData(convert.SliceAnyToInterface(n.GetAdditionalFallbackRecipients()), types.String)
	}

	return map[string]*llx.RawData{
		"__id":                           llx.StringDataPtr(policy.GetId()),
		"id":                             llx.StringDataPtr(policy.GetId()),
		"displayName":                    llx.StringDataPtr(policy.GetDisplayName()),
		"description":                    llx.StringDataPtr(policy.GetDescription()),
		"kind":                           llx.StringData(lifecyclePolicyKind(policy)),
		"isEnabled":                      llx.BoolDataPtr(policy.GetIsEnabled()),
		"gracePeriodInDays":              llx.IntDataPtr(int32PtrToInt64(policy.GetGracePeriodInDays())),
		"policySource":                   llx.StringDataPtr(enumPtrString(policy.GetPolicySource())),
		"versionNumber":                  llx.IntDataPtr(int32PtrToInt64(policy.GetVersionNumber())),
		"createdDateTime":                graphTimeData(policy.GetCreatedDateTime()),
		"lastModifiedDateTime":           graphTimeData(policy.GetLastModifiedDateTime()),
		"scope":                          scopeData,
		"enforcementAction":              llx.StringDataPtr(enforcementAction),
		"deletionGracePeriodInDays":      llx.IntDataPtr(deletionGrace),
		"notificationOffsetsInDays":      offsets,
		"notificationFallbackRecipients": recipients,
	}, nil
}

func (p *mqlMicrosoftIdentityAndAccessLifecyclePolicy) rules() ([]any, error) {
	conn := p.MqlRuntime.Connection.(*connection.Ms365Connection)
	graphClient, err := conn.GraphClient()
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	resp, err := graphClient.IdentityGovernance().LifecycleWorkflows().LifecyclePolicies().
		ByLifecyclePolicyId(p.Id.Data).Rules().Get(ctx, nil)
	if err != nil {
		return nil, classifyLifecycleWorkflowsError(err)
	}
	if resp == nil {
		return []any{}, nil
	}
	rules, err := iterate[igmodels.LifecyclePolicyRuleable](ctx, resp, graphClient.GetAdapter(), igmodels.CreateLifecyclePolicyRuleCollectionResponseFromDiscriminatorValue)
	if err != nil {
		return nil, classifyLifecycleWorkflowsError(err)
	}

	res := []any{}
	for _, rule := range rules {
		if rule == nil || rule.GetId() == nil {
			continue
		}
		mqlRule, err := CreateResource(p.MqlRuntime, ResourceMicrosoftIdentityAndAccessLifecyclePolicyRule, newLifecyclePolicyRuleArgs(p.Id.Data, rule))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlRule)
	}
	return res, nil
}

// newLifecyclePolicyRuleArgs maps one rule onto the arguments of the rule
// resource. Only the threshold of the rule's own type carries a value; the
// others read null. Rule ids are only unique within a policy, so the policy id
// is part of the cache key.
func newLifecyclePolicyRuleArgs(policyID string, rule igmodels.LifecyclePolicyRuleable) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":                                llx.StringData(policyID + "/rules/" + convert.ToValue(rule.GetId())),
		"id":                                  llx.StringDataPtr(rule.GetId()),
		"ruleType":                            llx.StringData(lifecycleRuleType(rule)),
		"isEnabled":                           llx.BoolDataPtr(rule.GetIsEnabled()),
		"gracePeriodInDays":                   llx.IntDataPtr(int32PtrToInt64(rule.GetGracePeriodInDays())),
		"lastActivityThresholdInDays":         llx.NilData,
		"minimumSponsorCount":                 llx.NilData,
		"invitationRedemptionThresholdInDays": llx.NilData,
		"attestationIntervalInDays":           llx.NilData,
	}
	switch r := rule.(type) {
	case *igmodels.InactivityRule:
		args["lastActivityThresholdInDays"] = llx.IntDataPtr(int32PtrToInt64(r.GetLastActivityThresholdInDays()))
	case *igmodels.SponsorPresenceRule:
		args["minimumSponsorCount"] = llx.IntDataPtr(int32PtrToInt64(r.GetMinimumSponsorCount()))
	case *igmodels.InvitationRedemptionRule:
		args["invitationRedemptionThresholdInDays"] = llx.IntDataPtr(int32PtrToInt64(r.GetInvitationRedemptionThresholdInDays()))
	case *igmodels.PeriodicAttestationRule:
		args["attestationIntervalInDays"] = llx.IntDataPtr(int32PtrToInt64(r.GetAttestationIntervalInDays()))
	}
	return args
}

// fetchReport reads the policy's latest processing report once; both report
// fields share it. A policy without a report reads null.
func (p *mqlMicrosoftIdentityAndAccessLifecyclePolicy) fetchReport() (igmodels.LifecyclePolicyReportable, error) {
	p.reportOnce.Do(func() {
		conn := p.MqlRuntime.Connection.(*connection.Ms365Connection)
		graphClient, err := conn.GraphClient()
		if err != nil {
			p.reportErr = err
			return
		}
		report, err := graphClient.IdentityGovernance().LifecycleWorkflows().LifecyclePolicies().
			ByLifecyclePolicyId(p.Id.Data).Report().Get(context.Background(), nil)
		if err != nil {
			if graphStatusCode(err) == http.StatusNotFound {
				return
			}
			p.reportErr = classifyLifecycleWorkflowsError(err)
			return
		}
		p.report = report
	})
	return p.report, p.reportErr
}

func (p *mqlMicrosoftIdentityAndAccessLifecyclePolicy) subjectsInScopeCount() (int64, error) {
	report, err := p.fetchReport()
	if err != nil {
		return 0, err
	}
	if report == nil || report.GetSubjectsInScopeCount() == nil {
		p.SubjectsInScopeCount.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return int64(*report.GetSubjectsInScopeCount()), nil
}

func (p *mqlMicrosoftIdentityAndAccessLifecyclePolicy) scopeProcessing() (any, error) {
	report, err := p.fetchReport()
	if err != nil {
		return nil, err
	}
	if report == nil || report.GetScopeProcessing() == nil {
		p.ScopeProcessing.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	d, err := kiotaToDict(report.GetScopeProcessing())
	if err != nil {
		return nil, err
	}
	return d, nil
}

// priority reads the tenant's priority configurations and reports the
// policy's 1-based position in the first one that lists it.
func (p *mqlMicrosoftIdentityAndAccessLifecyclePolicy) priority() (int64, error) {
	iam, err := identityAndAccessSingleton(p.MqlRuntime)
	if err != nil {
		return 0, err
	}
	configs, err := iam.lifecyclePolicyPriorities()
	if err != nil {
		return 0, err
	}
	if pos, ok := lifecyclePolicyPriority(configs, p.Id.Data); ok {
		return pos, nil
	}
	p.Priority.State = plugin.StateIsSet | plugin.StateIsNull
	return 0, nil
}

// lifecyclePolicyPriority returns the 1-based position of policyID in the
// first priority configuration that lists it.
func lifecyclePolicyPriority(configs []igmodels.LifecyclePolicyPriorityConfigurationable, policyID string) (int64, bool) {
	for _, c := range configs {
		if c == nil {
			continue
		}
		for i, id := range c.GetOrderedPolicyIds() {
			if id == policyID {
				return int64(i + 1), true
			}
		}
	}
	return 0, false
}

// lifecyclePriorityData memoizes the tenant's lifecycle policy priority
// configurations on the identityAndAccess singleton.
type lifecyclePriorityData struct {
	once    sync.Once
	configs []igmodels.LifecyclePolicyPriorityConfigurationable
	err     error
}

// lifecyclePolicyPriorities reads the tenant's lifecycle policy priority
// configurations once for every policy.
func (a *mqlMicrosoftIdentityAndAccess) lifecyclePolicyPriorities() ([]igmodels.LifecyclePolicyPriorityConfigurationable, error) {
	d := &a.lifecyclePriorities
	d.once.Do(func() {
		conn := a.MqlRuntime.Connection.(*connection.Ms365Connection)
		graphClient, err := conn.GraphClient()
		if err != nil {
			d.err = err
			return
		}
		ctx := context.Background()
		resp, err := graphClient.IdentityGovernance().LifecycleWorkflows().LifecyclePolicyPriorityConfigurations().Get(ctx, nil)
		if err != nil {
			d.err = classifyLifecycleWorkflowsError(err)
			return
		}
		if resp == nil {
			return
		}
		configs, err := iterate[igmodels.LifecyclePolicyPriorityConfigurationable](ctx, resp, graphClient.GetAdapter(), igmodels.CreateLifecyclePolicyPriorityConfigurationCollectionResponseFromDiscriminatorValue)
		if err != nil {
			d.err = classifyLifecycleWorkflowsError(err)
			return
		}
		d.configs = configs
	})
	return d.configs, d.err
}

// ---- per-user identity lifecycle ----

type mqlMicrosoftUserIdentityLifecycleInternal struct {
	cacheGoverningPolicyID string
}

func (a *mqlMicrosoftUser) identityLifecycle() (*mqlMicrosoftUserIdentityLifecycle, error) {
	ms, err := a.microsoftParent()
	if err != nil {
		return nil, err
	}
	v, err := ms.userBatches.identityLifecycle.resolve(a.Id.Data, ms.indexedUserIDs(), ms.loadUserIdentityLifecycles)
	if err != nil {
		return nil, err
	}
	if v == nil {
		a.IdentityLifecycle.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return v.(*mqlMicrosoftUserIdentityLifecycle), nil
}

// loadUserIdentityLifecycles builds the identity lifecycle resources of the
// given users from one batched Graph request.
func (m *mqlMicrosoft) loadUserIdentityLifecycles(ids []string) (map[string]any, map[string]error, error) {
	conn := m.MqlRuntime.Connection.(*connection.Ms365Connection)
	graphClient, err := conn.GraphClient()
	if err != nil {
		return nil, nil, err
	}
	lifecycles, errs, err := fetchUserIdentityLifecycles(context.Background(), graphClient, ids)
	if err != nil {
		return nil, nil, err
	}
	data := make(map[string]any, len(lifecycles))
	for id, lc := range lifecycles {
		res, err := newMqlUserIdentityLifecycle(m.MqlRuntime, id, lc)
		if err != nil {
			errs[id] = err
			continue
		}
		data[id] = res
	}
	return data, errs, nil
}

// fetchUserIdentityLifecycles reads the identity lifecycle of the given users
// in one batched Graph request, with the governing policy and the compliance
// issues expanded. A user no lifecycle policy evaluates answers 404 and is in
// neither result.
func fetchUserIdentityLifecycles(ctx context.Context, graphClient *msgraphsdkgo.GraphServiceClient, ids []string) (map[string]igmodels.UserIdentityLifecycleable, map[string]error, error) {
	cfg := &users.ItemLifecycleRequestBuilderGetRequestConfiguration{
		QueryParameters: &users.ItemLifecycleRequestBuilderGetQueryParameters{
			Expand: []string{"effectiveGoverningPolicy($select=id)", "complianceIssues"},
		},
	}
	build := func(id string) (*abstractions.RequestInformation, error) {
		return graphClient.Users().ByUserId(id).Lifecycle().ToGetRequestInformation(ctx, cfg)
	}
	data := make(map[string]igmodels.UserIdentityLifecycleable, len(ids))
	errs, statuses, err := batchEach(ctx, graphClient.GetAdapter(), ids, build, igmodels.CreateUserIdentityLifecycleFromDiscriminatorValue,
		func(id string, lc igmodels.UserIdentityLifecycleable) error {
			data[id] = lc
			return nil
		})
	if err != nil {
		return nil, nil, err
	}
	for id, code := range statuses {
		switch code {
		case http.StatusNotFound:
			delete(errs, id)
			delete(data, id)
		case http.StatusForbidden:
			// Graph answers both a missing permission and a missing license
			// with 403, and the batch sub-response gives no message to tell
			// them apart, so the error stays unclassified.
			errs[id] = fmt.Errorf("reading the identity lifecycle was refused (403): it needs the %s permission and a Microsoft Entra ID Governance license", permLifecycleWorkflowsReadAll)
			delete(data, id)
		}
	}
	return data, errs, nil
}

func newMqlUserIdentityLifecycle(runtime *plugin.Runtime, userID string, lc igmodels.UserIdentityLifecycleable) (*mqlMicrosoftUserIdentityLifecycle, error) {
	issues, err := convert.JsonToDictSlice(newComplianceIssues(lc.GetComplianceIssues()))
	if err != nil {
		return nil, err
	}
	res, err := CreateResource(runtime, ResourceMicrosoftUserIdentityLifecycle, map[string]*llx.RawData{
		"__id":                    llx.StringData(userID + "/identityLifecycle"),
		"complianceState":         llx.StringDataPtr(enumPtrString(lc.GetComplianceState())),
		"lastAttestationDateTime": graphTimeData(lc.GetLastAttestationDateTime()),
		"complianceIssues":        llx.ArrayData(issues, types.Dict),
	})
	if err != nil {
		return nil, err
	}
	mqlLc := res.(*mqlMicrosoftUserIdentityLifecycle)
	if p := lc.GetEffectiveGoverningPolicy(); p != nil {
		mqlLc.cacheGoverningPolicyID = convert.ToValue(p.GetId())
	}
	return mqlLc, nil
}

type complianceIssue struct {
	IssueCode                  *string  `json:"issueCode"`
	RuleType                   *string  `json:"ruleType"`
	Description                *string  `json:"description"`
	GoverningPolicyReferenceId *string  `json:"governingPolicyReferenceId"`
	AttestationBlockReasons    []string `json:"attestationBlockReasons"`
}

func newComplianceIssues(issues []igmodels.ComplianceIssueable) []complianceIssue {
	res := make([]complianceIssue, 0, len(issues))
	for _, issue := range issues {
		if issue == nil {
			continue
		}
		ci := complianceIssue{
			IssueCode:                  issue.GetIssueCode(),
			RuleType:                   issue.GetRuleType(),
			Description:                issue.GetDescription(),
			GoverningPolicyReferenceId: issue.GetGoverningPolicyReferenceId(),
		}
		if a, ok := issue.(*igmodels.AttestationComplianceIssue); ok {
			ci.AttestationBlockReasons = a.GetAttestationBlockReasons()
		}
		res = append(res, ci)
	}
	return res
}

// governingPolicy resolves the governing policy against the tenant's
// lifecycle policy list. A policy missing from the list reads null.
func (l *mqlMicrosoftUserIdentityLifecycle) governingPolicy() (*mqlMicrosoftIdentityAndAccessLifecyclePolicy, error) {
	if l.cacheGoverningPolicyID == "" {
		l.GoverningPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	iam, err := identityAndAccessSingleton(l.MqlRuntime)
	if err != nil {
		return nil, err
	}
	policies := iam.GetLifecyclePolicies()
	if policies.Error != nil {
		return nil, policies.Error
	}
	for _, r := range policies.Data {
		if p, ok := r.(*mqlMicrosoftIdentityAndAccessLifecyclePolicy); ok && p.Id.Data == l.cacheGoverningPolicyID {
			return p, nil
		}
	}
	l.GoverningPolicy.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
