// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/sagemaker"
	sagemakerTypes "github.com/aws/aws-sdk-go-v2/service/sagemaker/types"
	"github.com/aws/smithy-go"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
)

type mqlAwsSagemakerInternal struct {
	refusals regionRefusals
	// iamRoles holds the IAM roles user identities resolved to, by role name.
	// Many resources share a creator, and the role init looks a role up again
	// for every reference made by name.
	iamRoles sync.Map
}

func sagemakerRoot(runtime *plugin.Runtime) (*mqlAwsSagemaker, error) {
	res, err := CreateResource(runtime, ResourceAwsSagemaker, map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsSagemaker), nil
}

// sagemakerError classifies a refused SageMaker call. An error the caller
// already classified is returned as is.
func sagemakerError(err error, permission string) error {
	if Is400AccessDeniedError(err) && !errors.Is(err, llx.ErrForbidden) {
		return llx.Forbidden(err, llx.WithPermissions(permission))
	}
	return err
}

func isSagemakerNotFound(err error) bool {
	apiErr, ok := errors.AsType[smithy.APIError](err)
	return ok && strings.HasPrefix(apiErr.ErrorCode(), "ResourceNotFound")
}

// sagemakerActors keeps who created and last modified a resource, as its
// Describe call reported them.
type sagemakerActors struct {
	cacheCreatedBy      *sagemakerTypes.UserContext
	cacheLastModifiedBy *sagemakerTypes.UserContext
}

func (c *sagemakerActors) setActors(created, modified *sagemakerTypes.UserContext) {
	c.cacheCreatedBy = created
	c.cacheLastModifiedBy = modified
}

const (
	sagemakerCreatedBy      = "createdBy"
	sagemakerLastModifiedBy = "lastModifiedBy"
)

type mqlAwsSagemakerUserIdentityInternal struct {
	region   string
	domainId string
}

// nonEmptyPtr returns v, or nil when it points to an empty string.
func nonEmptyPtr(v *string) *string {
	if v == nil || *v == "" {
		return nil
	}
	return v
}

// sagemakerUserRecorded reports whether a user context names anybody.
// SageMaker answers with an empty context when it recorded no user.
func sagemakerUserRecorded(uc *sagemakerTypes.UserContext) bool {
	if uc == nil {
		return false
	}
	if nonEmptyPtr(uc.UserProfileName) != nil {
		return true
	}
	id := uc.IamIdentity
	return id != nil && (nonEmptyPtr(id.Arn) != nil || nonEmptyPtr(id.PrincipalId) != nil || nonEmptyPtr(id.SourceIdentity) != nil)
}

// newSagemakerUserIdentity builds the createdBy or lastModifiedBy value of the
// resource parentArn. relation tells the two apart in the cache key.
func newSagemakerUserIdentity(runtime *plugin.Runtime, field *plugin.TValue[*mqlAwsSagemakerUserIdentity], parentArn, region, relation string, uc *sagemakerTypes.UserContext) (*mqlAwsSagemakerUserIdentity, error) {
	if !sagemakerUserRecorded(uc) {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	var identity sagemakerTypes.IamIdentity
	if uc.IamIdentity != nil {
		identity = *uc.IamIdentity
	}
	res, err := CreateResource(runtime, ResourceAwsSagemakerUserIdentity, map[string]*llx.RawData{
		"__id":            llx.StringData(parentArn + "/" + relation),
		"userProfileName": llx.StringDataPtr(nonEmptyPtr(uc.UserProfileName)),
		"iamIdentityArn":  llx.StringDataPtr(nonEmptyPtr(identity.Arn)),
		"principalId":     llx.StringDataPtr(nonEmptyPtr(identity.PrincipalId)),
		"sourceIdentity":  llx.StringDataPtr(nonEmptyPtr(identity.SourceIdentity)),
	})
	if err != nil {
		return nil, err
	}
	u := res.(*mqlAwsSagemakerUserIdentity)
	u.region = region
	u.domainId = convert.ToValue(uc.DomainId)
	return u, nil
}

func (a *mqlAwsSagemakerUserIdentity) userProfile() (*mqlAwsSagemakerUserProfile, error) {
	p, err := sagemakerUserProfileByName(a.MqlRuntime, a.region, a.domainId, a.UserProfileName.Data)
	if err != nil {
		return nil, err
	}
	if p == nil {
		a.UserProfile.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

func (a *mqlAwsSagemakerUserIdentity) domain() (*mqlAwsSagemakerDomain, error) {
	d, err := sagemakerDomainById(a.MqlRuntime, a.region, a.domainId)
	if err != nil {
		return nil, err
	}
	if d == nil {
		a.Domain.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return d, nil
}

// sagemakerUserProfileByName finds a user profile in the account's list, or
// returns nil. Profile names repeat across domains, so all three keys count.
func sagemakerUserProfileByName(runtime *plugin.Runtime, region, domainId, name string) (*mqlAwsSagemakerUserProfile, error) {
	if domainId == "" || name == "" {
		return nil, nil
	}
	sm, err := sagemakerRoot(runtime)
	if err != nil {
		return nil, err
	}
	list := sm.GetUserProfiles()
	if list.Error != nil {
		return nil, list.Error
	}
	for _, r := range list.Data {
		p := r.(*mqlAwsSagemakerUserProfile)
		if p.Region.Data == region && p.cacheDomainId == domainId && p.Name.Data == name {
			return p, nil
		}
	}
	return nil, sm.refusals.check("userProfiles", region, "sagemaker:ListUserProfiles")
}

func sagemakerDomainById(runtime *plugin.Runtime, region, domainId string) (*mqlAwsSagemakerDomain, error) {
	if domainId == "" {
		return nil, nil
	}
	sm, err := sagemakerRoot(runtime)
	if err != nil {
		return nil, err
	}
	list := sm.GetDomains()
	if list.Error != nil {
		return nil, list.Error
	}
	for _, r := range list.Data {
		d := r.(*mqlAwsSagemakerDomain)
		if d.Region.Data == region && d.DomainId.Data == domainId {
			return d, nil
		}
	}
	return nil, sm.refusals.check("domains", region, "sagemaker:ListDomains")
}

// iamPrincipal is the IAM role or user an ARN names.
type iamPrincipal struct {
	accountID string
	// kind is "role" or "user"
	kind string
	name string
}

// parseIamPrincipal returns the IAM role or user behind an IAM or STS ARN in
// any partition. An assumed-role ARN carries the role's name without its path
// (arn:aws:sts::111122223333:assumed-role/Role/session), so the result holds
// the name and not an ARN. ok is false for every other shape, such as the
// account root or a federated user.
func parseIamPrincipal(arnVal string) (p iamPrincipal, ok bool) {
	parsed, err := arn.Parse(arnVal)
	if err != nil {
		return iamPrincipal{}, false
	}
	segments := strings.Split(parsed.Resource, "/")
	last := segments[len(segments)-1]
	switch {
	case parsed.Service == "sts" && segments[0] == "assumed-role" && len(segments) == 3 && last != "":
		p = iamPrincipal{accountID: parsed.AccountID, kind: "role", name: segments[1]}
	case parsed.Service == "iam" && (segments[0] == "role" || segments[0] == "user") && len(segments) >= 2:
		p = iamPrincipal{accountID: parsed.AccountID, kind: segments[0], name: last}
	}
	if p.name == "" {
		return iamPrincipal{}, false
	}
	return p, true
}

// sagemakerRoleByArn resolves a role or assumed-role ARN. It returns nil for
// other principals, for a role in another account (the lookup goes by name and
// would find a same-named role of this account), and for a deleted role.
func sagemakerRoleByArn(runtime *plugin.Runtime, arnVal string) (*mqlAwsIamRole, error) {
	p, ok := parseIamPrincipal(arnVal)
	if !ok || p.kind != "role" || p.accountID != runtime.Connection.(*connection.AwsConnection).AccountId() {
		return nil, nil
	}
	sm, err := sagemakerRoot(runtime)
	if err != nil {
		return nil, err
	}
	if r, ok := sm.iamRoles.Load(p.name); ok {
		return r.(*mqlAwsIamRole), nil
	}
	res, err := NewResource(runtime, ResourceAwsIamRole, map[string]*llx.RawData{"name": llx.StringData(p.name)})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("iam:GetRole"))
		}
		if referencedResourceUnavailable(err) {
			return nil, nil
		}
		return nil, err
	}
	role := res.(*mqlAwsIamRole)
	sm.iamRoles.Store(p.name, role)
	return role, nil
}

func (a *mqlAwsSagemakerUserIdentity) iamRole() (*mqlAwsIamRole, error) {
	r, err := sagemakerRoleByArn(a.MqlRuntime, a.IamIdentityArn.Data)
	if err != nil {
		return nil, err
	}
	if r == nil {
		a.IamRole.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return r, nil
}

func (a *mqlAwsSagemakerUserIdentity) iamUser() (*mqlAwsIamUser, error) {
	p, ok := parseIamPrincipal(a.IamIdentityArn.Data)
	if !ok || p.kind != "user" || p.accountID != a.MqlRuntime.Connection.(*connection.AwsConnection).AccountId() {
		a.IamUser.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsIamUser, map[string]*llx.RawData{"name": llx.StringData(p.name)})
	if err != nil {
		if Is400AccessDeniedError(err) {
			return nil, llx.Forbidden(err, llx.WithPermissions("iam:GetUser"))
		}
		if referencedResourceUnavailable(err) {
			a.IamUser.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	return res.(*mqlAwsIamUser), nil
}

func (a *mqlAwsSagemakerUserProfile) executionRole() (*mqlAwsIamRole, error) {
	resp, err := a.fetchDetails()
	if err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeUserProfile")
	}
	var role *mqlAwsIamRole
	if resp.UserSettings != nil {
		role, err = sagemakerRoleByArn(a.MqlRuntime, convert.ToValue(resp.UserSettings.ExecutionRole))
		if err != nil {
			return nil, err
		}
	}
	if role == nil {
		a.ExecutionRole.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return role, nil
}

func (a *mqlAwsSagemakerSpace) ownerUserProfile() (*mqlAwsSagemakerUserProfile, error) {
	resp, err := a.fetchDetails()
	if err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeSpace")
	}
	var p *mqlAwsSagemakerUserProfile
	if resp.OwnershipSettings != nil {
		p, err = sagemakerUserProfileByName(a.MqlRuntime, a.Region.Data, a.cacheDomainId, convert.ToValue(resp.OwnershipSettings.OwnerUserProfileName))
		if err != nil {
			return nil, err
		}
	}
	if p == nil {
		a.OwnerUserProfile.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return p, nil
}

// --- Pipelines: what starts them, and their executions ---

// isSagemakerPipelineArn reports whether arnVal names a SageMaker pipeline of
// the account.
func isSagemakerPipelineArn(arnVal, accountID string) bool {
	parsed, err := arn.Parse(arnVal)
	return err == nil && parsed.Service == "sagemaker" && parsed.AccountID == accountID &&
		strings.HasPrefix(parsed.Resource, "pipeline/")
}

// sagemakerPipelineByArn finds a pipeline in the account's list, or returns
// nil. SageMaker lower-cases the pipeline name in the ARNs it reports, while a
// target may spell the name as it was typed, so case does not count.
func sagemakerPipelineByArn(runtime *plugin.Runtime, arnVal string) (*mqlAwsSagemakerPipeline, error) {
	if !isSagemakerPipelineArn(arnVal, runtime.Connection.(*connection.AwsConnection).AccountId()) {
		return nil, nil
	}
	sm, err := sagemakerRoot(runtime)
	if err != nil {
		return nil, err
	}
	list := sm.GetPipelines()
	if list.Error != nil {
		return nil, list.Error
	}
	for _, r := range list.Data {
		if p := r.(*mqlAwsSagemakerPipeline); strings.EqualFold(p.Arn.Data, arnVal) {
			return p, nil
		}
	}
	region, err := GetRegionFromArn(arnVal)
	if err != nil {
		return nil, err
	}
	return nil, sm.refusals.check("pipelines", region, "sagemaker:ListPipelines")
}

func (a *mqlAwsSagemakerPipeline) schedules() ([]any, error) {
	eb, err := eventbridgeRoot(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := eb.GetSchedules()
	if list.Error != nil {
		return nil, list.Error
	}
	if err := eb.refusals.check("schedules", a.Region.Data, "scheduler:ListSchedules"); err != nil {
		return nil, err
	}
	res := []any{}
	for _, r := range list.Data {
		if s := r.(*mqlAwsEventbridgeSchedule); strings.EqualFold(s.cacheTargetArn, a.Arn.Data) {
			res = append(res, s)
		}
	}
	return res, nil
}

func (a *mqlAwsSagemakerPipeline) eventRules() ([]any, error) {
	eb, err := eventbridgeRoot(a.MqlRuntime)
	if err != nil {
		return nil, err
	}
	buses := eb.GetEventBuses()
	if buses.Error != nil {
		return nil, buses.Error
	}
	if err := eb.refusals.check("eventBuses", a.Region.Data, "events:ListEventBuses"); err != nil {
		return nil, err
	}
	res := []any{}
	for _, b := range buses.Data {
		bus := b.(*mqlAwsEventbridgeEventBus)
		if bus.Region.Data != a.Region.Data {
			continue
		}
		rules, err := bus.rulesByTarget(a.Arn.Data)
		if err != nil {
			return nil, err
		}
		res = append(res, rules...)
	}
	return res, nil
}

// sagemakerPipelineExecutionLimit bounds the executions listed per pipeline.
// It is one full page: a pipeline on a tight schedule has thousands.
const sagemakerPipelineExecutionLimit = 100

type mqlAwsSagemakerPipelineExecutionInternal struct {
	sagemakerActors
	region string
	lock   sync.Mutex
	// described is set once the actors were read
	described bool
}

func (a *mqlAwsSagemakerPipeline) executions() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	pipelineArn := a.Arn.Data
	limit := int32(sagemakerPipelineExecutionLimit)
	out, err := conn.Sagemaker(a.Region.Data).ListPipelineExecutions(context.Background(), &sagemaker.ListPipelineExecutionsInput{
		PipelineName: &pipelineArn,
		SortBy:       sagemakerTypes.SortPipelineExecutionsByCreationTime,
		SortOrder:    sagemakerTypes.SortOrderDescending,
		MaxResults:   &limit,
	})
	if err != nil {
		return nil, sagemakerError(err, "sagemaker:ListPipelineExecutions")
	}
	res := make([]any, 0, len(out.PipelineExecutionSummaries))
	for _, e := range out.PipelineExecutionSummaries {
		r, err := CreateResource(a.MqlRuntime, ResourceAwsSagemakerPipelineExecution, map[string]*llx.RawData{
			"__id":          llx.StringDataPtr(e.PipelineExecutionArn),
			"arn":           llx.StringDataPtr(e.PipelineExecutionArn),
			"displayName":   llx.StringDataPtr(e.PipelineExecutionDisplayName),
			"status":        llx.StringData(string(e.PipelineExecutionStatus)),
			"startedAt":     llx.TimeDataPtr(e.StartTime),
			"failureReason": llx.StringDataPtr(nonEmptyPtr(e.PipelineExecutionFailureReason)),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlAwsSagemakerPipelineExecution).region = a.Region.Data
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlAwsSagemakerPipelineExecution) fetchDetails() error {
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.described {
		return nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	executionArn := a.Arn.Data
	out, err := conn.Sagemaker(a.region).DescribePipelineExecution(context.Background(), &sagemaker.DescribePipelineExecutionInput{
		PipelineExecutionArn: &executionArn,
	})
	if err != nil {
		return err
	}
	a.setActors(out.CreatedBy, out.LastModifiedBy)
	a.described = true
	return nil
}

// --- createdBy and lastModifiedBy ---

func (a *mqlAwsSagemakerPipeline) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribePipeline")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, a.cacheCreatedBy)
}

func (a *mqlAwsSagemakerPipeline) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribePipeline")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.Region.Data, sagemakerLastModifiedBy, a.cacheLastModifiedBy)
}

func (a *mqlAwsSagemakerModelPackageGroup) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeModelPackageGroup")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, a.cacheCreatedBy)
}

func (a *mqlAwsSagemakerExperiment) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeExperiment")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, a.cacheCreatedBy)
}

func (a *mqlAwsSagemakerExperiment) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeExperiment")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.Region.Data, sagemakerLastModifiedBy, a.cacheLastModifiedBy)
}

func (a *mqlAwsSagemakerTrial) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeTrial")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, a.cacheCreatedBy)
}

func (a *mqlAwsSagemakerTrial) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeTrial")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.Region.Data, sagemakerLastModifiedBy, a.cacheLastModifiedBy)
}

func (a *mqlAwsSagemakerTrialComponent) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeTrialComponent")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, a.cacheCreatedBy)
}

func (a *mqlAwsSagemakerTrialComponent) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeTrialComponent")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.Region.Data, sagemakerLastModifiedBy, a.cacheLastModifiedBy)
}

func (a *mqlAwsSagemakerProject) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeProject")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, a.cacheCreatedBy)
}

func (a *mqlAwsSagemakerProject) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeProject")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.Region.Data, sagemakerLastModifiedBy, a.cacheLastModifiedBy)
}

func (a *mqlAwsSagemakerHub) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeHub")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, a.cacheCreatedBy)
}

func (a *mqlAwsSagemakerHub) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeHub")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.Region.Data, sagemakerLastModifiedBy, a.cacheLastModifiedBy)
}

func (a *mqlAwsSagemakerHubContent) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeHubContent")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, a.cacheCreatedBy)
}

func (a *mqlAwsSagemakerHubContent) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeHubContent")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.Region.Data, sagemakerLastModifiedBy, a.cacheLastModifiedBy)
}

func (a *mqlAwsSagemakerArtifact) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeArtifact")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, a.cacheCreatedBy)
}

func (a *mqlAwsSagemakerArtifact) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeArtifact")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.Region.Data, sagemakerLastModifiedBy, a.cacheLastModifiedBy)
}

func (a *mqlAwsSagemakerAction) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeAction")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, a.cacheCreatedBy)
}

func (a *mqlAwsSagemakerAction) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeAction")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.Region.Data, sagemakerLastModifiedBy, a.cacheLastModifiedBy)
}

func (a *mqlAwsSagemakerContext) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeContext")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, a.cacheCreatedBy)
}

func (a *mqlAwsSagemakerContext) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeContext")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.Region.Data, sagemakerLastModifiedBy, a.cacheLastModifiedBy)
}

func (a *mqlAwsSagemakerLineageGroup) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeLineageGroup")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, a.cacheCreatedBy)
}

func (a *mqlAwsSagemakerLineageGroup) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeLineageGroup")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.Region.Data, sagemakerLastModifiedBy, a.cacheLastModifiedBy)
}

func (a *mqlAwsSagemakerModelPackage) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	resp, err := a.fetchDetails()
	if err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeModelPackage")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, resp.CreatedBy)
}

func (a *mqlAwsSagemakerModelPackage) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	resp, err := a.fetchDetails()
	if err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeModelPackage")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.Region.Data, sagemakerLastModifiedBy, resp.LastModifiedBy)
}

func (a *mqlAwsSagemakerModelCard) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	resp, err := a.fetchDetails()
	if err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeModelCard")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, resp.CreatedBy)
}

func (a *mqlAwsSagemakerModelCard) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	resp, err := a.fetchDetails()
	if err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeModelCard")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.Region.Data, sagemakerLastModifiedBy, resp.LastModifiedBy)
}

func (a *mqlAwsSagemakerMlflowTrackingServer) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeMlflowTrackingServer")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.Region.Data, sagemakerCreatedBy, resp.CreatedBy)
}

func (a *mqlAwsSagemakerMlflowTrackingServer) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribeMlflowTrackingServer")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.Region.Data, sagemakerLastModifiedBy, resp.LastModifiedBy)
}

func (a *mqlAwsSagemakerPipelineExecution) createdBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribePipelineExecution")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.CreatedBy, a.Arn.Data, a.region, sagemakerCreatedBy, a.cacheCreatedBy)
}

func (a *mqlAwsSagemakerPipelineExecution) lastModifiedBy() (*mqlAwsSagemakerUserIdentity, error) {
	if err := a.fetchDetails(); err != nil {
		return nil, sagemakerError(err, "sagemaker:DescribePipelineExecution")
	}
	return newSagemakerUserIdentity(a.MqlRuntime, &a.LastModifiedBy, a.Arn.Data, a.region, sagemakerLastModifiedBy, a.cacheLastModifiedBy)
}
