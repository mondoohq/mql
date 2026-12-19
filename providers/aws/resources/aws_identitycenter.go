// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"sync/atomic"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/identitystore"
	idstoretypes "github.com/aws/aws-sdk-go-v2/service/identitystore/types"
	"github.com/aws/aws-sdk-go-v2/service/ssoadmin"
	ssotypes "github.com/aws/aws-sdk-go-v2/service/ssoadmin/types"
	"github.com/aws/smithy-go"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers-sdk/v1/util/jobpool"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsIdentitycenter) id() (string, error) {
	return "aws.identitycenter", nil
}

func (a *mqlAwsIdentitycenter) instances() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	res := []any{}
	poolOfJobs := jobpool.CreatePool(a.getInstances(conn), 5)
	poolOfJobs.Run()

	if poolOfJobs.HasErrors() {
		return nil, poolOfJobs.GetErrors()
	}
	for i := range poolOfJobs.Jobs {
		if poolOfJobs.Jobs[i].Result != nil {
			res = append(res, poolOfJobs.Jobs[i].Result.([]any)...)
		}
	}
	return res, nil
}

func (a *mqlAwsIdentitycenter) getInstances(conn *connection.AwsConnection) []*jobpool.Job {
	tasks := make([]*jobpool.Job, 0)

	f := func() (jobpool.JobResult, error) {
		// Identity Center is a global service accessed through a regional endpoint.
		// Pass empty string to use the default region; the ALL_REGIONS scope
		// then also reaches instances whose home region is another one.
		svc := conn.SsoAdmin("")
		ctx := context.Background()
		res := []any{}

		instances, err := readIdentitycenterInstances(ctx, svc)
		if err != nil {
			return nil, err
		}

		for _, instance := range instances {
			regions := make([]any, 0, len(instance.Regions))
			for _, r := range instance.Regions {
				regions = append(regions, map[string]any{
					"regionName":      convert.ToValue(r.RegionName),
					"status":          string(r.Status),
					"isPrimaryRegion": r.IsPrimaryRegion,
				})
			}

			mqlInstance, err := CreateResource(a.MqlRuntime, "aws.identitycenter.instance",
				map[string]*llx.RawData{
					"__id":            llx.StringDataPtr(instance.InstanceArn),
					"arn":             llx.StringDataPtr(instance.InstanceArn),
					"name":            llx.StringDataPtr(instance.Name),
					"identityStoreId": llx.StringDataPtr(instance.IdentityStoreId),
					"status":          llx.StringData(string(instance.Status)),
					"statusReason":    llx.StringDataPtr(instance.StatusReason),
					"createdAt":       llx.TimeDataPtr(instance.CreatedDate),
					"ownerAccountId":  llx.StringDataPtr(instance.OwnerAccountId),
					"primaryRegion":   llx.StringDataPtr(instance.PrimaryRegion),
					"regions":         llx.ArrayData(regions, types.Dict),
				})
			if err != nil {
				return nil, err
			}
			// Calls about the instance go to its home region: the identity
			// store and the instance's permission sets are not reachable
			// through another region's endpoint.
			mqlInstance.(*mqlAwsIdentitycenterInstance).cacheRegion = convert.ToValue(instance.PrimaryRegion)
			res = append(res, mqlInstance)
		}
		return jobpool.JobResult(res), nil
	}
	tasks = append(tasks, jobpool.NewJob(f))
	return tasks
}

// readIdentitycenterInstances lists the Identity Center instances for the
// instances field. A region without Identity Center has no instances. A refused
// ListInstances is a Forbidden error with structured errors on; with them off
// it keeps reading as no instances.
func readIdentitycenterInstances(ctx context.Context, svc ssoadmin.ListInstancesAPIClient) ([]ssotypes.InstanceMetadata, error) {
	instances, err := listIdentitycenterInstances(ctx, svc)
	if err != nil {
		if Is400AccessDeniedError(err) {
			if !plugin.StructuredErrors() {
				log.Warn().Msg("error accessing Identity Center API")
				return nil, nil
			}
			return nil, llx.Forbidden(err, llx.WithPermissions("sso:ListInstances"))
		}
		if IsServiceNotAvailableInRegionError(err) {
			log.Warn().Msg("Identity Center is not available")
			return nil, nil
		}
		return nil, err
	}
	return instances, nil
}

// listIdentitycenterInstances lists the Identity Center instances the caller
// owns or that are shared with it, in every region. Without a region scope,
// ListInstances returns only the instances whose home region is the endpoint's
// region, so an instance enabled in us-east-1 is missing from a scan whose
// default region is us-west-2. An endpoint that rejects the parameter as
// invalid input is asked again without it.
func listIdentitycenterInstances(ctx context.Context, svc ssoadmin.ListInstancesAPIClient) ([]ssotypes.InstanceMetadata, error) {
	instances, err := walkIdentitycenterInstances(ctx, svc, ssotypes.RegionScopeAllRegions)
	if err != nil && isRegionScopeUnsupported(err) {
		log.Debug().Err(err).Msg("Identity Center endpoint rejected the ALL_REGIONS scope, listing the current region only")
		return walkIdentitycenterInstances(ctx, svc, "")
	}
	return instances, err
}

func walkIdentitycenterInstances(ctx context.Context, svc ssoadmin.ListInstancesAPIClient, scope ssotypes.RegionScope) ([]ssotypes.InstanceMetadata, error) {
	var instances []ssotypes.InstanceMetadata
	paginator := ssoadmin.NewListInstancesPaginator(svc, &ssoadmin.ListInstancesInput{RegionScope: scope})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		instances = append(instances, page.Instances...)
	}
	return instances, nil
}

// isRegionScopeUnsupported reports whether ListInstances refused the request
// as malformed, which is how an endpoint without RegionScope support answers.
// Access denials and throttling are not matched.
func isRegionScopeUnsupported(err error) bool {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch apiErr.ErrorCode() {
	case "ValidationException", "SerializationException", "InvalidParameterException":
		return true
	}
	return false
}

func (a *mqlAwsIdentitycenterInstance) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsIdentitycenterInstance) permissionSets() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.SsoAdmin(a.cacheRegion)
	ctx := context.Background()

	instanceArn := a.Arn.Data
	res := []any{}

	paginator := ssoadmin.NewListPermissionSetsPaginator(svc, &ssoadmin.ListPermissionSetsInput{
		InstanceArn: &instanceArn,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}

		for _, psArn := range page.PermissionSets {
			mqlPs, err := CreateResource(a.MqlRuntime, "aws.identitycenter.permissionSet",
				map[string]*llx.RawData{
					"__id": llx.StringData(psArn),
					"arn":  llx.StringData(psArn),
				})
			if err != nil {
				return nil, err
			}
			mqlPsRes := mqlPs.(*mqlAwsIdentitycenterPermissionSet)
			mqlPsRes.cacheInstanceArn = instanceArn
			mqlPsRes.cacheRegion = a.cacheRegion
			res = append(res, mqlPs)
		}
	}
	return res, nil
}

type mqlAwsIdentitycenterPermissionSetInternal struct {
	cacheInstanceArn string
	// cacheRegion is the owning instance's home region (empty: default region)
	cacheRegion string
	fetched     atomic.Bool
	lock        sync.Mutex
	descResp    *ssoadmin.DescribePermissionSetOutput

	managedPoliciesOnce sync.Once
	managedPoliciesList []ssotypes.AttachedManagedPolicy
	managedPoliciesErr  error
}

func (a *mqlAwsIdentitycenterPermissionSet) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsIdentitycenterPermissionSet) fetchDetail() (*ssoadmin.DescribePermissionSetOutput, error) {
	if a.fetched.Load() {
		return a.descResp, nil
	}
	a.lock.Lock()
	defer a.lock.Unlock()
	if a.fetched.Load() {
		return a.descResp, nil
	}

	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.SsoAdmin(a.cacheRegion)
	ctx := context.Background()

	instanceArn := a.cacheInstanceArn
	psArn := a.Arn.Data
	resp, err := svc.DescribePermissionSet(ctx, &ssoadmin.DescribePermissionSetInput{
		InstanceArn:      &instanceArn,
		PermissionSetArn: &psArn,
	})
	if err != nil {
		return nil, err
	}
	// Publish the value before the flag: a reader on the lock-free fast path
	// that observes fetched==true must never see a nil descResp, or the
	// accessors below nil-deref and kill the scan.
	a.descResp = resp
	a.fetched.Store(true)
	return resp, nil
}

func (a *mqlAwsIdentitycenterPermissionSet) name() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if resp == nil || resp.PermissionSet == nil {
		return "", nil
	}
	return convert.ToValue(resp.PermissionSet.Name), nil
}

func (a *mqlAwsIdentitycenterPermissionSet) description() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if resp == nil || resp.PermissionSet == nil {
		return "", nil
	}
	return convert.ToValue(resp.PermissionSet.Description), nil
}

func (a *mqlAwsIdentitycenterPermissionSet) sessionDuration() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if resp == nil || resp.PermissionSet == nil {
		return "", nil
	}
	return convert.ToValue(resp.PermissionSet.SessionDuration), nil
}

func (a *mqlAwsIdentitycenterPermissionSet) relayState() (string, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return "", err
	}
	if resp == nil || resp.PermissionSet == nil {
		return "", nil
	}
	return convert.ToValue(resp.PermissionSet.RelayState), nil
}

func (a *mqlAwsIdentitycenterPermissionSet) createdAt() (*time.Time, error) {
	resp, err := a.fetchDetail()
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.PermissionSet == nil {
		return nil, nil
	}
	return resp.PermissionSet.CreatedDate, nil
}

func (a *mqlAwsIdentitycenterPermissionSet) inlinePolicy() (string, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.SsoAdmin(a.cacheRegion)
	ctx := context.Background()

	instanceArn := a.cacheInstanceArn
	psArn := a.Arn.Data
	resp, err := svc.GetInlinePolicyForPermissionSet(ctx, &ssoadmin.GetInlinePolicyForPermissionSetInput{
		InstanceArn:      &instanceArn,
		PermissionSetArn: &psArn,
	})
	if err != nil {
		return "", err
	}
	if resp.InlinePolicy == nil {
		return "", nil
	}
	return *resp.InlinePolicy, nil
}

// listManagedPolicies walks the AWS managed policies attached to the permission
// set once and hands the same list to both the deprecated dict field and the
// policy references, rather than paginating the same API twice.
func (a *mqlAwsIdentitycenterPermissionSet) listManagedPolicies() ([]ssotypes.AttachedManagedPolicy, error) {
	a.managedPoliciesOnce.Do(func() {
		conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
		svc := conn.SsoAdmin(a.cacheRegion)
		ctx := context.Background()

		instanceArn := a.cacheInstanceArn
		psArn := a.Arn.Data

		paginator := ssoadmin.NewListManagedPoliciesInPermissionSetPaginator(svc, &ssoadmin.ListManagedPoliciesInPermissionSetInput{
			InstanceArn:      &instanceArn,
			PermissionSetArn: &psArn,
		})
		for paginator.HasMorePages() {
			page, err := paginator.NextPage(ctx)
			if err != nil {
				a.managedPoliciesErr = err
				return
			}
			a.managedPoliciesList = append(a.managedPoliciesList, page.AttachedManagedPolicies...)
		}
	})
	return a.managedPoliciesList, a.managedPoliciesErr
}

func (a *mqlAwsIdentitycenterPermissionSet) managedPolicies() ([]any, error) {
	policies, err := a.listManagedPolicies()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, mp := range policies {
		res = append(res, map[string]any{
			"arn":  convert.ToValue(mp.Arn),
			"name": convert.ToValue(mp.Name),
		})
	}
	return res, nil
}

func (a *mqlAwsIdentitycenterPermissionSet) awsManagedPolicies() ([]any, error) {
	policies, err := a.listManagedPolicies()
	if err != nil {
		return nil, err
	}
	res := []any{}
	for _, mp := range policies {
		arnVal := convert.ToValue(mp.Arn)
		if arnVal == "" {
			continue
		}
		mqlPolicy, err := NewResource(a.MqlRuntime, "aws.iam.policy", map[string]*llx.RawData{
			"arn": llx.StringData(arnVal),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlPolicy)
	}
	return res, nil
}

func (a *mqlAwsIdentitycenterPermissionSet) tags() (map[string]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.SsoAdmin(a.cacheRegion)
	ctx := context.Background()

	instanceArn := a.cacheInstanceArn
	psArn := a.Arn.Data
	tags := make(map[string]any)
	paginator := ssoadmin.NewListTagsForResourcePaginator(svc, &ssoadmin.ListTagsForResourceInput{
		InstanceArn: &instanceArn,
		ResourceArn: &psArn,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		maps.Copy(tags, ssoTagsToMap(page.Tags))
	}
	return tags, nil
}

func (a *mqlAwsIdentitycenterInstance) accountAssignments() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.SsoAdmin(a.cacheRegion)
	ctx := context.Background()

	log.Debug().Msg("fetching account assignments requires iterating permission sets, accounts, and assignments (triple-nested pagination) — this may be slow for organizations with many permission sets")

	instanceArn := a.Arn.Data
	res := []any{}

	// Get all permission sets first
	psSets := []string{}
	psPaginator := ssoadmin.NewListPermissionSetsPaginator(svc, &ssoadmin.ListPermissionSetsInput{
		InstanceArn: &instanceArn,
	})
	for psPaginator.HasMorePages() {
		page, err := psPaginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		psSets = append(psSets, page.PermissionSets...)
	}

	// For each permission set, list accounts that have assignments
	for _, psArn := range psSets {
		accPaginator := ssoadmin.NewListAccountsForProvisionedPermissionSetPaginator(svc,
			&ssoadmin.ListAccountsForProvisionedPermissionSetInput{
				InstanceArn:      &instanceArn,
				PermissionSetArn: &psArn,
			})
		for accPaginator.HasMorePages() {
			accPage, err := accPaginator.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, accountId := range accPage.AccountIds {
				assignPaginator := ssoadmin.NewListAccountAssignmentsPaginator(svc,
					&ssoadmin.ListAccountAssignmentsInput{
						InstanceArn:      &instanceArn,
						AccountId:        &accountId,
						PermissionSetArn: &psArn,
					})
				for assignPaginator.HasMorePages() {
					assignPage, err := assignPaginator.NextPage(ctx)
					if err != nil {
						return nil, err
					}
					for _, assignment := range assignPage.AccountAssignments {
						assignId := fmt.Sprintf("%s/%s/%s/%s",
							convert.ToValue(assignment.AccountId),
							convert.ToValue(assignment.PermissionSetArn),
							string(assignment.PrincipalType),
							convert.ToValue(assignment.PrincipalId))

						mqlAssignment, err := CreateResource(a.MqlRuntime, "aws.identitycenter.accountAssignment",
							map[string]*llx.RawData{
								"__id":          llx.StringData(assignId),
								"id":            llx.StringData(assignId),
								"accountId":     llx.StringDataPtr(assignment.AccountId),
								"principalType": llx.StringData(string(assignment.PrincipalType)),
								"principalId":   llx.StringDataPtr(assignment.PrincipalId),
							})
						if err != nil {
							return nil, err
						}
						cast := mqlAssignment.(*mqlAwsIdentitycenterAccountAssignment)
						cast.cacheInstanceArn = instanceArn
						cast.cachePermissionSetArn = convert.ToValue(assignment.PermissionSetArn)
						cast.cacheRegion = a.cacheRegion
						res = append(res, mqlAssignment)
					}
				}
			}
		}
	}
	return res, nil
}

func (a *mqlAwsIdentitycenterAccountAssignment) id() (string, error) {
	return a.Id.Data, nil
}

func ssoTagsToMap(tags []ssotypes.Tag) map[string]any {
	return tagsToMap(tags, func(t ssotypes.Tag) *string { return t.Key }, func(t ssotypes.Tag) *string { return t.Value })
}

// Permission set customer managed policies
func (a *mqlAwsIdentitycenterPermissionSet) customerManagedPolicies() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.SsoAdmin(a.cacheRegion)
	ctx := context.Background()

	instanceArn := a.cacheInstanceArn
	psArn := a.Arn.Data
	res := []any{}

	paginator := ssoadmin.NewListCustomerManagedPolicyReferencesInPermissionSetPaginator(svc,
		&ssoadmin.ListCustomerManagedPolicyReferencesInPermissionSetInput{
			InstanceArn:      &instanceArn,
			PermissionSetArn: &psArn,
		})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, cmp := range page.CustomerManagedPolicyReferences {
			res = append(res, map[string]any{
				"name": convert.ToValue(cmp.Name),
				"path": convert.ToValue(cmp.Path),
			})
		}
	}
	return res, nil
}

func (a *mqlAwsIdentitycenterPermissionSet) permissionsBoundary() (map[string]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.SsoAdmin(a.cacheRegion)
	ctx := context.Background()

	instanceArn := a.cacheInstanceArn
	psArn := a.Arn.Data

	resp, err := svc.GetPermissionsBoundaryForPermissionSet(ctx, &ssoadmin.GetPermissionsBoundaryForPermissionSetInput{
		InstanceArn:      &instanceArn,
		PermissionSetArn: &psArn,
	})
	if err != nil {
		// No permissions boundary attached returns a ResourceNotFoundException
		var notFoundErr *ssotypes.ResourceNotFoundException
		if Is400AccessDeniedError(err) || errors.As(err, &notFoundErr) {
			return nil, nil
		}
		return nil, err
	}
	if resp.PermissionsBoundary == nil {
		return nil, nil
	}
	return convert.JsonToDict(resp.PermissionsBoundary)
}

// Account assignment typed permissionSet reference
type mqlAwsIdentitycenterAccountAssignmentInternal struct {
	cacheInstanceArn      string
	cachePermissionSetArn string
	cacheRegion           string
}

func (a *mqlAwsIdentitycenterAccountAssignment) permissionSet() (*mqlAwsIdentitycenterPermissionSet, error) {
	if a.cachePermissionSetArn == "" {
		a.PermissionSet.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	mqlPs, err := NewResource(a.MqlRuntime, "aws.identitycenter.permissionSet",
		map[string]*llx.RawData{"arn": llx.StringData(a.cachePermissionSetArn)})
	if err != nil {
		return nil, err
	}
	cast := mqlPs.(*mqlAwsIdentitycenterPermissionSet)
	if cast.cacheInstanceArn == "" {
		cast.cacheInstanceArn = a.cacheInstanceArn
		cast.cacheRegion = a.cacheRegion
	}
	return cast, nil
}

// Identity Center groups
func (a *mqlAwsIdentitycenterInstance) groups() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	idStoreId := a.IdentityStoreId.Data
	if idStoreId == "" {
		return nil, nil
	}

	svc := conn.IdentityStore(a.cacheRegion)
	groups, err := listIdentitycenterGroups(context.Background(), svc, idStoreId)
	if err != nil {
		return nil, err
	}

	res := []any{}
	for _, group := range groups {
		mqlGroup, err := CreateResource(a.MqlRuntime, "aws.identitycenter.group",
			map[string]*llx.RawData{
				"__id":        llx.StringData("identitycenter/group/" + convert.ToValue(group.GroupId)),
				"groupId":     llx.StringDataPtr(group.GroupId),
				"displayName": llx.StringDataPtr(group.DisplayName),
				"createdAt":   llx.TimeDataPtr(group.CreatedAt),
			})
		if err != nil {
			return nil, err
		}
		cast := mqlGroup.(*mqlAwsIdentitycenterGroup)
		// Eagerly set description from list response
		cast.Description = plugin.TValue[string]{Data: convert.ToValue(group.Description), State: plugin.StateIsSet}

		externalIds := []any{}
		for _, eid := range group.ExternalIds {
			externalIds = append(externalIds, map[string]any{
				"issuer": convert.ToValue(eid.Issuer),
				"id":     convert.ToValue(eid.Id),
			})
		}
		cast.ExternalIds = plugin.TValue[[]any]{Data: externalIds, State: plugin.StateIsSet}

		res = append(res, mqlGroup)
	}
	return res, nil
}

// listIdentitycenterGroups walks every page of ListGroups. A refusal on any
// page is a Forbidden error with structured errors on, and the pages read
// before it are dropped: they are an unknown share of the directory. With
// structured errors off, the pages read before the refusal are returned.
func listIdentitycenterGroups(ctx context.Context, svc identitystore.ListGroupsAPIClient, identityStoreId string) ([]idstoretypes.Group, error) {
	var groups []idstoretypes.Group
	paginator := identitystore.NewListGroupsPaginator(svc, &identitystore.ListGroupsInput{
		IdentityStoreId: &identityStoreId,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				if !plugin.StructuredErrors() {
					return groups, nil
				}
				return nil, llx.Forbidden(err, llx.WithPermissions("identitystore:ListGroups"))
			}
			return nil, err
		}
		groups = append(groups, page.Groups...)
	}
	return groups, nil
}

func (a *mqlAwsIdentitycenterGroup) id() (string, error) {
	return a.__id, nil
}

// description and externalIds are eagerly populated
func (a *mqlAwsIdentitycenterGroup) description() (string, error) { return "", nil }
func (a *mqlAwsIdentitycenterGroup) externalIds() ([]any, error)  { return nil, nil }

// Identity Center users
func (a *mqlAwsIdentitycenterInstance) users() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	idStoreId := a.IdentityStoreId.Data
	if idStoreId == "" {
		return nil, nil
	}

	svc := conn.IdentityStore(a.cacheRegion)
	users, err := listIdentitycenterUsers(context.Background(), svc, idStoreId)
	if err != nil {
		return nil, err
	}

	res := []any{}
	for _, user := range users {
		mqlUser, err := CreateResource(a.MqlRuntime, "aws.identitycenter.user",
			map[string]*llx.RawData{
				"__id":        llx.StringData("identitycenter/user/" + convert.ToValue(user.UserId)),
				"userId":      llx.StringDataPtr(user.UserId),
				"userName":    llx.StringDataPtr(user.UserName),
				"displayName": llx.StringDataPtr(user.DisplayName),
				"createdAt":   llx.TimeDataPtr(user.CreatedAt),
			})
		if err != nil {
			return nil, err
		}
		cast := mqlUser.(*mqlAwsIdentitycenterUser)

		emails := []any{}
		for _, email := range user.Emails {
			emails = append(emails, map[string]any{
				"value":   convert.ToValue(email.Value),
				"type":    convert.ToValue(email.Type),
				"primary": email.Primary,
			})
		}
		cast.Emails = plugin.TValue[[]any]{Data: emails, State: plugin.StateIsSet}

		externalIds := []any{}
		for _, eid := range user.ExternalIds {
			externalIds = append(externalIds, map[string]any{
				"issuer": convert.ToValue(eid.Issuer),
				"id":     convert.ToValue(eid.Id),
			})
		}
		cast.ExternalIds = plugin.TValue[[]any]{Data: externalIds, State: plugin.StateIsSet}

		res = append(res, mqlUser)
	}
	return res, nil
}

// listIdentitycenterUsers walks every page of ListUsers. A refusal on any page
// is a Forbidden error with structured errors on, and the pages read before it
// are dropped. With structured errors off, the pages read before the refusal
// are returned.
func listIdentitycenterUsers(ctx context.Context, svc identitystore.ListUsersAPIClient, identityStoreId string) ([]idstoretypes.User, error) {
	var users []idstoretypes.User
	paginator := identitystore.NewListUsersPaginator(svc, &identitystore.ListUsersInput{
		IdentityStoreId: &identityStoreId,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				if !plugin.StructuredErrors() {
					return users, nil
				}
				return nil, llx.Forbidden(err, llx.WithPermissions("identitystore:ListUsers"))
			}
			return nil, err
		}
		users = append(users, page.Users...)
	}
	return users, nil
}

func (a *mqlAwsIdentitycenterUser) id() (string, error) {
	return a.__id, nil
}

// emails and externalIds are eagerly populated
func (a *mqlAwsIdentitycenterUser) emails() ([]any, error)      { return nil, nil }
func (a *mqlAwsIdentitycenterUser) externalIds() ([]any, error) { return nil, nil }

// Identity Center applications (Identity Center–managed and customer-managed)
func (a *mqlAwsIdentitycenterInstance) applications() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.SsoAdmin(a.cacheRegion)
	apps, err := listIdentitycenterApplications(context.Background(), svc, a.Arn.Data)
	if err != nil {
		return nil, err
	}

	res := []any{}
	for _, app := range apps {
		portalVisibility := ""
		signInOrigin := ""
		applicationUrl := ""
		if app.PortalOptions != nil {
			portalVisibility = string(app.PortalOptions.Visibility)
			if app.PortalOptions.SignInOptions != nil {
				signInOrigin = string(app.PortalOptions.SignInOptions.Origin)
				applicationUrl = convert.ToValue(app.PortalOptions.SignInOptions.ApplicationUrl)
			}
		}

		mqlApp, err := CreateResource(a.MqlRuntime, "aws.identitycenter.application",
			map[string]*llx.RawData{
				"__id":                   llx.StringDataPtr(app.ApplicationArn),
				"arn":                    llx.StringDataPtr(app.ApplicationArn),
				"name":                   llx.StringDataPtr(app.Name),
				"description":            llx.StringDataPtr(app.Description),
				"status":                 llx.StringData(string(app.Status)),
				"identityStoreArn":       llx.StringDataPtr(app.IdentityStoreArn),
				"applicationProviderArn": llx.StringDataPtr(app.ApplicationProviderArn),
				"applicationAccount":     llx.StringDataPtr(app.ApplicationAccount),
				"createdFrom":            llx.StringDataPtr(app.CreatedFrom),
				"createdDate":            llx.TimeDataPtr(app.CreatedDate),
				"portalVisibility":       llx.StringData(portalVisibility),
				"signInOrigin":           llx.StringData(signInOrigin),
				"applicationUrl":         llx.StringData(applicationUrl),
			})
		if err != nil {
			return nil, err
		}
		cast := mqlApp.(*mqlAwsIdentitycenterApplication)
		cast.cacheInstance = a
		cast.cacheRegion = a.cacheRegion
		res = append(res, mqlApp)
	}
	return res, nil
}

// listIdentitycenterApplications walks every page of ListApplications. A
// refusal on any page is a Forbidden error with structured errors on, and the
// pages read before it are dropped. With structured errors off, the pages read
// before the refusal are returned.
func listIdentitycenterApplications(ctx context.Context, svc ssoadmin.ListApplicationsAPIClient, instanceArn string) ([]ssotypes.Application, error) {
	var apps []ssotypes.Application
	paginator := ssoadmin.NewListApplicationsPaginator(svc, &ssoadmin.ListApplicationsInput{
		InstanceArn: &instanceArn,
	})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			if Is400AccessDeniedError(err) {
				if !plugin.StructuredErrors() {
					return apps, nil
				}
				return nil, llx.Forbidden(err, llx.WithPermissions("sso:ListApplications"))
			}
			return nil, err
		}
		apps = append(apps, page.Applications...)
	}
	return apps, nil
}

type mqlAwsIdentitycenterApplicationInternal struct {
	lazyTags
	cacheInstance *mqlAwsIdentitycenterInstance
	cacheRegion   string
}

func (a *mqlAwsIdentitycenterApplication) id() (string, error) {
	return a.Arn.Data, nil
}

func (a *mqlAwsIdentitycenterApplication) instance() (*mqlAwsIdentitycenterInstance, error) {
	if a.cacheInstance != nil {
		return a.cacheInstance, nil
	}
	a.Instance.State = plugin.StateIsNull | plugin.StateIsSet
	return nil, nil
}

// identitycenterTagsForArn reads the tags of an Identity Center resource.
// instanceArn names the instance the resource belongs to and is left empty when
// the resource is the instance itself. region is the instance's home region,
// empty for the default region.
func identitycenterTagsForArn(runtime *plugin.Runtime, region, instanceArn, resourceArn string) (map[string]any, error) {
	conn := runtime.Connection.(*connection.AwsConnection)
	svc := conn.SsoAdmin(region)

	input := &ssoadmin.ListTagsForResourceInput{ResourceArn: &resourceArn}
	if instanceArn != "" {
		input.InstanceArn = &instanceArn
	}
	tags := map[string]any{}
	paginator := ssoadmin.NewListTagsForResourcePaginator(svc, input)
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(context.Background())
		if err != nil {
			if Is400AccessDeniedError(err) {
				if plugin.StructuredErrors() {
					return nil, llx.Forbidden(err, llx.WithPermissions("sso:ListTagsForResource"))
				}
				return nil, errTagsUnreadable
			}
			return nil, err
		}
		maps.Copy(tags, ssoTagsToMap(page.Tags))
	}
	return tags, nil
}

type mqlAwsIdentitycenterInstanceInternal struct {
	lazyTags
	// cacheRegion is the instance's home (primary) region, empty when
	// ListInstances did not report one; empty selects the default region.
	cacheRegion string

	describeFetched atomic.Bool
	describeLock    sync.Mutex
	describe        *ssoadmin.DescribeInstanceOutput
}

// fetchDescribe reads DescribeInstance once, from the instance's home region.
// A refused call is a Forbidden error with structured errors on; with them
// off it reads as no data, and every field it feeds is null.
func (a *mqlAwsIdentitycenterInstance) fetchDescribe() (*ssoadmin.DescribeInstanceOutput, error) {
	if a.describeFetched.Load() {
		return a.describe, nil
	}
	a.describeLock.Lock()
	defer a.describeLock.Unlock()
	if a.describeFetched.Load() {
		return a.describe, nil
	}
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	svc := conn.SsoAdmin(a.cacheRegion)
	instanceArn := a.Arn.Data
	out, err := svc.DescribeInstance(context.Background(), &ssoadmin.DescribeInstanceInput{InstanceArn: &instanceArn})
	if err != nil {
		if Is400AccessDeniedError(err) {
			if !plugin.StructuredErrors() {
				log.Warn().Str("instance", instanceArn).Msg("access denied describing Identity Center instance")
				a.describeFetched.Store(true)
				return nil, nil
			}
			return nil, llx.Forbidden(err, llx.WithPermissions("sso:DescribeInstance"))
		}
		return nil, err
	}
	a.describe = out
	a.describeFetched.Store(true)
	return a.describe, nil
}

func (a *mqlAwsIdentitycenterInstance) delegatedAdministrators() ([]any, error) {
	out, err := a.fetchDescribe()
	if err != nil {
		return nil, err
	}
	if out == nil {
		a.DelegatedAdministrators.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res := []any{}
	for _, id := range out.DelegatedAdministrators {
		if id == "" {
			continue
		}
		acct, err := NewResource(a.MqlRuntime, ResourceAwsAccount, map[string]*llx.RawData{"id": llx.StringData(id)})
		if err != nil {
			return nil, err
		}
		res = append(res, acct)
	}
	return res, nil
}

func (a *mqlAwsIdentitycenterInstance) permissionSetsEnabled() (bool, error) {
	out, err := a.fetchDescribe()
	if err != nil {
		return false, err
	}
	if out == nil || out.PermissionSetsEnabled == nil {
		a.PermissionSetsEnabled.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *out.PermissionSetsEnabled, nil
}

func (a *mqlAwsIdentitycenterInstance) encryption() (*ssotypes.EncryptionConfigurationDetails, error) {
	out, err := a.fetchDescribe()
	if err != nil || out == nil {
		return nil, err
	}
	return out.EncryptionConfigurationDetails, nil
}

func (a *mqlAwsIdentitycenterInstance) encryptionKeyType() (string, error) {
	enc, err := a.encryption()
	if err != nil {
		return "", err
	}
	if enc == nil || enc.KeyType == "" {
		a.EncryptionKeyType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(enc.KeyType), nil
}

func (a *mqlAwsIdentitycenterInstance) encryptionStatus() (string, error) {
	enc, err := a.encryption()
	if err != nil {
		return "", err
	}
	if enc == nil || enc.EncryptionStatus == "" {
		a.EncryptionStatus.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return string(enc.EncryptionStatus), nil
}

func (a *mqlAwsIdentitycenterInstance) kmsKey() (*mqlAwsKmsKey, error) {
	enc, err := a.encryption()
	if err != nil {
		return nil, err
	}
	keyArn := identitycenterCustomerKeyArn(enc)
	if keyArn == "" {
		a.KmsKey.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(a.MqlRuntime, ResourceAwsKmsKey, map[string]*llx.RawData{"arn": llx.StringData(keyArn)})
	if err != nil {
		return nil, err
	}
	return res.(*mqlAwsKmsKey), nil
}

// identitycenterCustomerKeyArn returns the ARN of the customer managed key
// that encrypts an instance, or "" when the instance uses an AWS owned key,
// whose ARN is not a key in the customer's account.
func identitycenterCustomerKeyArn(enc *ssotypes.EncryptionConfigurationDetails) string {
	if enc == nil || enc.KeyType != ssotypes.KmsKeyTypeCustomerManagedKey {
		return ""
	}
	return convert.ToValue(enc.KmsKeyArn)
}

func (a *mqlAwsIdentitycenterInstance) network() (*ssotypes.NetworkConfigurationInfo, error) {
	out, err := a.fetchDescribe()
	if err != nil || out == nil {
		return nil, err
	}
	return out.NetworkConfigurationDetails, nil
}

func (a *mqlAwsIdentitycenterInstance) vpcEndpointAccessRequired() (bool, error) {
	n, err := a.network()
	if err != nil {
		return false, err
	}
	if n == nil || n.VpceAccessRequired == nil {
		a.VpcEndpointAccessRequired.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *n.VpceAccessRequired, nil
}

func (a *mqlAwsIdentitycenterInstance) allowedSourceVpcIds() ([]any, error) {
	n, err := a.network()
	if err != nil {
		return nil, err
	}
	if n == nil {
		return []any{}, nil
	}
	return convert.SliceAnyToInterface(n.RestrictSourceVpcs), nil
}

func (a *mqlAwsIdentitycenterInstance) allowedSourceIps() ([]any, error) {
	n, err := a.network()
	if err != nil {
		return nil, err
	}
	if n == nil {
		return []any{}, nil
	}
	return convert.SliceAnyToInterface(n.AllowSourceIps), nil
}

func (a *mqlAwsIdentitycenterInstance) networkExcludedApplicationArns() ([]any, error) {
	n, err := a.network()
	if err != nil {
		return nil, err
	}
	if n == nil {
		return []any{}, nil
	}
	return convert.SliceAnyToInterface(n.ExcludeApplicationArns), nil
}

func (a *mqlAwsIdentitycenterInstance) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		return identitycenterTagsForArn(a.MqlRuntime, a.cacheRegion, "", a.Arn.Data)
	})
}

func (a *mqlAwsIdentitycenterApplication) tags() (map[string]any, error) {
	return a.resolveTags(&a.Tags, func() (map[string]any, error) {
		instanceArn := ""
		if a.cacheInstance != nil {
			instanceArn = a.cacheInstance.Arn.Data
		}
		return identitycenterTagsForArn(a.MqlRuntime, a.cacheRegion, instanceArn, a.Arn.Data)
	})
}
