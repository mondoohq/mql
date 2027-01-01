// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/dlm"
	dlmtypes "github.com/aws/aws-sdk-go-v2/service/dlm/types"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/types"
)

func (a *mqlAwsDlm) id() (string, error) {
	return "aws.dlm", nil
}

type mqlAwsDlmLifecyclePolicyInternal struct {
	detailLock    sync.Mutex
	detailFetched bool
	detail        *dlmtypes.LifecyclePolicy
	detailErr     error
}

func (a *mqlAwsDlm) lifecyclePolicies() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	return perRegionOrRefused(conn, "dlm", "dlm:GetLifecyclePolicies", &a.LifecyclePolicies, func(ctx context.Context, region string) ([]any, error) {
		// The API returns every policy of the region in one answer.
		resp, err := conn.Dlm(region).GetLifecyclePolicies(ctx, &dlm.GetLifecyclePoliciesInput{})
		if err != nil {
			return nil, err
		}
		res := make([]any, 0, len(resp.Policies))
		for _, policy := range resp.Policies {
			mqlPolicy, err := CreateResource(a.MqlRuntime, ResourceAwsDlmLifecyclePolicy, dlmPolicyArgs(region, conn.AccountId(), policy))
			if err != nil {
				return nil, err
			}
			res = append(res, mqlPolicy)
		}
		return res, nil
	})
}

func dlmPolicyArgs(region, accountID string, policy dlmtypes.LifecyclePolicySummary) map[string]*llx.RawData {
	// The list does not return the ARN.
	arn := fmt.Sprintf("arn:%s:dlm:%s:%s:policy/%s", kmsPartitionForRegion(region), region, accountID, convert.ToValue(policy.PolicyId))
	return map[string]*llx.RawData{
		"__id":            llx.StringData(arn),
		"arn":             llx.StringData(arn),
		"id":              llx.StringDataPtr(policy.PolicyId),
		"description":     llx.StringDataPtr(policy.Description),
		"region":          llx.StringData(region),
		"state":           llx.StringDataPtr(nonEmptyEnum(policy.State)),
		"policyType":      llx.StringDataPtr(nonEmptyEnum(policy.PolicyType)),
		"isDefaultPolicy": llx.BoolDataPtr(policy.DefaultPolicy),
		"tags":            llx.MapData(toInterfaceMap(policy.Tags), types.String),
	}
}

// fetchDetail reads the policy once for the fields that the list lacks.
func (a *mqlAwsDlmLifecyclePolicy) fetchDetail() (*dlmtypes.LifecyclePolicy, error) {
	a.detailLock.Lock()
	defer a.detailLock.Unlock()
	if a.detailFetched {
		return a.detail, a.detailErr
	}
	a.detailFetched = true
	conn := a.MqlRuntime.Connection.(*connection.AwsConnection)
	resp, err := conn.Dlm(a.Region.Data).GetLifecyclePolicy(context.Background(), &dlm.GetLifecyclePolicyInput{PolicyId: &a.Id.Data})
	switch {
	case err != nil:
		a.detailErr = err
	case resp.Policy == nil:
		a.detailErr = fmt.Errorf("dlm returned no policy for %q", a.Id.Data)
	default:
		a.detail = resp.Policy
	}
	return a.detail, a.detailErr
}

func (a *mqlAwsDlmLifecyclePolicy) statusMessage() (string, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, "dlm:GetLifecyclePolicy", &a.StatusMessage)
	}
	if detail.StatusMessage == nil {
		a.StatusMessage.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return convert.ToValue(detail.StatusMessage), nil
}

func (a *mqlAwsDlmLifecyclePolicy) resourceTypes() ([]any, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, "dlm:GetLifecyclePolicy", &a.ResourceTypes)
	}
	return dlmResourceTypes(detail.PolicyDetails), nil
}

// dlmResourceTypes lists the targeted resource types. A default policy names
// its one type in a field of its own.
func dlmResourceTypes(details *dlmtypes.PolicyDetails) []any {
	res := []any{}
	if details == nil {
		return res
	}
	if details.ResourceType != "" {
		res = append(res, string(details.ResourceType))
	}
	for _, t := range details.ResourceTypes {
		res = append(res, string(t))
	}
	return res
}

func (a *mqlAwsDlmLifecyclePolicy) iamRole() (*mqlAwsIamRole, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, "dlm:GetLifecyclePolicy", &a.IamRole)
	}
	return optionalIamRole(a.MqlRuntime, detail.ExecutionRoleArn, &a.IamRole)
}

func (a *mqlAwsDlmLifecyclePolicy) createdAt() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, "dlm:GetLifecyclePolicy", &a.CreatedAt)
	}
	if detail.DateCreated == nil {
		a.CreatedAt.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return detail.DateCreated, nil
}

func (a *mqlAwsDlmLifecyclePolicy) updatedAt() (*time.Time, error) {
	detail, err := a.fetchDetail()
	if err != nil {
		return readError(err, "dlm:GetLifecyclePolicy", &a.UpdatedAt)
	}
	if detail.DateModified == nil {
		a.UpdatedAt.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return detail.DateModified, nil
}
