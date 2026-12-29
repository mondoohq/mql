// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dlm"
	dlmtypes "github.com/aws/aws-sdk-go-v2/service/dlm/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDlmResourceTypes(t *testing.T) {
	// Measured: a custom policy for volumes, eu-west-3, 2026-12-29.
	// Synthetic: a default policy, and none; no target showed this.
	assert.Equal(t, []any{"VOLUME"}, dlmResourceTypes(&dlmtypes.PolicyDetails{ResourceTypes: []dlmtypes.ResourceTypeValues{dlmtypes.ResourceTypeValuesVolume}}))
	assert.Equal(t, []any{"INSTANCE"}, dlmResourceTypes(&dlmtypes.PolicyDetails{ResourceType: dlmtypes.ResourceTypeValuesInstance}))
	assert.Equal(t, []any{}, dlmResourceTypes(nil))
}

func TestDlmLifecyclePolicy(t *testing.T) {
	created := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	read := func(t *testing.T, answer any, calls *int) *mqlAwsDlmLifecyclePolicy {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, func(params any) (any, error) {
			if _, ok := params.(*dlm.GetLifecyclePolicyInput); !ok {
				return nil, fmt.Errorf("unexpected call %T", params)
			}
			*calls++
			if err, ok := answer.(error); ok {
				return nil, err
			}
			return answer, nil
		})
		res, err := CreateResource(rt, ResourceAwsDlmLifecyclePolicy, dlmPolicyArgs("us-east-1", "123456789012", dlmtypes.LifecyclePolicySummary{
			PolicyId: aws.String("policy-1"), State: dlmtypes.GettablePolicyStateValuesError,
			PolicyType: dlmtypes.PolicyTypeValuesEbsSnapshotManagement, DefaultPolicy: aws.Bool(false),
		}))
		require.NoError(t, err)
		return res.(*mqlAwsDlmLifecyclePolicy)
	}

	// Synthetic: a policy in the error state; no target showed this.
	t.Run("detail is read once", func(t *testing.T) {
		calls := 0
		policy := read(t, &dlm.GetLifecyclePolicyOutput{Policy: &dlmtypes.LifecyclePolicy{
			StatusMessage: aws.String("role is missing"), DateCreated: &created,
		}}, &calls)
		assert.Equal(t, "arn:aws:dlm:us-east-1:123456789012:policy/policy-1", policy.MqlID())
		assert.Equal(t, "ERROR", policy.State.Data)
		assert.Equal(t, "role is missing", policy.GetStatusMessage().Data)
		assert.Equal(t, created, *policy.GetCreatedAt().Data)
		assert.True(t, policy.GetUpdatedAt().IsNull())
		assert.True(t, policy.GetIamRole().IsNull())
		assert.Equal(t, 1, calls)
	})

	// Synthetic: the refusal of a role without dlm:GetLifecyclePolicy.
	denied := awsAPIErr(403, "AccessDeniedException", "User is not authorized to perform: dlm:GetLifecyclePolicy")
	t.Run("refused, structured errors off", func(t *testing.T) {
		requireStructuredErrorsOff(t)
		calls := 0
		got := read(t, denied, &calls).GetResourceTypes()
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull(), "a refused read is not an empty list")
	})
	t.Run("refused, structured errors on", func(t *testing.T) {
		enableStructuredErrors(t)
		calls := 0
		requireForbidden(t, read(t, denied, &calls).GetResourceTypes().Error, "dlm:GetLifecyclePolicy")
	})
}
