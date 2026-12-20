// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	codedeploytypes "github.com/aws/aws-sdk-go-v2/service/codedeploy/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// A resource accessor that returns a typed nil with no error is not the same as
// one that returns null. GetOrCompute stores the nil as set-and-not-null, and
// serializing that value calls MqlID on the nil receiver. This pins the
// mechanism the deployment accessors have to guard against.
func TestNilResourceIsNotAValidNullValue(t *testing.T) {
	var field plugin.TValue[*mqlAwsCodedeployDeployment]

	tv := plugin.GetOrCompute(&field, func() (*mqlAwsCodedeployDeployment, error) {
		return nil, nil
	})

	require.True(t, tv.IsSet(), "a typed nil still marks the field set")
	require.False(t, tv.IsNull(), "and it does not mark the field null, which is the trap")

	assert.Panics(t, func() {
		tv.ToDataRes(types.Resource("aws.codedeploy.deployment"))
	}, "serializing a set-but-nil resource dereferences the nil receiver in MqlID")
}

// The same field, marked null before the accessor returns, serializes cleanly.
func TestNullMarkedResourceSerializes(t *testing.T) {
	field := plugin.TValue[*mqlAwsCodedeployDeployment]{
		State: plugin.StateIsSet | plugin.StateIsNull,
	}

	res := field.ToDataRes(types.Resource("aws.codedeploy.deployment"))

	require.NotNil(t, res)
	assert.Empty(t, res.Error)
	require.NotNil(t, res.Data)
	assert.Equal(t, string(types.Nil), res.Data.Type)
}

func TestDeploymentGroupLastDeploymentsWithoutAReference(t *testing.T) {
	t.Run("no last successful deployment", func(t *testing.T) {
		dg := &mqlAwsCodedeployDeploymentGroup{}
		dg.sdkData = codedeploytypes.DeploymentGroupInfo{}

		dep, err := dg.lastSuccessfulDeployment()

		require.NoError(t, err)
		require.Nil(t, dep)
		assert.True(t, dg.LastSuccessfulDeployment.IsSet())
		assert.True(t, dg.LastSuccessfulDeployment.IsNull())
	})

	t.Run("last successful deployment carries no id", func(t *testing.T) {
		dg := &mqlAwsCodedeployDeploymentGroup{}
		dg.sdkData = codedeploytypes.DeploymentGroupInfo{
			LastSuccessfulDeployment: &codedeploytypes.LastDeploymentInfo{},
		}

		dep, err := dg.lastSuccessfulDeployment()

		require.NoError(t, err)
		require.Nil(t, dep)
		assert.True(t, dg.LastSuccessfulDeployment.IsSet())
		assert.True(t, dg.LastSuccessfulDeployment.IsNull())
	})

	t.Run("no last attempted deployment", func(t *testing.T) {
		dg := &mqlAwsCodedeployDeploymentGroup{}
		dg.sdkData = codedeploytypes.DeploymentGroupInfo{}

		dep, err := dg.lastAttemptedDeployment()

		require.NoError(t, err)
		require.Nil(t, dep)
		assert.True(t, dg.LastAttemptedDeployment.IsSet())
		assert.True(t, dg.LastAttemptedDeployment.IsNull())
	})

	t.Run("last attempted deployment carries no id", func(t *testing.T) {
		dg := &mqlAwsCodedeployDeploymentGroup{}
		dg.sdkData = codedeploytypes.DeploymentGroupInfo{
			LastAttemptedDeployment: &codedeploytypes.LastDeploymentInfo{},
		}

		dep, err := dg.lastAttemptedDeployment()

		require.NoError(t, err)
		require.Nil(t, dep)
		assert.True(t, dg.LastAttemptedDeployment.IsSet())
		assert.True(t, dg.LastAttemptedDeployment.IsNull())
	})
}

// AWS documents an absent deploymentMode as "no value was recorded either way"
// and explicitly not as STANDARD. The SDK types the field as a value rather
// than a pointer, so absent arrives as the empty string — and the sibling
// fields built three lines away (status, creator) publish their enums with
// llx.StringData(string(...)), which would turn that into a mode of "".
func TestCodeDeployDeploymentModeIsNullWhenUnrecorded(t *testing.T) {
	data := codeDeployDeploymentMode("")

	assert.Nil(t, data.Value, "an unrecorded mode is null, not an empty string and not STANDARD")
}

// A recorded mode has to reach MQL as the value AWS uses on the wire, since
// that is what a policy author writes deploymentMode == "RESTART" against.
func TestCodeDeployDeploymentModePublishesTheWireValue(t *testing.T) {
	assert.Equal(t, "RESTART", codeDeployDeploymentMode(codedeploytypes.DeploymentModeRestart).Value)
	assert.Equal(t, "STANDARD", codeDeployDeploymentMode(codedeploytypes.DeploymentModeStandard).Value)
}

func TestCodedeployProcessesToSuspend(t *testing.T) {
	// Synthetic: no EC2 deployment options suspends nothing.
	assert.Equal(t, []any{}, codedeployProcessesToSuspend(nil))
	// Synthetic: options with an empty list suspend nothing.
	assert.Equal(t, []any{}, codedeployProcessesToSuspend(&codedeploytypes.EC2DeploymentOptions{}))
	// Synthetic: process names keep their SDK spelling and order.
	got := codedeployProcessesToSuspend(&codedeploytypes.EC2DeploymentOptions{
		AutoScalingGroupProcessesToSuspend: []codedeploytypes.AutoScalingGroupProcess{
			codedeploytypes.AutoScalingGroupProcessTerminate,
			codedeploytypes.AutoScalingGroupProcessAzRebalance,
		},
	})
	assert.Equal(t, []any{"Terminate", "AZRebalance"}, got)
}

// Synthetic: queue settings as BatchGetDeploymentGroups documents them.
func TestCodedeployQueueEnabled(t *testing.T) {
	assert.Nil(t, codedeployQueueEnabled(nil))
	assert.Nil(t, codedeployQueueEnabled(&codedeploytypes.DeploymentQueue{}))
	enabled := codedeployQueueEnabled(&codedeploytypes.DeploymentQueue{Status: codedeploytypes.DeploymentQueueStatusEnabled})
	require.NotNil(t, enabled)
	assert.True(t, *enabled)
	disabled := codedeployQueueEnabled(&codedeploytypes.DeploymentQueue{Status: codedeploytypes.DeploymentQueueStatusDisabled})
	require.NotNil(t, disabled)
	assert.False(t, *disabled)
}

// Synthetic: deployment priority and wait state as BatchGetDeployments documents them.
func TestCodedeployDeploymentPriorityAndWait(t *testing.T) {
	d := &mqlAwsCodedeployDeployment{}
	p, err := d.priority()
	require.NoError(t, err)
	assert.Empty(t, p)
	assert.True(t, d.Priority.IsNull())
	r, err := d.waitReason()
	require.NoError(t, err)
	assert.Empty(t, r)
	assert.True(t, d.WaitReason.IsNull())
	behind, err := d.waitingBehindDeployment()
	require.NoError(t, err)
	assert.Nil(t, behind)
	assert.True(t, d.WaitingBehindDeployment.IsNull())

	d = &mqlAwsCodedeployDeployment{}
	d.sdkData = codedeploytypes.DeploymentInfo{
		Priority: codedeploytypes.DeploymentPriorityExpedited,
		WaitInfo: &codedeploytypes.DeploymentWaitInfo{Reason: codedeploytypes.DeploymentWaitReasonTargetBusy},
	}
	p, err = d.priority()
	require.NoError(t, err)
	assert.Equal(t, "EXPEDITED", p)
	r, err = d.waitReason()
	require.NoError(t, err)
	assert.Equal(t, "TARGET_BUSY", r)
	// Waiting with no deployment running in the group names no blocker.
	behind, err = d.waitingBehindDeployment()
	require.NoError(t, err)
	assert.Nil(t, behind)
	assert.True(t, d.WaitingBehindDeployment.IsNull())
}

func TestCodedeployDeploymentArn(t *testing.T) {
	assert.Equal(t, "arn:aws:codedeploy:us-east-1:111111111111:deployment/app/group/d-ABC",
		codedeployDeploymentArn("us-east-1", "111111111111", "app", "group", "d-ABC"))
}
