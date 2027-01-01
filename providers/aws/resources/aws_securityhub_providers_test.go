// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/securityhub"
	shtypes "github.com/aws/aws-sdk-go-v2/service/securityhub/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestCloudformationStackRef(t *testing.T) {
	// Synthetic: ARN forms from the AWS documentation; no target showed this.
	region, name := cloudformationStackRef("arn:aws:cloudformation:eu-west-1:123456789012:stack/SecurityHub-partner/1a2b")
	assert.Equal(t, "eu-west-1", region)
	assert.Equal(t, "SecurityHub-partner", name)
	for _, arn := range []string{"", "arn:aws:iam::123456789012:role/r", "arn:aws:cloudformation:eu-west-1:123456789012:stackset/s:1"} {
		_, name := cloudformationStackRef(arn)
		assert.Empty(t, name, arn)
	}
}

func TestSecurityHubProviderDeploymentDetail(t *testing.T) {
	calls := 0
	// Synthetic: a failed deployment to one organizational unit; no target showed this.
	answer := func(params any) (any, error) {
		in, ok := params.(*securityhub.GetProviderDeploymentInput)
		if !ok {
			return nil, fmt.Errorf("unexpected operation %T", params)
		}
		calls++
		assert.Equal(t, "d-1", aws.ToString(in.DeploymentId))
		return &securityhub.GetProviderDeploymentOutput{
			DeploymentStatusReason: aws.String("stack rolled back"),
			DeploymentTargets:      &shtypes.DeploymentTargets{TargetType: "ORGANIZATIONAL_UNITS", OrganizationalUnitIds: []string{"ou-1"}},
			TargetRegions:          []string{"us-east-1", "eu-west-1"},
		}, nil
	}
	deployment := func(rt *plugin.Runtime) *mqlAwsSecurityhubProviderDeployment {
		return &mqlAwsSecurityhubProviderDeployment{MqlRuntime: rt, Id: setString("d-1"), Region: setString("us-east-1")}
	}
	rt := testRuntime()
	rt.Connection = stubAwsConn(t, answer)
	d := deployment(rt)
	assert.Equal(t, "stack rolled back", d.GetStatusReason().Data)
	assert.Equal(t, "ORGANIZATIONAL_UNITS", d.GetTargetType().Data)
	assert.Equal(t, []any{"ou-1"}, d.GetTargetOrganizationalUnitIds().Data)
	assert.Equal(t, []any{"us-east-1", "eu-west-1"}, d.GetTargetRegions().Data)
	role := d.GetInvokerRole()
	require.NoError(t, role.Error)
	assert.True(t, role.IsNull())
	assert.True(t, d.GetCloudformationStack().IsNull(), "never deployed")
	assert.Equal(t, 1, calls, "one call feeds every field")

	testRefusedRead(t, "securityhub:GetProviderDeployment", refuseAll, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
		return deployment(rt).GetTargetRegions()
	})
}
