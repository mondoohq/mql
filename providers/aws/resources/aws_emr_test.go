// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/emr"
	emrtypes "github.com/aws/aws-sdk-go-v2/service/emr/types"
	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/llx"
)

func TestEmrStepAdditionalInfo(t *testing.T) {
	t.Run("absent info is null", func(t *testing.T) {
		// Synthetic: steps EMR reports without additional info.
		rm, ids := emrStepAdditionalInfo(nil)
		assert.Equal(t, llx.NilData, rm)
		assert.Equal(t, llx.NilData, ids)
	})

	t.Run("resource manager and application ids", func(t *testing.T) {
		// Synthetic: field shape from the v1.71.1 SDK types; no target showed this.
		rm, ids := emrStepAdditionalInfo(&emrtypes.StepAdditionalInfo{
			ResourceManager:               aws.String("ip-10-0-0-1.ec2.internal:8032"),
			ResourceManagerApplicationIds: []string{"application_1700000000000_0001", "application_1700000000000_0002"},
		})
		assert.Equal(t, "ip-10-0-0-1.ec2.internal:8032", rm.Value)
		assert.Equal(t, []any{"application_1700000000000_0001", "application_1700000000000_0002"}, ids.Value)
	})

	t.Run("resource manager without application ids", func(t *testing.T) {
		// Synthetic: info present, id list absent.
		rm, ids := emrStepAdditionalInfo(&emrtypes.StepAdditionalInfo{ResourceManager: aws.String("rm")})
		assert.Equal(t, "rm", rm.Value)
		assert.Equal(t, llx.NilData, ids)
	})
}

func TestEmrPortRangesToDicts(t *testing.T) {
	t.Run("range and single port", func(t *testing.T) {
		// Synthetic: field shape from the v1.74.3 SDK types; no target showed this.
		got := emrPortRangesToDicts([]emrtypes.PortRange{
			{MinRange: aws.Int32(22), MaxRange: aws.Int32(22)},
			{MinRange: aws.Int32(8000), MaxRange: aws.Int32(8100)},
		})
		assert.Equal(t, []any{
			map[string]any{"fromPort": int64(22), "toPort": int64(22)},
			map[string]any{"fromPort": int64(8000), "toPort": int64(8100)},
		}, got)
	})

	t.Run("absent MaxRange is a single port", func(t *testing.T) {
		// Synthetic: MaxRange is optional in the API; no target showed this.
		got := emrPortRangesToDicts([]emrtypes.PortRange{{MinRange: aws.Int32(443)}})
		assert.Equal(t, []any{map[string]any{"fromPort": int64(443), "toPort": int64(443)}}, got)
	})

	t.Run("range without MinRange is dropped", func(t *testing.T) {
		// Synthetic: malformed entry; MinRange is required by the API.
		got := emrPortRangesToDicts([]emrtypes.PortRange{{MaxRange: aws.Int32(80)}, {MinRange: aws.Int32(0), MaxRange: aws.Int32(0)}})
		assert.Equal(t, []any{map[string]any{"fromPort": int64(0), "toPort": int64(0)}}, got)
	})

	t.Run("no ranges is an empty list", func(t *testing.T) {
		// Synthetic: every port blocked.
		assert.Empty(t, emrPortRangesToDicts(nil))
	})
}

func TestEmrBlockPublicAccessSettingArgs(t *testing.T) {
	t.Run("enabled with the default SSH exception", func(t *testing.T) {
		// Synthetic: the documented default of an account created after July 2019; no target showed this.
		created := time.Date(2019, 11, 5, 9, 30, 0, 0, time.UTC)
		args, err := emrBlockPublicAccessSettingArgs("us-east-1", &emr.GetBlockPublicAccessConfigurationOutput{
			BlockPublicAccessConfiguration: &emrtypes.BlockPublicAccessConfiguration{
				BlockPublicSecurityGroupRules:          aws.Bool(true),
				PermittedPublicSecurityGroupRuleRanges: []emrtypes.PortRange{{MinRange: aws.Int32(22), MaxRange: aws.Int32(22)}},
				Classification:                         aws.String("core-site"),
				Properties:                             map[string]string{"k": "v"},
				Configurations:                         []emrtypes.Configuration{{Classification: aws.String("nested")}},
			},
			BlockPublicAccessConfigurationMetadata: &emrtypes.BlockPublicAccessConfigurationMetadata{
				CreatedByArn:     aws.String("arn:aws:iam::123456789012:user/admin"),
				CreationDateTime: &created,
			},
		})
		assert.NoError(t, err)
		assert.Equal(t, "aws.emr.blockPublicAccessSetting/us-east-1", args["__id"].Value)
		assert.Equal(t, "us-east-1", args["region"].Value)
		assert.Equal(t, true, args["enabled"].Value)
		assert.Equal(t, []any{map[string]any{"fromPort": int64(22), "toPort": int64(22)}}, args["permittedPublicPortRanges"].Value)
		assert.Equal(t, "core-site", args["classification"].Value)
		assert.Equal(t, map[string]any{"k": "v"}, args["properties"].Value)
		configurations := args["configurations"].Value.([]any)
		if assert.Len(t, configurations, 1) {
			assert.Equal(t, "nested", configurations[0].(map[string]any)["Classification"])
		}
		assert.Equal(t, &created, args["createdAt"].Value)
		assert.Equal(t, "arn:aws:iam::123456789012:user/admin", args["createdByArn"].Value)
	})

	t.Run("disabled region without metadata", func(t *testing.T) {
		// Synthetic: a region where the block is off and the API sends no metadata.
		args, err := emrBlockPublicAccessSettingArgs("eu-west-1", &emr.GetBlockPublicAccessConfigurationOutput{
			BlockPublicAccessConfiguration: &emrtypes.BlockPublicAccessConfiguration{
				BlockPublicSecurityGroupRules: aws.Bool(false),
			},
		})
		assert.NoError(t, err)
		// The key keeps the regions of one account apart.
		assert.Equal(t, "aws.emr.blockPublicAccessSetting/eu-west-1", args["__id"].Value)
		assert.Equal(t, false, args["enabled"].Value)
		assert.Empty(t, args["permittedPublicPortRanges"].Value)
		assert.Nil(t, args["createdAt"].Value, "an absent creation time is null, not year 1")
		assert.Nil(t, args["createdByArn"].Value)
		assert.Nil(t, args["classification"].Value)
	})

	t.Run("absent flag is null", func(t *testing.T) {
		// Synthetic: the flag is required by the API; a response without it must not read as disabled.
		args, err := emrBlockPublicAccessSettingArgs("eu-west-1", &emr.GetBlockPublicAccessConfigurationOutput{
			BlockPublicAccessConfiguration: &emrtypes.BlockPublicAccessConfiguration{},
		})
		assert.NoError(t, err)
		assert.Nil(t, args["enabled"].Value)
	})
}
