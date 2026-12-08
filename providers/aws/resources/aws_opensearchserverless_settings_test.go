// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	aosstypes "github.com/aws/aws-sdk-go-v2/service/opensearchserverless/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeAossSecurityConfig(t *testing.T) {
	t.Run("saml", func(t *testing.T) {
		// Synthetic: a SAML configuration; the other types' members stay nil.
		got := decodeAossSecurityConfig(&aosstypes.SecurityConfigDetail{
			Type: aosstypes.SecurityConfigTypeSaml,
			SamlOptions: &aosstypes.SamlConfigOptions{
				Metadata:                     aws.String("<EntityDescriptor/>"),
				SessionTimeout:               aws.Int32(120),
				UserAttribute:                aws.String("email"),
				GroupAttribute:               aws.String("groups"),
				OpenSearchServerlessEntityId: aws.String("aws:opensearch:123456789012"),
			},
		})
		require.NotNil(t, got.samlSessionTimeout)
		assert.EqualValues(t, 120, *got.samlSessionTimeout)
		assert.Equal(t, "email", *got.samlUserAttribute)
		assert.Equal(t, "groups", *got.samlGroupAttribute)
		assert.Equal(t, "aws:opensearch:123456789012", *got.samlEntityID)
		assert.Nil(t, got.idcInstanceArn)
		assert.Nil(t, got.idcUserAttribute)
		assert.Nil(t, got.iamFedUserAttribute)
	})

	t.Run("saml without optional settings", func(t *testing.T) {
		// Synthetic: only the required metadata is set.
		got := decodeAossSecurityConfig(&aosstypes.SecurityConfigDetail{
			SamlOptions: &aosstypes.SamlConfigOptions{Metadata: aws.String("<EntityDescriptor/>")},
		})
		assert.Nil(t, got.samlSessionTimeout)
		assert.Nil(t, got.samlEntityID)
	})

	t.Run("identity center", func(t *testing.T) {
		// Synthetic: an IAM Identity Center configuration.
		got := decodeAossSecurityConfig(&aosstypes.SecurityConfigDetail{
			IamIdentityCenterOptions: &aosstypes.IamIdentityCenterConfigOptions{
				InstanceArn:    aws.String("arn:aws:sso:::instance/ssoins-1"),
				ApplicationArn: aws.String("arn:aws:sso::123456789012:application/ssoins-1/apl-1"),
				UserAttribute:  aosstypes.IamIdentityCenterUserAttributeEmail,
				GroupAttribute: aosstypes.IamIdentityCenterGroupAttributeGroupName,
			},
		})
		assert.Equal(t, "arn:aws:sso:::instance/ssoins-1", *got.idcInstanceArn)
		assert.Equal(t, "arn:aws:sso::123456789012:application/ssoins-1/apl-1", *got.idcApplicationArn)
		assert.Equal(t, "Email", *got.idcUserAttribute)
		assert.Equal(t, "GroupName", *got.idcGroupAttribute)
		assert.Nil(t, got.samlSessionTimeout)
	})

	t.Run("identity center with unset attributes", func(t *testing.T) {
		// Synthetic: unset enum attributes read as null, not as empty strings.
		got := decodeAossSecurityConfig(&aosstypes.SecurityConfigDetail{
			IamIdentityCenterOptions: &aosstypes.IamIdentityCenterConfigOptions{},
		})
		assert.Nil(t, got.idcUserAttribute)
		assert.Nil(t, got.idcGroupAttribute)
	})

	t.Run("iam federation", func(t *testing.T) {
		// Synthetic: an IAM federation configuration.
		got := decodeAossSecurityConfig(&aosstypes.SecurityConfigDetail{
			IamFederationOptions: &aosstypes.IamFederationConfigOptions{
				UserAttribute:  aws.String("sub"),
				GroupAttribute: aws.String("roles"),
			},
		})
		assert.Equal(t, "sub", *got.iamFedUserAttribute)
		assert.Equal(t, "roles", *got.iamFedGroupAttribute)
		assert.Nil(t, got.samlUserAttribute)
	})

	t.Run("nil detail", func(t *testing.T) {
		// Synthetic: guards against a nil response member.
		assert.Equal(t, aossSecurityConfigDetail{}, decodeAossSecurityConfig(nil))
	})
}

func TestAossCollectionGroupArgs(t *testing.T) {
	t.Run("full detail", func(t *testing.T) {
		// Synthetic: limits, current capacity, standby replicas, and tags.
		args := aossCollectionGroupArgs("us-east-1", aosstypes.CollectionGroupDetail{
			Arn:                 aws.String("arn:aws:aoss:us-east-1:123456789012:collection-group/grp1"),
			Id:                  aws.String("grp1"),
			Name:                aws.String("vectors"),
			Generation:          aosstypes.ServerlessGenerationNextgen,
			StandbyReplicas:     aosstypes.StandbyReplicasEnabled,
			NumberOfCollections: aws.Int32(3),
			CapacityLimits: &aosstypes.CollectionGroupCapacityLimits{
				MinIndexingCapacityInOCU: aws.Float32(0.5),
				MaxIndexingCapacityInOCU: aws.Float32(4),
			},
			CurrentCapacity: &aosstypes.CurrentCapacity{
				Search: &aosstypes.CapacityDetails{CapacityInOcu: aws.Float32(2), AutoscalingStatus: aosstypes.AutoscalingStatusActionScalingUp},
			},
			Tags: []aosstypes.Tag{{Key: aws.String("env"), Value: aws.String("prod")}},
		})
		assert.Equal(t, "vectors", args["name"].Value)
		assert.Equal(t, "NEXTGEN", args["generation"].Value)
		assert.Equal(t, true, args["standbyReplicasEnabled"].Value)
		assert.EqualValues(t, 3, args["numberOfCollections"].Value)
		assert.InDelta(t, 0.5, args["minIndexingCapacity"].Value, 0.0001)
		assert.InDelta(t, 4.0, args["maxIndexingCapacity"].Value, 0.0001)
		assert.Nil(t, args["minSearchCapacity"].Value)
		assert.Nil(t, args["currentIndexingCapacity"].Value)
		assert.InDelta(t, 2.0, args["currentSearchCapacity"].Value, 0.0001)
		assert.Nil(t, args["indexingAutoscalingStatus"].Value)
		assert.Equal(t, "ACTION_SCALING_UP", args["searchAutoscalingStatus"].Value)
		assert.Equal(t, map[string]any{"env": "prod"}, args["tags"].Value)
	})

	t.Run("bare summary", func(t *testing.T) {
		// Synthetic: no limits, no capacity, no generation reported.
		args := aossCollectionGroupArgs("eu-west-1", aosstypes.CollectionGroupDetail{Name: aws.String("g")})
		assert.Nil(t, args["maxSearchCapacity"].Value)
		assert.Nil(t, args["currentSearchCapacity"].Value)
		assert.Nil(t, args["generation"].Value)
		assert.Equal(t, false, args["standbyReplicasEnabled"].Value)
		assert.Equal(t, map[string]any{}, args["tags"].Value)
	})
}

func TestAnyStrings(t *testing.T) {
	// Synthetic: non-string members of a decoded policy list are dropped.
	assert.Equal(t, []string{"vpce-1", "vpce-2"}, anyStrings([]any{"vpce-1", 3, nil, "vpce-2"}))
	assert.Equal(t, []string{}, anyStrings(nil))
}
