// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	glue_types "github.com/aws/aws-sdk-go-v2/service/glue/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGlueMlTransform(t *testing.T) {
	// Synthetic: a transform with encrypted user data, and one without encryption settings; no target showed this.
	encrypted, err := newMqlAwsGlueMlTransform(testRuntime(), "us-gov-west-1", "123456789012", glue_types.MLTransform{
		TransformId: aws.String("tfm-1"), Name: aws.String("match"), Role: aws.String("glue-role"), Status: glue_types.TransformStatusTypeReady,
		TransformEncryption: &glue_types.TransformEncryption{
			TaskRunSecurityConfigurationName: aws.String("sec"),
			MlUserDataEncryption: &glue_types.MLUserDataEncryption{
				MlUserDataEncryptionMode: glue_types.MLUserDataEncryptionModeStringSsekms, KmsKeyId: aws.String("alias/glue"),
			},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "arn:aws-us-gov:glue:us-gov-west-1:123456789012:mlTransform/tfm-1", encrypted.Arn.Data)
	assert.Equal(t, encrypted.Arn.Data, encrypted.MqlID())
	assert.Equal(t, "SSE-KMS", encrypted.UserDataEncryptionMode.Data)
	assert.Equal(t, "alias/glue", encrypted.cacheKmsKeyId)
	assert.Equal(t, "sec", encrypted.cacheSecurityConfigurationName)
	assert.Equal(t, "glue-role", encrypted.cacheRole)

	plain, err := newMqlAwsGlueMlTransform(testRuntime(), "us-east-1", "123456789012", glue_types.MLTransform{TransformId: aws.String("tfm-2")})
	require.NoError(t, err)
	assert.True(t, plain.UserDataEncryptionMode.IsNull(), "no settings is not the same as DISABLED")
	assert.True(t, plain.GetKmsKey().IsNull())
	assert.True(t, plain.GetGlueSecurityConfiguration().IsNull())
	assert.True(t, plain.GetIamRole().IsNull())
}
