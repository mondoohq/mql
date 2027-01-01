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
	// Measured: `aws glue get-ml-transforms` returns the mode as SSEKMS for a transform created with SSE-KMS, eu-west-3, 2026-12-29.
	// Synthetic: the other values.
	encrypted, err := newMqlAwsGlueMlTransform(testRuntime(), "us-gov-west-1", "123456789012", glue_types.MLTransform{
		TransformId: aws.String("tfm-1"), Name: aws.String("match"), Role: aws.String("glue-role"), Status: glue_types.TransformStatusTypeReady,
		TransformEncryption: &glue_types.TransformEncryption{
			TaskRunSecurityConfigurationName: aws.String("sec"),
			MlUserDataEncryption: &glue_types.MLUserDataEncryption{
				MlUserDataEncryptionMode: "SSEKMS", KmsKeyId: aws.String("alias/glue"),
			},
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "arn:aws-us-gov:glue:us-gov-west-1:123456789012:mlTransform/tfm-1", encrypted.Arn.Data)
	assert.Equal(t, encrypted.Arn.Data, encrypted.MqlID())
	assert.Equal(t, "SSEKMS", encrypted.UserDataEncryptionMode.Data)
	assert.Equal(t, "alias/glue", encrypted.cacheKmsKeyId)
	assert.Equal(t, "sec", encrypted.cacheSecurityConfigurationName)
	assert.Equal(t, "glue-role", encrypted.cacheRole)

	// Measured: a transform created without encryption settings has none, eu-west-3, 2026-12-29.
	plain, err := newMqlAwsGlueMlTransform(testRuntime(), "us-east-1", "123456789012", glue_types.MLTransform{TransformId: aws.String("tfm-2")})
	require.NoError(t, err)
	assert.True(t, plain.UserDataEncryptionMode.IsNull(), "no settings is not the same as DISABLED")
	assert.True(t, plain.GetKmsKey().IsNull())
	assert.True(t, plain.GetGlueSecurityConfiguration().IsNull())
	assert.True(t, plain.GetIamRole().IsNull())
}
