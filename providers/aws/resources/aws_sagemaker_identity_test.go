// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	sagemakerTypes "github.com/aws/aws-sdk-go-v2/service/sagemaker/types"
	"github.com/stretchr/testify/assert"
)

func TestParseIamPrincipal(t *testing.T) {
	role := func(name string) iamPrincipal {
		return iamPrincipal{accountID: "111122223333", kind: "role", name: name}
	}
	// Synthetic: ARN shapes from the IAM identifiers documentation.
	for arnVal, want := range map[string]iamPrincipal{
		"arn:aws:sts::111122223333:assumed-role/Build/alice@example.com":           role("Build"),
		"arn:aws-us-gov:sts::111122223333:assumed-role/Build/session":              role("Build"),
		"arn:aws-cn:sts::111122223333:assumed-role/Build/session":                  role("Build"),
		"arn:aws:iam::111122223333:role/Build":                                     role("Build"),
		"arn:aws:iam::111122223333:role/service-role/team/Build":                   role("Build"),
		"arn:aws:iam::111122223333:user/alice":                                     {accountID: "111122223333", kind: "user", name: "alice"},
		"arn:aws-us-gov:iam::111122223333:user/division/alice":                     {accountID: "111122223333", kind: "user", name: "alice"},
		"arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_0123/bob":     role("AWSReservedSSO_Admin_0123"),
		"arn:aws:sts::111122223333:assumed-role/Build/arn-like:session=with,signs": role("Build"),
	} {
		got, ok := parseIamPrincipal(arnVal)
		assert.True(t, ok, arnVal)
		assert.Equal(t, want, got, arnVal)
	}

	// Synthetic: shapes that name neither a role nor a user.
	for _, arnVal := range []string{
		"",
		"alice",
		"arn:aws:iam::111122223333:root",
		"arn:aws:iam::111122223333:role",
		"arn:aws:iam::111122223333:role/",
		"arn:aws:iam::111122223333:group/admins",
		"arn:aws:sts::111122223333:federated-user/alice",
		"arn:aws:sts::111122223333:assumed-role/Build",
		"arn:aws:sts::111122223333:assumed-role//session",
		"arn:aws:sagemaker:us-east-1:111122223333:user-profile/d-abc/alice",
	} {
		got, ok := parseIamPrincipal(arnVal)
		assert.False(t, ok, arnVal)
		assert.Empty(t, got, arnVal)
	}
}

func TestSagemakerUserRecorded(t *testing.T) {
	// Synthetic: SageMaker sends an empty context when it recorded nobody.
	assert.False(t, sagemakerUserRecorded(nil))
	assert.False(t, sagemakerUserRecorded(&sagemakerTypes.UserContext{}))
	assert.False(t, sagemakerUserRecorded(&sagemakerTypes.UserContext{UserProfileName: aws.String(""), IamIdentity: &sagemakerTypes.IamIdentity{}}))

	// Synthetic: a Studio user or an IAM identity alone is enough.
	assert.True(t, sagemakerUserRecorded(&sagemakerTypes.UserContext{UserProfileName: aws.String("alice")}))
	assert.True(t, sagemakerUserRecorded(&sagemakerTypes.UserContext{IamIdentity: &sagemakerTypes.IamIdentity{Arn: aws.String("arn:aws:iam::111122223333:user/alice")}}))
}

func TestIsSagemakerPipelineArn(t *testing.T) {
	// Synthetic: only a pipeline of the scanned account is looked up.
	assert.True(t, isSagemakerPipelineArn("arn:aws:sagemaker:us-east-1:111122223333:pipeline/train", "111122223333"))
	assert.True(t, isSagemakerPipelineArn("arn:aws-us-gov:sagemaker:us-gov-west-1:111122223333:pipeline/train", "111122223333"))
	assert.False(t, isSagemakerPipelineArn("arn:aws:sagemaker:us-east-1:444455556666:pipeline/train", "111122223333"))
	assert.False(t, isSagemakerPipelineArn("arn:aws:sagemaker:us-east-1:111122223333:endpoint/train", "111122223333"))
	assert.False(t, isSagemakerPipelineArn("arn:aws:codepipeline:us-east-1:111122223333:pipeline/train", "111122223333"))
	assert.False(t, isSagemakerPipelineArn("", "111122223333"))
}

func TestIsSagemakerNotFound(t *testing.T) {
	// Synthetic: a missing resource, not another client error.
	assert.True(t, isSagemakerNotFound(fmt.Errorf("op: %w", &sagemakerTypes.ResourceNotFound{})))
	assert.False(t, isSagemakerNotFound(&sagemakerTypes.ResourceInUse{}))
	assert.False(t, isSagemakerNotFound(nil))
}
