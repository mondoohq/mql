// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	acmpcatypes "github.com/aws/aws-sdk-go-v2/service/acmpca/types"
	"github.com/stretchr/testify/assert"
)

func TestPrivatecaMultiRegionType(t *testing.T) {
	// Synthetic: single-Region CA, primary, and a configuration without a type; no target showed these.
	assert.Nil(t, privatecaMultiRegionType(nil))
	assert.Equal(t, "PRIMARY", *privatecaMultiRegionType(&acmpcatypes.MultiRegionConfiguration{MultiRegionType: acmpcatypes.MultiRegionTypePrimary}))
	assert.Nil(t, privatecaMultiRegionType(&acmpcatypes.MultiRegionConfiguration{}))
}

func TestPrivatecaServiceAffiliationCode(t *testing.T) {
	// Synthetic: not affiliated, affiliated, and an empty code; no target showed these.
	assert.Nil(t, privatecaServiceAffiliationCode(nil))
	assert.Equal(t, "example-service", *privatecaServiceAffiliationCode(&acmpcatypes.ServiceAffiliation{ServiceAffiliationCode: aws.String("example-service")}))
	assert.Nil(t, privatecaServiceAffiliationCode(&acmpcatypes.ServiceAffiliation{ServiceAffiliationCode: aws.String("")}))
}

func TestPrivatecaReplicaArgs(t *testing.T) {
	primary := "arn:aws:acm-pca:us-east-1:111122223333:certificate-authority/11111111-2222-3333-4444-555555555555"

	// Synthetic: an active replica keyed by its own ARN; no target showed this.
	replicaArn := "arn:aws:acm-pca:eu-west-1:111122223333:certificate-authority/11111111-2222-3333-4444-555555555555"
	args := privatecaReplicaArgs(primary, acmpcatypes.Replica{
		Arn:    aws.String(replicaArn),
		Region: aws.String("eu-west-1"),
		Status: acmpcatypes.CertificateAuthorityStatusActive,
	})
	assert.Equal(t, replicaArn, args["__id"].Value)
	assert.Equal(t, "ACTIVE", args["status"].Value)
	assert.Nil(t, args["failureReason"].Value)

	// Synthetic: a failed replica without an ARN falls back to primary ARN plus region.
	args = privatecaReplicaArgs(primary, acmpcatypes.Replica{
		Region:        aws.String("ap-south-1"),
		Status:        acmpcatypes.CertificateAuthorityStatusFailed,
		FailureReason: acmpcatypes.FailureReasonOther,
	})
	assert.Equal(t, primary+"/replica/ap-south-1", args["__id"].Value)
	assert.Nil(t, args["arn"].Value)
	assert.Equal(t, "OTHER", args["failureReason"].Value)
}
