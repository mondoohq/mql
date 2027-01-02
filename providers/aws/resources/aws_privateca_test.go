// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	acmpcatypes "github.com/aws/aws-sdk-go-v2/service/acmpca/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/utils/syncx"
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

func TestPrivatecaCertificateAuthorityInitResolvesTheScannedAsset(t *testing.T) {
	// Synthetic: the connection cannot make a call, so the init has to answer
	// from the resource the lister cached under the ARN of the asset.
	const assetArn = "arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/11111111-2222-3333-4444-555555555555"
	runtime := testAwsIdentifierRuntime(connection.PlatformPrivatecaAuthority, "asset", []string{assetArn})
	runtime.Resources = &syncx.Map[plugin.Resource]{}
	listed, err := CreateResource(runtime, ResourceAwsPrivatecaCertificateAuthority, map[string]*llx.RawData{"__id": llx.StringData(assetArn), "arn": llx.StringData(assetArn)})
	require.NoError(t, err)

	_, got, err := initAwsPrivatecaCertificateAuthority(runtime, map[string]*llx.RawData{})
	require.NoError(t, err)
	assert.Same(t, listed, got)

	// An asset of another platform does not lend its ARN.
	other := testAwsIdentifierRuntime(connection.PlatformAccount, "asset", []string{assetArn})
	_, _, err = initAwsPrivatecaCertificateAuthority(other, map[string]*llx.RawData{})
	assert.ErrorContains(t, err, "required to fetch")
}

func TestPrivatecaDisplayName(t *testing.T) {
	// Synthetic: a subject with and without a common name.
	const caArn = "arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/11111111-2222-3333-4444-555555555555"
	for _, tt := range []struct {
		subject *acmpcatypes.ASN1Subject
		want    string
	}{
		{&acmpcatypes.ASN1Subject{CommonName: aws.String("Example Root CA")}, "Example Root CA"},
		{&acmpcatypes.ASN1Subject{Organization: aws.String("Example")}, caArn},
		{nil, caArn},
	} {
		runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
		ca, err := newMqlPrivatecaCertificateAuthority(runtime, acmpcatypes.CertificateAuthority{
			Arn:                               aws.String(caArn),
			CertificateAuthorityConfiguration: &acmpcatypes.CertificateAuthorityConfiguration{Subject: tt.subject},
		}, "us-east-1")
		require.NoError(t, err)
		assert.Equal(t, tt.want, privatecaDisplayName(ca))
	}
}
