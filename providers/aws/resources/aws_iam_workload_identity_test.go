// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

const testWorkloadIdentityProviderArn = "arn:aws:iam::123456789012:workload-identity-provider/payments"

func TestOutboundSignerArgs(t *testing.T) {
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	end := start.Add(24 * time.Hour)

	t.Run("jwt", func(t *testing.T) {
		// Synthetic: JWT signer as the SDK documents it, no status or end times.
		args, ca := outboundSignerArgs(testWorkloadIdentityProviderArn, iamtypes.WorkloadIdentityOutboundSignerSummary{
			SignerType:       iamtypes.WorkloadIdentityOutboundSignerTypeTypeJwt,
			StartSigningTime: &start,
			SigningAlgorithm: aws.String("ES384"),
			Configuration: &iamtypes.WorkloadIdentityOutboundSignerDetailConfigurationMemberJwt{
				Value: iamtypes.WorkloadIdentityJwtSignerConfiguration{KeyAlgorithm: aws.String("ECC_NIST_P384")},
			},
		})
		assert.Nil(t, ca)
		assert.Equal(t, "JWT", args["type"].Value)
		assert.Equal(t, "ES384", args["signingAlgorithm"].Value)
		assert.Equal(t, "ECC_NIST_P384", args["keyAlgorithm"].Value)
		assert.Nil(t, args["status"].Value, "JWT signers carry no status")
		assert.Nil(t, args["endSigningTime"].Value)
		assert.Nil(t, args["discoveryExpirationTime"].Value)
		assert.Nil(t, args["certificateAuthorityId"].Value)
		assert.Nil(t, args["certificateAuthorityAccountId"].Value)
		assert.Equal(t, testWorkloadIdentityProviderArn+"/JWT/2026-12-01T10:00:00Z/ES384", args["__id"].Value)
	})

	t.Run("jwt signers of one provider get distinct ids", func(t *testing.T) {
		// Synthetic: one JWT signer per signing algorithm, all starting at provider creation.
		mk := func(alg string) iamtypes.WorkloadIdentityOutboundSignerSummary {
			return iamtypes.WorkloadIdentityOutboundSignerSummary{
				SignerType:       iamtypes.WorkloadIdentityOutboundSignerTypeTypeJwt,
				StartSigningTime: &start,
				SigningAlgorithm: aws.String(alg),
			}
		}
		a, _ := outboundSignerArgs(testWorkloadIdentityProviderArn, mk("ES384"))
		b, _ := outboundSignerArgs(testWorkloadIdentityProviderArn, mk("RS256"))
		assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
	})

	t.Run("x509", func(t *testing.T) {
		// Synthetic: X.509 signer in rotation with an end time set.
		args, ca := outboundSignerArgs(testWorkloadIdentityProviderArn, iamtypes.WorkloadIdentityOutboundSignerSummary{
			SignerType:       iamtypes.WorkloadIdentityOutboundSignerTypeTypeX509,
			Status:           iamtypes.WorkloadIdentityOutboundSignerStatusTypeValidating,
			StartSigningTime: &start,
			EndSigningTime:   &end,
			Configuration: &iamtypes.WorkloadIdentityOutboundSignerDetailConfigurationMemberX509{
				Value: iamtypes.WorkloadIdentityPrivateCa{
					AccountId:              aws.String("210987654321"),
					CertificateAuthorityId: aws.String("a1b2c3d4-5678-90ab-cdef-EXAMPLE11111"),
				},
			},
		})
		require.NotNil(t, ca)
		assert.Equal(t, "210987654321", aws.ToString(ca.AccountId))
		assert.Equal(t, "X509", args["type"].Value)
		assert.Equal(t, "VALIDATING", args["status"].Value)
		assert.Equal(t, &end, args["endSigningTime"].Value)
		assert.Nil(t, args["signingAlgorithm"].Value)
		assert.Nil(t, args["keyAlgorithm"].Value)
		assert.Equal(t, "a1b2c3d4-5678-90ab-cdef-EXAMPLE11111", args["certificateAuthorityId"].Value)
		assert.Equal(t, "210987654321", args["certificateAuthorityAccountId"].Value)
		assert.Equal(t, testWorkloadIdentityProviderArn+"/X509/2026-12-01T10:00:00Z/210987654321/a1b2c3d4-5678-90ab-cdef-EXAMPLE11111", args["__id"].Value)
	})

	t.Run("two x509 signers starting together get distinct ids", func(t *testing.T) {
		// Synthetic: a rotation can list two X.509 signers; the CA keeps them apart.
		mk := func(caId string) iamtypes.WorkloadIdentityOutboundSignerSummary {
			return iamtypes.WorkloadIdentityOutboundSignerSummary{
				SignerType:       iamtypes.WorkloadIdentityOutboundSignerTypeTypeX509,
				StartSigningTime: &start,
				Configuration: &iamtypes.WorkloadIdentityOutboundSignerDetailConfigurationMemberX509{
					Value: iamtypes.WorkloadIdentityPrivateCa{AccountId: aws.String("123456789012"), CertificateAuthorityId: aws.String(caId)},
				},
			}
		}
		a, _ := outboundSignerArgs(testWorkloadIdentityProviderArn, mk("ca-1"))
		b, _ := outboundSignerArgs(testWorkloadIdentityProviderArn, mk("ca-2"))
		assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
	})

	t.Run("unknown union member", func(t *testing.T) {
		// Synthetic: a configuration member this SDK does not know.
		args, ca := outboundSignerArgs(testWorkloadIdentityProviderArn, iamtypes.WorkloadIdentityOutboundSignerSummary{
			SignerType:    "SOMETHING_NEW",
			Configuration: &iamtypes.UnknownUnionMember{Tag: "other"},
		})
		assert.Nil(t, ca)
		assert.Nil(t, args["keyAlgorithm"].Value)
		assert.Nil(t, args["startSigningTime"].Value)
		assert.Equal(t, testWorkloadIdentityProviderArn+"/SOMETHING_NEW", args["__id"].Value)
	})
}

func TestIsPrivateCaArn(t *testing.T) {
	// Synthetic: ARN shapes of AWS Private CA certificate authorities.
	caArn := "arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/a1b2c3d4-5678-90ab-cdef-EXAMPLE11111"
	assert.True(t, isPrivateCaArn(caArn, "123456789012", "a1b2c3d4-5678-90ab-cdef-EXAMPLE11111"))
	assert.False(t, isPrivateCaArn(caArn, "210987654321", "a1b2c3d4-5678-90ab-cdef-EXAMPLE11111"), "other account")
	assert.False(t, isPrivateCaArn(caArn, "123456789012", "a1b2c3d4"), "id prefix must not match")
	assert.False(t, isPrivateCaArn(caArn, "", ""), "empty identity")
	assert.False(t, isPrivateCaArn("arn:aws:acm:us-east-1:123456789012:certificate-authority/a1b2c3d4-5678-90ab-cdef-EXAMPLE11111",
		"123456789012", "a1b2c3d4-5678-90ab-cdef-EXAMPLE11111"), "other service")
	assert.False(t, isPrivateCaArn("not-an-arn", "123456789012", "a1b2c3d4-5678-90ab-cdef-EXAMPLE11111"))
}

func TestDecodeWorkloadIdentityPolicy(t *testing.T) {
	// Synthetic: policy documents as IAM stores them.
	v, err := decodeWorkloadIdentityPolicy(aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"eks.amazonaws.com"},"Action":"iam:PassWorkloadIdentityTemplate"}]}`), "test")
	require.NoError(t, err)
	m := v.(map[string]any)
	assert.Equal(t, "2012-10-17", m["Version"])
	assert.Len(t, m["Statement"], 1)

	v, err = decodeWorkloadIdentityPolicy(aws.String(`%7B%22Version%22%3A%222012-10-17%22%7D`), "test")
	require.NoError(t, err)
	assert.Equal(t, "2012-10-17", v.(map[string]any)["Version"])

	v, err = decodeWorkloadIdentityPolicy(nil, "test")
	require.NoError(t, err)
	assert.Nil(t, v)

	_, err = decodeWorkloadIdentityPolicy(aws.String(`{not json`), "test")
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

func TestWorkloadIdentityProviderArgs(t *testing.T) {
	// Synthetic: optional members absent, as on a provider without a domain or description.
	created := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	args := workloadIdentityProviderArgs(aws.String(testWorkloadIdentityProviderArn), aws.String("AWPAEXAMPLE"), aws.String("payments"), nil,
		iamtypes.WorkloadIdentityProviderScopeTypeAccount, iamtypes.WorkloadIdentityProviderSchemeTypeSpiffe, nil, &created)
	assert.Equal(t, testWorkloadIdentityProviderArn, args["__id"].Value)
	assert.Equal(t, "AWPAEXAMPLE", args["id"].Value)
	assert.Equal(t, "ACCOUNT", args["resourceScope"].Value)
	assert.Equal(t, "SPIFFE", args["scheme"].Value)
	assert.Nil(t, args["description"].Value)
	assert.Nil(t, args["workloadIdentityDomain"].Value)
	assert.Equal(t, &created, args["createdAt"].Value)
}

func TestWorkloadIdentityTemplateArgs(t *testing.T) {
	// Synthetic: template without a path prefix.
	tmplArn := "arn:aws:iam::123456789012:workload-identity-template/PaymentsFleet"
	args := workloadIdentityTemplateArgs(aws.String(tmplArn), aws.String("PaymentsFleet"), nil, aws.String("payments/{cluster}"), nil,
		iamtypes.WorkloadIdentityResourceScopeTypeOrganization, nil)
	assert.Equal(t, tmplArn, args["__id"].Value)
	assert.Equal(t, "payments/{cluster}", args["pathPattern"].Value)
	assert.Equal(t, "ORGANIZATION", args["resourceScope"].Value)
	assert.Nil(t, args["pathPrefix"].Value)
	assert.Nil(t, args["description"].Value)
	assert.Nil(t, args["createdAt"].Value)
}
