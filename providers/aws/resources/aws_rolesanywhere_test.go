// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ratypes "github.com/aws/aws-sdk-go-v2/service/rolesanywhere/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRolesanywhereTrustAnchorSource(t *testing.T) {
	const caArn = "arn:aws:acm-pca:us-east-1:123456789012:certificate-authority/abc"
	for _, tc := range []struct {
		name      string
		source    *ratypes.Source
		sourceTyp any
		bundle    any
		authority string
	}{
		// Synthetic: one trust anchor per source type; no target showed this.
		{"private ca", &ratypes.Source{SourceType: ratypes.TrustAnchorTypeAwsAcmPca, SourceData: &ratypes.SourceDataMemberAcmPcaArn{Value: caArn}}, "AWS_ACM_PCA", nil, caArn},
		{"bundle", &ratypes.Source{SourceType: ratypes.TrustAnchorTypeCertificateBundle, SourceData: &ratypes.SourceDataMemberX509CertificateData{Value: "PEM"}}, "CERTIFICATE_BUNDLE", "PEM", ""},
		{"no source", nil, nil, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			anchor, err := newMqlAwsRolesanywhereTrustAnchor(testRuntime(), "us-east-1", ratypes.TrustAnchorDetail{
				TrustAnchorArn: aws.String("arn:aws:rolesanywhere:us-east-1:123456789012:trust-anchor/1"), Source: tc.source, Enabled: aws.Bool(true),
			})
			require.NoError(t, err)
			if tc.sourceTyp == nil {
				assert.True(t, anchor.SourceType.IsNull())
			} else {
				assert.Equal(t, tc.sourceTyp, anchor.SourceType.Data)
			}
			if tc.bundle == nil {
				assert.True(t, anchor.CertificateBundle.IsNull())
			} else {
				assert.Equal(t, tc.bundle, anchor.CertificateBundle.Data)
			}
			assert.Equal(t, tc.authority, anchor.cacheCertificateAuthorityArn)
			if tc.authority == "" {
				assert.True(t, anchor.GetCertificateAuthority().IsNull())
			}
		})
	}
}

func TestRolesanywhereProfile(t *testing.T) {
	// Measured: a profile of 3600 seconds without a session policy, then with one statement, eu-west-3, 2026-12-29.
	// Synthetic: the ARNs and the action.
	profile, err := newMqlAwsRolesanywhereProfile(testRuntime(), "us-east-1", ratypes.ProfileDetail{
		ProfileArn: aws.String("arn:aws:rolesanywhere:us-east-1:123456789012:profile/1"), DurationSeconds: aws.Int32(3600), Enabled: aws.Bool(true),
		SessionPolicy: aws.String(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`),
	})
	require.NoError(t, err)
	assert.Equal(t, int64(3600), profile.SessionDurationSeconds.Data)
	assert.True(t, profile.AcceptsRoleSessionName.IsNull(), "an absent setting is null")
	statements := profile.GetSessionPolicyStatements()
	require.NoError(t, statements.Error)
	require.Len(t, statements.Data, 1)
	assert.Equal(t, []any{"s3:GetObject"}, statements.Data[0].(*mqlAwsIamPolicyStatement).Actions.Data)

	bare, err := newMqlAwsRolesanywhereProfile(testRuntime(), "us-east-1", ratypes.ProfileDetail{ProfileArn: aws.String("arn:aws:rolesanywhere:us-east-1:123456789012:profile/2")})
	require.NoError(t, err)
	assert.False(t, bare.SessionPolicy.IsNull())
	assert.Empty(t, bare.GetSessionPolicyStatements().Data)
	assert.Empty(t, bare.GetIamRoles().Data)
}
