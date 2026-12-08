// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	lakeformation_types "github.com/aws/aws-sdk-go-v2/service/lakeformation/types"
	"github.com/stretchr/testify/assert"
)

func TestLakeformationIdpSettingsArgs(t *testing.T) {
	// Synthetic: no identity provider settings configured; no target showed this.
	scope, useIam := lakeformationIdpSettingsArgs(nil)
	assert.Nil(t, scope.Value)
	assert.Nil(t, useIam.Value)

	// Synthetic: settings that trust an organization and exclude IAM role grants.
	scope, useIam = lakeformationIdpSettingsArgs(&lakeformation_types.IdpSettings{
		Scope: []lakeformation_types.DataLakePrincipal{
			{DataLakePrincipalIdentifier: aws.String("111122223333")},
			{DataLakePrincipalIdentifier: aws.String("arn:aws:organizations::111122223333:organization/o-exampleorgid")},
		},
		UseIAMRoleGrants: aws.Bool(false),
	})
	assert.Equal(t, []any{"111122223333", "arn:aws:organizations::111122223333:organization/o-exampleorgid"}, scope.Value)
	assert.Equal(t, false, useIam.Value)

	// Synthetic: settings present with an empty scope trust only this account's roles.
	scope, useIam = lakeformationIdpSettingsArgs(&lakeformation_types.IdpSettings{})
	assert.Equal(t, []any{}, scope.Value)
	assert.Nil(t, useIam.Value)
}
