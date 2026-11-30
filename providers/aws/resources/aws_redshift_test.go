// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	redshifttypes "github.com/aws/aws-sdk-go-v2/service/redshift/types"
	"github.com/stretchr/testify/assert"
)

func TestRedshiftClusterIdentityConfig(t *testing.T) {
	// Synthetic: a cluster overriding the account's federation mode and granting one system role.
	args := redshiftClusterIdentityConfig(&redshifttypes.IdentityConfiguration{
		IdentityFederation: &redshifttypes.IdentityFederationSetting{
			Mode:      redshifttypes.IdentityFederationValueFederatedWithGroups,
			Inherited: aws.Bool(false),
		},
		SystemRolesFederation: &redshifttypes.SystemRolesFederationSetting{
			Roles:     []string{"sys:dba"},
			Inherited: aws.Bool(true),
		},
	}).args()
	assert.Equal(t, "FEDERATED_WITH_GROUPS", args["identityFederationMode"].Value)
	assert.Equal(t, false, args["identityFederationInherited"].Value)
	assert.Equal(t, []any{"sys:dba"}, args["systemRolesFederationRoles"].Value)
	assert.Equal(t, true, args["systemRolesFederationInherited"].Value)

	// Synthetic: system roles federation present with no roles reads as an empty list, not null.
	empty := redshiftClusterIdentityConfig(&redshifttypes.IdentityConfiguration{
		SystemRolesFederation: &redshifttypes.SystemRolesFederationSetting{},
	}).args()
	assert.Equal(t, []any{}, empty["systemRolesFederationRoles"].Value)
	assert.Nil(t, empty["identityFederationMode"].Value)

	// Synthetic: a cluster without an identity configuration leaves every field null.
	none := redshiftClusterIdentityConfig(nil).args()
	for _, k := range []string{"identityFederationMode", "identityFederationInherited", "systemRolesFederationRoles", "systemRolesFederationInherited"} {
		assert.Nil(t, none[k].Value, k)
	}
}
