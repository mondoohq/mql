// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"
	"github.com/stretchr/testify/assert"
)

// Synthetic: a tenant that overrides nothing; no target showed this.
func TestCloudfrontTenantCustomizationsOfNil(t *testing.T) {
	c := cloudfrontTenantCustomizationsOf(nil)
	assert.Empty(t, c.certificateArn)
	assert.Empty(t, c.webAclArn)
	assert.Nil(t, c.webAclAction)
	assert.Nil(t, c.geoRestriction)
	assert.NotNil(t, c.geoRestrictionLocations)
	assert.Empty(t, c.geoRestrictionLocations)
}

// Synthetic: a tenant overriding the certificate, disabling the web ACL, and
// applying its own geo restriction; no target showed this.
func TestCloudfrontTenantCustomizationsOfOverrides(t *testing.T) {
	c := cloudfrontTenantCustomizationsOf(&cftypes.Customizations{
		Certificate: &cftypes.Certificate{Arn: aws.String("arn:aws:acm:us-east-1:111122223333:certificate/abc")},
		WebAcl:      &cftypes.WebAclCustomization{Action: cftypes.CustomizationActionTypeDisable},
		GeoRestrictions: &cftypes.GeoRestrictionCustomization{
			RestrictionType: cftypes.GeoRestrictionTypeBlacklist,
			Locations:       []string{"KP", "IR"},
		},
	})
	assert.Equal(t, "arn:aws:acm:us-east-1:111122223333:certificate/abc", c.certificateArn)
	assert.Empty(t, c.webAclArn)
	if assert.NotNil(t, c.webAclAction) {
		assert.Equal(t, "disable", *c.webAclAction)
	}
	if assert.NotNil(t, c.geoRestriction) {
		assert.Equal(t, "blacklist", *c.geoRestriction)
	}
	assert.Equal(t, []string{"KP", "IR"}, c.geoRestrictionLocations)
}

// Synthetic: a web ACL customization without an action reads null, not "".
func TestCloudfrontTenantCustomizationsOfWebAclWithoutAction(t *testing.T) {
	c := cloudfrontTenantCustomizationsOf(&cftypes.Customizations{
		WebAcl: &cftypes.WebAclCustomization{Arn: aws.String("arn:aws:wafv2:us-east-1:111122223333:global/webacl/t/1")},
	})
	assert.Equal(t, "arn:aws:wafv2:us-east-1:111122223333:global/webacl/t/1", c.webAclArn)
	assert.Nil(t, c.webAclAction)
}
