// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAccountPlatformComesFromCatalog(t *testing.T) {
	pf := NewAccountPlatform("xx1111-ovh")
	assert.Equal(t, "ovhcloud-account", pf.Name)
	assert.Equal(t, []string{"ovhcloud"}, pf.Family)
	assert.Equal(t, "api", pf.Kind)
	assert.Equal(t, "ovhcloud", pf.Runtime)
	assert.Equal(t, []string{"saas", "ovhcloud", "account", "xx1111-ovh"}, pf.TechnologyUrlSegments)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/ovhcloud/account/xx1111-ovh", NewAccountIdentifier("xx1111-ovh"))
}
