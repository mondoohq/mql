// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package admin

import (
	"testing"

	"github.com/ctreminiom/go-atlassian/v2/pkg/infra/models"
	"github.com/stretchr/testify/assert"
)

func TestPlatformID(t *testing.T) {
	// Synthetic: two organizations.
	one := &AdminConnection{organization: &models.OrganizationModelScheme{ID: "org-1"}}
	two := &AdminConnection{organization: &models.OrganizationModelScheme{ID: "org-2"}}
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/atlassian/admin/org-1", one.PlatformID())
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/atlassian/admin/org-2", two.PlatformID())
}
