// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// An image OCID names its region by full name for most regions and by short
// key for the oldest ones.
func TestOciRegionByNameOrKey(t *testing.T) {
	region := func(key, name string) *mqlOciRegion {
		return &mqlOciRegion{
			Id:   plugin.TValue[string]{Data: key, State: plugin.StateIsSet},
			Name: plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
		}
	}
	sjc := region("SJC", "us-sanjose-1")
	phx := region("PHX", "us-phoenix-1")
	regions := []any{sjc, phx}

	assert.Same(t, sjc, ociRegionByNameOrKey(regions, "us-sanjose-1"))
	assert.Same(t, phx, ociRegionByNameOrKey(regions, "phx"))
	assert.Nil(t, ociRegionByNameOrKey(regions, "eu-frankfurt-1"))
}
