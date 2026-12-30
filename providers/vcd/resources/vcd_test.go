// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func newTestRuntime() *plugin.Runtime {
	return plugin.NewRuntime(nil, nil, false, CreateResource, NewResource, GetData, SetData, nil)
}

func TestResourceID(t *testing.T) {
	// Synthetic: which of the values the API returned.
	assert.Equal(t, "vcd.vm/href", resourceID("vcd.vm", "web", "href", "id"))
	assert.Equal(t, "vcd.vm/id", resourceID("vcd.vm", "web", "", "id"))
	assert.Equal(t, "vcd.vm/web", resourceID("vcd.vm", "web", "", ""))
}
