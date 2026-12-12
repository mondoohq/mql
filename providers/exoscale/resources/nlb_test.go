// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	v3 "github.com/exoscale/egoscale/v3"
	"github.com/stretchr/testify/assert"
)

// Synthetic: a service with and without a label selector.
func TestLabelSelectorData(t *testing.T) {
	assert.Equal(t, map[string]any{"role": "web"},
		labelSelectorData(&v3.LoadBalancerServiceLabelSelector{Labels: v3.Labels{"role": "web"}}).Value)
	// No selector selects nothing: an empty map, not null.
	assert.Equal(t, map[string]any{}, labelSelectorData(nil).Value)
}
