// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestPortBypassesSecurityGroups(t *testing.T) {
	// Synthetic: each case is a state the port's portSecurityEnabled field can
	// be in, not a value read from a cloud.
	tests := []struct {
		name  string
		value *plugin.TValue[bool]
		want  bool
	}{
		{"port security disabled", &plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}, true},
		{"port security enabled", &plugin.TValue[bool]{Data: true, State: plugin.StateIsSet}, false},
		{"not reported (no port-security extension)", &plugin.TValue[bool]{State: plugin.StateIsSet | plugin.StateIsNull}, false},
		{"not resolved", &plugin.TValue[bool]{}, false},
		{"read failed", &plugin.TValue[bool]{State: plugin.StateIsSet, Error: errors.New("forbidden")}, false},
		{"nil", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, portBypassesSecurityGroups(tt.value))
		})
	}
}
