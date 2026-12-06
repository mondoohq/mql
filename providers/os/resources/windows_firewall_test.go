// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/windows"
	"go.mondoo.com/mql/types"
)

func TestFirewallRuleConditionPresence(t *testing.T) {
	// An absent filter must reach MQL as null, not as an empty value. A
	// rule with no application filter reporting program "" would state as
	// fact that the rule is scoped to no program, and a check written as
	// program != "" would pass on a condition that was never read.
	assert.Equal(t, llx.NilData, stringData("", false))
	assert.Equal(t, llx.NilData, stringListData(nil, false))

	// A filter that is present but carries no value is a real, empty value.
	assert.Equal(t, llx.StringData(""), stringData("", true))
	assert.Equal(t, llx.ArrayData([]any{}, types.String), stringListData(nil, true))

	assert.Equal(t, llx.StringData("Any"), stringData("Any", true))
	assert.Equal(t,
		llx.ArrayData([]any{"5985", "49152-65535"}, types.String),
		stringListData([]string{"5985", "49152-65535"}, true),
	)
}

func TestFirewallFilterError(t *testing.T) {
	failed := map[string]windows.WindowsFirewallFilterError{
		windows.FirewallPortFilter:    {Filter: "Port", Denied: true, Message: "Acesso negado. "},
		windows.FirewallServiceFilter: {Filter: "Service", Denied: false, Message: "Invalid class"},
	}

	t.Run("v13 behavior keeps the conditions null", func(t *testing.T) {
		require.False(t, plugin.StructuredErrors())
		assert.NoError(t, firewallFilterError(failed, windows.FirewallPortFilter))
		assert.Equal(t, llx.NilData, orFilterError(stringListData(nil, false), types.Array(types.String), nil))
	})

	t.Run("structured errors", func(t *testing.T) {
		enableStructuredErrorsForTest(t)

		// A refused collection is Forbidden, whatever language the message is in.
		err := firewallFilterError(failed, windows.FirewallPortFilter)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
		assert.Contains(t, err.Error(), "Acesso negado.")

		// Any other failure is an error, but not a refusal.
		err = firewallFilterError(failed, windows.FirewallServiceFilter)
		require.Error(t, err)
		assert.False(t, errors.Is(err, llx.ErrForbidden))

		// A collection that was read reports its data.
		assert.NoError(t, firewallFilterError(failed, windows.FirewallApplicationFilter))
		assert.Equal(t, llx.StringData("System"), orFilterError(stringData("System", true), types.String, nil))

		data := orFilterError(stringListData(nil, false), types.Array(types.String), firewallFilterError(failed, windows.FirewallPortFilter))
		assert.Equal(t, types.Array(types.String), data.Type)
		assert.True(t, errors.Is(data.Error, llx.ErrForbidden))
	})
}
