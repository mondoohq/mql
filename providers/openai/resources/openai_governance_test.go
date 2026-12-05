// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/openai/openai-go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func decodeServiceTierSettings(t *testing.T, payload string) openai.ProjectServiceTierSettings {
	t.Helper()
	var s openai.ProjectServiceTierSettings
	require.NoError(t, json.Unmarshal([]byte(payload), &s))
	return s
}

func TestEnabledServiceTierValues(t *testing.T) {
	// Synthetic: the two shapes of enabled_tiers in the SDK's
	// ProjectServiceTierSettingsEnabledTiersUnion, decoded through the SDK
	// type; no project with service tier settings was available.
	listed := decodeServiceTierSettings(t, `{"object": "project.service_tier_settings", "default": "fast", "enabled_tiers": ["flex", "fast"]}`)
	assert.Equal(t, openai.ProjectServiceTierSettingsDefaultFast, listed.Default)
	tiers, ok, err := enabledServiceTierValues(listed.EnabledTiers.RawJSON())
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, []any{"flex", "fast"}, tiers)

	all := decodeServiceTierSettings(t, `{"default": "standard", "enabled_tiers": "all"}`)
	tiers, ok, err = enabledServiceTierValues(all.EnabledTiers.RawJSON())
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, []any{"all"}, tiers)

	// an empty list allows only standard and must stay distinct from absent
	standardOnly := decodeServiceTierSettings(t, `{"default": "standard", "enabled_tiers": []}`)
	tiers, ok, err = enabledServiceTierValues(standardOnly.EnabledTiers.RawJSON())
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, []any{}, tiers)
}

func TestEnabledServiceTierValuesAbsent(t *testing.T) {
	// Synthetic: a response without enabled_tiers reports null.
	absent := decodeServiceTierSettings(t, `{"default": "standard"}`)
	tiers, ok, err := enabledServiceTierValues(absent.EnabledTiers.RawJSON())
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Nil(t, tiers)

	_, ok, err = enabledServiceTierValues("null")
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestEnabledServiceTierValuesMalformed(t *testing.T) {
	// Synthetic: shapes the API does not document are errors, not guesses.
	_, _, err := enabledServiceTierValues(`[1, 2]`)
	assert.Error(t, err)
	_, _, err = enabledServiceTierValues(`{"tiers": []}`)
	assert.Error(t, err)
}

// Synthetic: a model policy naming one listed model, one model the account
// list does not contain, and one more listed model.
func TestModelsWithIds(t *testing.T) {
	gpt4o := newTestModel("gpt-4o")
	mini := newTestModel("gpt-4o-mini")
	o3 := newTestModel("o3")
	all := []any{gpt4o, mini, o3}

	assert.Equal(t, []any{gpt4o, o3}, modelsWithIds(all, []string{"o3", "retired-model", "gpt-4o"}))

	none := modelsWithIds(all, []string{"retired-model"})
	assert.NotNil(t, none, "a policy naming only unlisted models is an empty list, not null")
	assert.Empty(t, none)
}

// Synthetic: a server that refuses or has no spend limit; no live organization
// was checked.
func TestSpendLimitRefusalAndAbsence(t *testing.T) {
	t.Run("an unset spend limit (404) is null with or without structured errors", func(t *testing.T) {
		for _, on := range []bool{false, true} {
			setStructuredErrors(t, on)
			r := &mqlOpenai{MqlRuntime: newRefusingRuntime(t, http.StatusNotFound)}
			amount, err := r.spendLimitAmount()
			require.NoError(t, err)
			assert.Equal(t, int64(0), amount)
			assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.SpendLimitAmount.State)
		}
	})

	t.Run("without structured errors a 403 reads as null", func(t *testing.T) {
		setStructuredErrors(t, false)
		r := &mqlOpenai{MqlRuntime: newRefusingRuntime(t, http.StatusForbidden)}
		_, err := r.spendLimitAmount()
		require.NoError(t, err)
		assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.SpendLimitAmount.State)
	})

	t.Run("with structured errors a 403 is Forbidden", func(t *testing.T) {
		setStructuredErrors(t, true)
		r := &mqlOpenai{MqlRuntime: newRefusingRuntime(t, http.StatusForbidden)}
		_, err := r.spendLimitAmount()
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
	})
}
