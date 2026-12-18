// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/openai/openai-go/v4"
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

// jsonHandler answers every request at path with body, and fails the test on
// any other path.
func jsonHandler(t *testing.T, path, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, path, r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}

func TestFetchOnce(t *testing.T) {
	var f fetchOnce[string]
	calls := 0
	failing := func() (*string, error) { calls++; return nil, assert.AnError }
	_, err := f.get(failing)
	require.Error(t, err)
	_, err = f.get(failing)
	require.Error(t, err)
	assert.Equal(t, 2, calls, "a failed read is retried, not remembered")

	v := "ok"
	succeeding := func() (*string, error) { calls++; return &v, nil }
	got, err := f.get(succeeding)
	require.NoError(t, err)
	assert.Equal(t, "ok", *got)
	got, err = f.get(succeeding)
	require.NoError(t, err)
	assert.Equal(t, "ok", *got)
	assert.Equal(t, 3, calls, "a successful read is made once")
}

func TestOrganizationProfileFields(t *testing.T) {
	// Synthetic: shape of the OrganizationProfile object in the SDK; no live
	// organization was read.
	r := &mqlOpenai{MqlRuntime: newAdminRuntime(t, jsonHandler(t, "/v1/organization", `{
		"object": "organization",
		"id": "org-abc",
		"name": "example-co",
		"title": "Example Co",
		"description": "",
		"personal": false,
		"created_at": 1730419200
	}`))}

	name, err := r.organizationName()
	require.NoError(t, err)
	assert.Equal(t, "example-co", name)
	title, err := r.organizationTitle()
	require.NoError(t, err)
	assert.Equal(t, "Example Co", title)
	personal, err := r.personalOrganization()
	require.NoError(t, err)
	assert.False(t, personal)
	assert.NotEqual(t, plugin.StateIsSet|plugin.StateIsNull, r.PersonalOrganization.State, "a sent false is a value, not null")
	created, err := r.organizationCreatedAt()
	require.NoError(t, err)
	require.NotNil(t, created)
	assert.Equal(t, int64(1730419200), created.Unix())
}

func TestOrganizationProfileWithoutPersonal(t *testing.T) {
	// Synthetic: a profile that leaves out personal and created_at reads
	// them as null, not false and year 1.
	r := &mqlOpenai{MqlRuntime: newAdminRuntime(t, jsonHandler(t, "/v1/organization", `{"object": "organization", "id": "org-abc", "name": "example-co"}`))}
	_, err := r.personalOrganization()
	require.NoError(t, err)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.PersonalOrganization.State)
	created, err := r.organizationCreatedAt()
	require.NoError(t, err)
	assert.Nil(t, created)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.OrganizationCreatedAt.State)
}

func TestAPIKeyCreationAllowed(t *testing.T) {
	// Synthetic: shape of OrganizationAPIKeySettings in the SDK, with user
	// keys turned off and service account keys allowed.
	r := &mqlOpenai{MqlRuntime: newAdminRuntime(t, jsonHandler(t, "/v1/organization/api_key_settings", `{
		"object": "organization.api_key_settings",
		"creation": {
			"user_owned_project_keys": {"allowed": false},
			"service_account_keys": {"allowed": true}
		}
	}`))}
	userKeys, err := r.apiKeyCreationUserOwnedProjectKeysAllowed()
	require.NoError(t, err)
	assert.False(t, userKeys)
	assert.NotEqual(t, plugin.StateIsSet|plugin.StateIsNull, r.ApiKeyCreationUserOwnedProjectKeysAllowed.State)
	saKeys, err := r.apiKeyCreationServiceAccountKeysAllowed()
	require.NoError(t, err)
	assert.True(t, saKeys)
}

func TestAPIKeyCreationAllowedWithoutGovernance(t *testing.T) {
	// Synthetic: creation is null when governance is unavailable, which has
	// to read as null and not as "creation refused".
	r := &mqlOpenai{MqlRuntime: newAdminRuntime(t, jsonHandler(t, "/v1/organization/api_key_settings",
		`{"object": "organization.api_key_settings", "creation": null}`))}
	allowed, err := r.apiKeyCreationUserOwnedProjectKeysAllowed()
	require.NoError(t, err)
	assert.False(t, allowed)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.ApiKeyCreationUserOwnedProjectKeysAllowed.State)
	_, err = r.apiKeyCreationServiceAccountKeysAllowed()
	require.NoError(t, err)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.ApiKeyCreationServiceAccountKeysAllowed.State)
}

func TestOrganizationEnabledServiceTiers(t *testing.T) {
	// Synthetic: the two shapes of enabled_tiers in the SDK's
	// OrganizationServiceTierSettingsEnabledTiersUnion.
	all := &mqlOpenai{MqlRuntime: newAdminRuntime(t, jsonHandler(t, "/v1/organization/service_tier_settings",
		`{"object": "organization.service_tier_settings", "enabled_tiers": "all"}`))}
	tiers, err := all.enabledServiceTiers()
	require.NoError(t, err)
	assert.Equal(t, []any{"all"}, tiers)

	listed := &mqlOpenai{MqlRuntime: newAdminRuntime(t, jsonHandler(t, "/v1/organization/service_tier_settings",
		`{"object": "organization.service_tier_settings", "enabled_tiers": []}`))}
	tiers, err = listed.enabledServiceTiers()
	require.NoError(t, err)
	assert.Equal(t, []any{}, tiers, "an empty list allows only standard and is not null")
}

func TestTextWatermarking(t *testing.T) {
	// Synthetic: shape of OrganizationTextWatermarking in the SDK. No model
	// list is read when the selection is empty.
	r := &mqlOpenai{MqlRuntime: newAdminRuntime(t, jsonHandler(t, "/v1/organization/text_watermarking",
		`{"object": "organization.text_watermarking", "enabled_model_ids": ["gpt-5", "gpt-5-mini"]}`))}
	ids, err := r.textWatermarkingModelIds()
	require.NoError(t, err)
	assert.Equal(t, []any{"gpt-5", "gpt-5-mini"}, ids)

	off := &mqlOpenai{MqlRuntime: newAdminRuntime(t, jsonHandler(t, "/v1/organization/text_watermarking",
		`{"object": "organization.text_watermarking", "enabled_model_ids": []}`))}
	models, err := off.textWatermarkingModels()
	require.NoError(t, err)
	assert.Equal(t, []any{}, models)
}

func TestProjectTextWatermarkingSource(t *testing.T) {
	// Synthetic: shape of ProjectTextWatermarking in the SDK.
	p := &mqlOpenaiProject{MqlRuntime: newAdminRuntime(t, jsonHandler(t, "/v1/organization/projects/proj_abc/text_watermarking",
		`{"object": "project.text_watermarking", "enabled_model_ids": ["gpt-5"], "source": "project_override"}`))}
	p.Id = plugin.TValue[string]{Data: "proj_abc", State: plugin.StateIsSet}
	source, err := p.textWatermarkingSource()
	require.NoError(t, err)
	assert.Equal(t, "project_override", source)
	ids, err := p.textWatermarkingModelIds()
	require.NoError(t, err)
	assert.Equal(t, []any{"gpt-5"}, ids)
}

func TestTextWatermarkingUnavailableIsNotApplicable(t *testing.T) {
	// Synthetic: the refusal the SDK documents for an organization that is
	// not enabled for text watermarking, next to a plain permission refusal.
	unavailable := &mqlOpenai{MqlRuntime: newAdminRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":{"message":"not enabled","type":"invalid_request_error","code":"text_watermarking_unavailable"}}`))
	})}
	_, err := unavailable.textWatermarkingModelIds()
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrNotApplicable))
	assert.False(t, errors.Is(err, llx.ErrForbidden))

	forbidden := &mqlOpenai{MqlRuntime: newRefusingRuntime(t, http.StatusForbidden)}
	_, err = forbidden.textWatermarkingModelIds()
	require.Error(t, err)
	assert.True(t, errors.Is(err, llx.ErrForbidden))
}

// No organization with an API key expiry policy was available, so the
// fixtures below are Synthetic: built from the JSON tags of openai-go v4.14.0
// (adminorganizationapikeyexpirypolicy.go,
// adminorganizationprojectapikeyexpirypolicy.go).

func TestOrgAPIKeyMaxExpiry(t *testing.T) {
	// Synthetic: a 90 day limit, and a null limit for an organization that
	// does not require expiration, which must not read as 0.
	set := decodeJSON[openai.OrganizationAPIKeyExpiryPolicy](t,
		`{"object": "organization.api_key_expiry_policy", "max_expiry_seconds": 7776000}`)
	limit := orgAPIKeyMaxExpiry(&set)
	require.NotNil(t, limit)
	assert.Equal(t, int64(7776000), *limit)

	unset := decodeJSON[openai.OrganizationAPIKeyExpiryPolicy](t,
		`{"object": "organization.api_key_expiry_policy", "max_expiry_seconds": null}`)
	assert.Nil(t, orgAPIKeyMaxExpiry(&unset))
	assert.Nil(t, orgAPIKeyMaxExpiry(nil))
}

func TestOrganizationAPIKeyMaxExpirySecondsNull(t *testing.T) {
	// Synthetic: the null limit reaches MQL as null.
	r := &mqlOpenai{MqlRuntime: newAdminRuntime(t, jsonHandler(t, "/v1/organization/api_key_expiry_policy",
		`{"object": "organization.api_key_expiry_policy", "max_expiry_seconds": null}`))}
	_, err := r.apiKeyMaxExpirySeconds()
	require.NoError(t, err)
	assert.Equal(t, plugin.StateIsSet|plugin.StateIsNull, r.ApiKeyMaxExpirySeconds.State)
}

func TestReadProjectAPIKeyExpiry(t *testing.T) {
	// Synthetic: the project saves 30 days, the organization 7, so the
	// organization sets the effective limit.
	stricterOrg := decodeJSON[openai.ProjectAPIKeyExpiryPolicy](t, `{
		"object": "project.api_key_expiry_policy",
		"max_expiry_seconds": 2592000,
		"effective_max_expiry_seconds": {"source": "organization", "value": 604800}
	}`)
	e := readProjectAPIKeyExpiry(&stricterOrg)
	require.NotNil(t, e.maxSeconds)
	assert.Equal(t, int64(2592000), *e.maxSeconds)
	require.NotNil(t, e.effectiveSeconds)
	assert.Equal(t, int64(604800), *e.effectiveSeconds)
	require.NotNil(t, e.effectiveSource)
	assert.Equal(t, "organization", *e.effectiveSource)

	// Synthetic: no limit anywhere, so keys need not expire.
	optional := decodeJSON[openai.ProjectAPIKeyExpiryPolicy](t, `{
		"object": "project.api_key_expiry_policy",
		"max_expiry_seconds": null,
		"effective_max_expiry_seconds": null
	}`)
	e = readProjectAPIKeyExpiry(&optional)
	assert.Nil(t, e.maxSeconds)
	assert.Nil(t, e.effectiveSeconds)
	assert.Nil(t, e.effectiveSource)

	// Synthetic: the organization sets the only limit.
	orgOnly := decodeJSON[openai.ProjectAPIKeyExpiryPolicy](t, `{
		"object": "project.api_key_expiry_policy",
		"max_expiry_seconds": null,
		"effective_max_expiry_seconds": {"source": "organization", "value": 604800}
	}`)
	e = readProjectAPIKeyExpiry(&orgOnly)
	assert.Nil(t, e.maxSeconds)
	require.NotNil(t, e.effectiveSeconds)
	assert.Equal(t, int64(604800), *e.effectiveSeconds)

	assert.Equal(t, projectAPIKeyExpiry{}, readProjectAPIKeyExpiry(nil))
}
