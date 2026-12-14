// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a workspace limit with a cap and an organization limit with
// none, shaped after the API reference.
func TestSpendLimitArgs(t *testing.T) {
	capped, err := spendLimitArgs(decodeAPI[anthropic.BetaSpendLimit](t, `{
		"id": "spl_01", "type": "spend_limit", "amount": "50000", "currency": "USD",
		"is_enabled": true, "period": "monthly",
		"scope": {"type": "workspace", "workspace_id": "wrkspc_01"},
		"created_at": "2026-10-01T00:00:00Z", "updated_at": "2026-10-02T00:00:00Z"
	}`))
	require.NoError(t, err)
	assert.Equal(t, int64(50000), capped["amount"].Value)
	assert.Equal(t, "workspace", capped["scopeType"].Value)
	assert.Nil(t, capped["seatTier"].Value)
	assert.Nil(t, capped["service"].Value)

	// No numeric cap is null, never a zero cap that would block all spend,
	// and an organization limit switched off keeps reading false.
	uncapped, err := spendLimitArgs(decodeAPI[anthropic.BetaSpendLimit](t, `{
		"id": "spl_02", "type": "spend_limit", "amount": null, "currency": "USD",
		"is_enabled": false, "period": "monthly", "scope": {"type": "organization"}
	}`))
	require.NoError(t, err)
	assert.Nil(t, uncapped["amount"].Value)
	assert.Equal(t, false, uncapped["enabled"].Value)

	_, err = spendLimitArgs(decodeAPI[anthropic.BetaSpendLimit](t, `{"id": "spl_03", "amount": "5.00"}`))
	assert.Error(t, err)
}

// Synthetic: a pending request and a resolved one, shaped after the API
// reference.
func TestSpendLimitIncreaseRequestArgs(t *testing.T) {
	pending, err := spendLimitIncreaseRequestArgs(decodeAPI[anthropic.BetaSpendLimitIncreaseRequest](t, `{
		"id": "slir_01", "type": "spend_limit_increase_request", "status": "pending", "period": "monthly",
		"actor": {"type": "user_actor", "user_id": "user_01", "email_address": "a@example.com"},
		"resolved_at": null, "resolved_by": null,
		"spend_summary": {"amount": "10000", "period_to_date_spend": "9876.5", "currency": "USD"},
		"created_at": "2026-11-01T00:00:00Z"
	}`))
	require.NoError(t, err)
	assert.Equal(t, "user_actor", pending["requesterType"].Value)
	assert.Nil(t, pending["resolverType"].Value)
	assert.Nil(t, pending["resolvedAt"].Value)
	assert.Equal(t, int64(10000), pending["limitAmount"].Value)
	assert.Equal(t, 9876.5, pending["periodToDateSpend"].Value)

	resolved, err := spendLimitIncreaseRequestArgs(decodeAPI[anthropic.BetaSpendLimitIncreaseRequest](t, `{
		"id": "slir_02", "status": "approved", "period": "monthly",
		"actor": {"type": "user_actor", "user_id": "user_01"},
		"resolved_at": "2026-11-02T00:00:00Z",
		"resolved_by": {"type": "user_actor", "user_id": "user_02"},
		"spend_summary": {"amount": null, "period_to_date_spend": "0", "currency": "USD"}
	}`))
	require.NoError(t, err)
	assert.Equal(t, "user_actor", resolved["resolverType"].Value)
	assert.NotNil(t, resolved["resolvedAt"].Value)
	// No limit applied when the request was made: null, not a zero limit.
	assert.Nil(t, resolved["limitAmount"].Value)
}
