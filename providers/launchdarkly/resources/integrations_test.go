// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestWebhooks(t *testing.T) {
	acc := testAccount(t, testRuntime(t))
	hooks := acc.GetWebhooks()
	require.NoError(t, hooks.Error)
	require.Len(t, hooks.Data, 2)

	signed := hooks.Data[0].(*mqlLaunchdarklyWebhook)
	assert.Equal(t, "hooks.example.com", signed.UrlHost.Data)
	assert.Equal(t, "https", signed.UrlScheme.Data)
	assert.True(t, signed.Active.Data)
	assert.True(t, signed.Signed.Data)
	assert.Equal(t, []any{}, signed.Statements.Data)

	plain := hooks.Data[1].(*mqlLaunchdarklyWebhook)
	assert.Equal(t, "http", plain.UrlScheme.Data)
	assert.False(t, plain.Active.Data)
	assert.False(t, plain.Signed.Data)
	assert.True(t, plain.Name.IsNull())
	require.Len(t, plain.Statements.Data, 1)
}

func TestWebhookSigned(t *testing.T) {
	empty, blank, set := "", "  ", "s3cr3t"
	assert.False(t, webhookSigned(nil))
	assert.False(t, webhookSigned(&empty))
	assert.False(t, webhookSigned(&blank))
	assert.True(t, webhookSigned(&set))
}

func TestRelayProxyConfigurations(t *testing.T) {
	acc := testAccount(t, testRuntime(t))
	configs := acc.GetRelayProxyConfigurations()
	require.NoError(t, configs.Error)
	require.Len(t, configs.Data, 1)
	cfg := configs.Data[0].(*mqlLaunchdarklyRelayProxyConfiguration)
	assert.Equal(t, "edge", cfg.Name.Data)
	require.Len(t, cfg.Policy.Data, 1)
	creator := cfg.GetCreatedBy()
	require.NoError(t, creator.Error)
	assert.Equal(t, "m-admin", creator.Data.Id.Data)
}
