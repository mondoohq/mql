// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: from the documented GET /webhook_subscriptions example. Its
// filter names service P393ZNQ, which the documented service list does not
// hold.
func TestWebhookSubscriptions(t *testing.T) {
	r, _ := testRuntime(t, defaultRoutes(t))
	list := r.GetWebhookSubscriptions()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 1)
	w := list.Data[0].(*mqlPagerdutyWebhookSubscription)
	assert.Equal(t, "PY1OL64", w.Id.Data)
	assert.True(t, w.Active.Data)
	assert.Len(t, w.Events.Data, 11)
	assert.Contains(t, w.Events.Data, "incident.triggered")
	assert.Equal(t, "service_reference", w.FilterType.Data)
	assert.Equal(t, "http_delivery_method", w.DeliveryMethodType.Data)
	assert.Equal(t, "https", w.DeliveryUrlScheme.Data)
	assert.Equal(t, "example.com", w.DeliveryUrlHost.Data)
	assert.False(t, w.DeliveryTemporarilyDisabled.Data)
	assert.Equal(t, []any{"your-header-name"}, w.CustomHeaderNames.Data)

	svc := w.GetService()
	require.NoError(t, svc.Error)
	assert.Nil(t, svc.Data)
	team := w.GetTeam()
	require.NoError(t, team.Error)
	assert.Nil(t, team.Data)
}

// Synthetic: account- and team-scoped subscriptions, one delivering over
// plain HTTP; no account showed this.
func TestWebhookSubscriptionScopes(t *testing.T) {
	routes := defaultRoutes(t)
	routes["/webhook_subscriptions"] = []byte(`{"webhook_subscriptions":[
		{"id":"PWH0001","active":false,"events":[],"filter":{"type":"account_reference"},
		 "delivery_method":{"type":"http_delivery_method","url":"http://example.org/hook?k=SECRET","temporarily_disabled":true}},
		{"id":"PWH0002","active":true,"events":["incident.resolved"],"filter":{"type":"team_reference","id":"PQ9K7I8"},
		 "delivery_method":{"type":"http_delivery_method","url":"https://example.net/hook","custom_headers":[{"name":"Authorization","value":"Bearer SECRET"}]}},
		{"id":"PWH0003","events":[],"filter":{"type":"account_reference"}}
	],"more":false}`)
	r, _ := testRuntime(t, routes)
	list := r.GetWebhookSubscriptions()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 3)

	account := list.Data[0].(*mqlPagerdutyWebhookSubscription)
	assert.Equal(t, "account_reference", account.FilterType.Data)
	assert.Equal(t, "http", account.DeliveryUrlScheme.Data)
	assert.True(t, account.DeliveryTemporarilyDisabled.Data)
	assert.True(t, account.Description.IsNull())
	assert.Empty(t, account.CustomHeaderNames.Data)
	team := account.GetTeam()
	require.NoError(t, team.Error)
	assert.Nil(t, team.Data)

	scoped := list.Data[1].(*mqlPagerdutyWebhookSubscription)
	assert.Equal(t, []any{"Authorization"}, scoped.CustomHeaderNames.Data)
	team = scoped.GetTeam()
	require.NoError(t, team.Error)
	require.NotNil(t, team.Data)
	assert.Equal(t, "Engineering", team.Data.Name.Data)
	svc := scoped.GetService()
	require.NoError(t, svc.Error)
	assert.Nil(t, svc.Data)
	// delivery_method.temporarily_disabled is absent: null, not false.
	assert.True(t, scoped.DeliveryTemporarilyDisabled.IsNull())

	// active and delivery_method are absent: null, not false.
	bare := list.Data[2].(*mqlPagerdutyWebhookSubscription)
	assert.True(t, bare.Active.IsNull())
	assert.True(t, bare.DeliveryTemporarilyDisabled.IsNull())
	assert.True(t, bare.DeliveryMethodType.IsNull())
}
