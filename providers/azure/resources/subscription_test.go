// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestSubscriptionFillRecord(t *testing.T) {
	const subID = "00000000-0000-0000-0000-000000000001"
	record := func(name string) map[string]*llx.RawData {
		return map[string]*llx.RawData{
			"id":             llx.StringData("/subscriptions/" + subID),
			"subscriptionId": llx.StringData(subID),
			"name":           llx.StringData(name),
			"tenantId":       llx.StringData("tenant"),
			"state":          llx.StringData("Enabled"),
		}
	}

	// A reference caches the subscription under its ID alone, and creating it
	// again with the full record returns that copy.
	runtime := cacheIDTestRuntime()
	_, err := CreateResource(runtime, "azure.subscription", map[string]*llx.RawData{
		"__id":           llx.StringData("/subscriptions/" + subID),
		"subscriptionId": llx.StringData(subID),
	})
	require.NoError(t, err)
	res, err := CreateResource(runtime, "azure.subscription", record("acme-platform"))
	require.NoError(t, err)
	sub := res.(*mqlAzureSubscription)
	require.False(t, sub.Name.IsSet())

	require.NoError(t, sub.fillRecord(record("acme-platform")))
	assert.Equal(t, "/subscriptions/"+subID, sub.Id.Data)
	assert.Equal(t, "acme-platform", sub.Name.Data)
	assert.Equal(t, "tenant", sub.TenantId.Data)
	assert.Equal(t, "Enabled", sub.State.Data)
	assert.Equal(t, subID, sub.SubscriptionId.Data)

	// Readers do not take the lock, so a complete record is left alone.
	require.NoError(t, sub.fillRecord(record("other")))
	assert.Equal(t, "acme-platform", sub.Name.Data)
}
