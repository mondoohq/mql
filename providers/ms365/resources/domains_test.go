// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/microsoftgraph/msgraph-sdk-go/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
)

// The domains follow the documented JSON representation of the Microsoft Graph
// v1.0 domain resource.
func TestDomainPasswordPolicy(t *testing.T) {
	const domainHead = `{
		"id": "example.com",
		"authenticationType": "Managed",
		"availabilityStatus": null,
		"isAdminManaged": true,
		"isDefault": true,
		"isInitial": false,
		"isRoot": true,
		"isVerified": true,
		"supportedServices": ["Email", "OfficeCommunicationsOnline"]`

	days := func(n int64) *int64 { return &n }
	tests := []struct {
		name         string
		policy       string
		validity     *int64
		notification *int64
	}{
		{
			name:         "values set",
			policy:       `, "passwordValidityPeriodInDays": 90, "passwordNotificationWindowInDays": 14`,
			validity:     days(90),
			notification: days(14),
		},
		{
			name:         "passwords never expire",
			policy:       `, "passwordValidityPeriodInDays": 2147483647, "passwordNotificationWindowInDays": 30`,
			validity:     days(2147483647),
			notification: days(30),
		},
		{name: "values null", policy: `, "passwordValidityPeriodInDays": null, "passwordNotificationWindowInDays": null`},
		{name: "values left out"},
		{
			// Synthetic: a zero that Microsoft reports is a value; no tenant showed one.
			name:         "zero reported",
			policy:       `, "passwordValidityPeriodInDays": 0, "passwordNotificationWindowInDays": 0`,
			validity:     days(0),
			notification: days(0),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			domain := decodeGraph[models.Domainable](t, domainHead+tt.policy+"}", models.CreateDomainFromDiscriminatorValue)
			runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
			res, err := CreateResource(runtime, "microsoft.domain", domainArgs(domain))
			require.NoError(t, err)

			got := res.(*mqlMicrosoftDomain)
			assertDays(t, tt.validity, got.GetPasswordValidityPeriodInDays())
			assertDays(t, tt.notification, got.GetPasswordNotificationWindowInDays())
			assert.Equal(t, "example.com", got.Id.Data)
			assert.Equal(t, "Managed", got.AuthenticationType.Data)
			assert.True(t, got.IsVerified.Data)
			assert.Equal(t, []any{"Email", "OfficeCommunicationsOnline"}, got.SupportedServices.Data)
		})
	}
}

func assertDays(t *testing.T, want *int64, got *plugin.TValue[int64]) {
	t.Helper()
	require.NoError(t, got.Error)
	if want == nil {
		assert.True(t, got.IsNull(), "a value Microsoft leaves out must be null, not %d", got.Data)
		return
	}
	assert.False(t, got.IsNull())
	assert.Equal(t, *want, got.Data)
}
