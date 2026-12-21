// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/microsoftgraph/msgraph-sdk-go/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGuestOrExternalUserTypesList(t *testing.T) {
	// Synthetic: absent value; no target showed this.
	assert.Equal(t, []string{}, guestOrExternalUserTypesList(nil))

	// Synthetic: the comma-separated value from the Graph conditionalAccessUsers
	// documentation, decoded the way the SDK decodes it.
	parsed, err := models.ParseConditionalAccessGuestOrExternalUserTypes("internalGuest,b2bCollaborationGuest,otherExternalUser")
	require.NoError(t, err)
	assert.Equal(t,
		[]string{"internalGuest", "b2bCollaborationGuest", "otherExternalUser"},
		guestOrExternalUserTypesList(parsed.(*models.ConditionalAccessGuestOrExternalUserTypes)))

	// Synthetic: a single flag yields a one-element list.
	single := models.ConditionalAccessGuestOrExternalUserTypes(models.SERVICEPROVIDER_CONDITIONALACCESSGUESTOREXTERNALUSERTYPES)
	assert.Equal(t, []string{"serviceProvider"}, guestOrExternalUserTypesList(&single))

	// Synthetic: a zero value has no flags set and yields an empty list, not [""].
	zero := models.ConditionalAccessGuestOrExternalUserTypes(0)
	assert.Equal(t, []string{}, guestOrExternalUserTypesList(&zero))
}

func TestExternalTenantsFields(t *testing.T) {
	t.Run("absent", func(t *testing.T) {
		// Synthetic: the policy names no external tenants.
		kind, ids := externalTenantsFields(nil)
		assert.Nil(t, kind)
		assert.Equal(t, []string{}, ids)
	})

	t.Run("all tenants", func(t *testing.T) {
		// Synthetic: membershipKind all, as in the Graph documentation example.
		tenants := models.NewConditionalAccessAllExternalTenants()
		k := models.ALL_CONDITIONALACCESSEXTERNALTENANTSMEMBERSHIPKIND
		tenants.SetMembershipKind(&k)
		kind, ids := externalTenantsFields(tenants)
		require.NotNil(t, kind)
		assert.Equal(t, "all", *kind)
		assert.Equal(t, []string{}, ids)
	})

	t.Run("enumerated tenants", func(t *testing.T) {
		// Synthetic: an enumerated set with two tenant IDs and an empty entry.
		tenants := models.NewConditionalAccessEnumeratedExternalTenants()
		k := models.ENUMERATED_CONDITIONALACCESSEXTERNALTENANTSMEMBERSHIPKIND
		tenants.SetMembershipKind(&k)
		tenants.SetMembers([]string{
			"11111111-1111-1111-1111-111111111111",
			"",
			"22222222-2222-2222-2222-222222222222",
		})
		kind, ids := externalTenantsFields(tenants)
		require.NotNil(t, kind)
		assert.Equal(t, "enumerated", *kind)
		assert.Equal(t, []string{
			"11111111-1111-1111-1111-111111111111",
			"22222222-2222-2222-2222-222222222222",
		}, ids)
	})

	t.Run("membership kind absent", func(t *testing.T) {
		// Synthetic: an external tenants object without membershipKind reads as null.
		kind, ids := externalTenantsFields(models.NewConditionalAccessExternalTenants())
		assert.Nil(t, kind)
		assert.Equal(t, []string{}, ids)
	})
}

func TestDeviceFilterFields(t *testing.T) {
	t.Run("no devices condition", func(t *testing.T) {
		// Synthetic: the policy has no devices condition.
		_, _, ok := deviceFilterFields(nil)
		assert.False(t, ok)
	})

	t.Run("devices condition without a filter", func(t *testing.T) {
		// Synthetic: a devices object with no deviceFilter set.
		_, _, ok := deviceFilterFields(models.NewConditionalAccessDevices())
		assert.False(t, ok)
	})

	t.Run("exclude filter", func(t *testing.T) {
		// Synthetic: a filter excluding hybrid-joined devices.
		filter := models.NewConditionalAccessFilter()
		m := models.EXCLUDE_FILTERMODE
		filter.SetMode(&m)
		rule := `device.trustType -eq "ServerAD"`
		filter.SetRule(&rule)
		devices := models.NewConditionalAccessDevices()
		devices.SetDeviceFilter(filter)

		mode, gotRule, ok := deviceFilterFields(devices)
		require.True(t, ok)
		require.NotNil(t, mode)
		assert.Equal(t, "exclude", *mode)
		require.NotNil(t, gotRule)
		assert.Equal(t, rule, *gotRule)
	})

	t.Run("filter with mode and rule absent", func(t *testing.T) {
		// Synthetic: a filter object with no values reads as null fields, not "include".
		devices := models.NewConditionalAccessDevices()
		devices.SetDeviceFilter(models.NewConditionalAccessFilter())
		mode, rule, ok := deviceFilterFields(devices)
		require.True(t, ok)
		assert.Nil(t, mode)
		assert.Nil(t, rule)
	})
}
