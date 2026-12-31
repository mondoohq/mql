// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The API records are decoded by struct tag alone: a mistyped tag compiles
// and yields a zero value. These tests pin each tag against a real response.
//
// Measured: certcentral.digicert.eu, Services API v2, 2026-12-24, a retail
// account with one user, one API key and one organization. The bodies are
// the instance's answers with names, contact data and identifiers replaced.

func TestAccountRecord(t *testing.T) {
	const payload = `{"id": 1000001, "primary_organization_id": 2000001, "primary_organization_name": "Example", "primary_organization_country": "de", "make_renewal_calls": true, "express_install_enabled": false, "display_rep": true, "rep_photo_id": 0, "balance_negative_limit": 0, "root_container_id": 3000001, "cert_transparency": "embed", "cert_central_type": "retail", "billing_account_id": 1000001, "billing_account_name": "Example", "language_id": 1, "migrated": false, "has_auth_key": false, "client_mgr_photo_id": 0, "ent_support_plan": "1", "default_country": "de"}`
	var rec accountRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &rec))
	assert.Equal(t, int64(1000001), rec.ID)
	assert.Equal(t, int64(2000001), rec.PrimaryOrganizationID)
	assert.True(t, rec.MakeRenewalCalls)
	assert.False(t, rec.ExpressInstallEnabled)
	assert.Equal(t, "embed", rec.CertTransparency)
	assert.Equal(t, "retail", rec.CertCentralType)
}

func TestUserRecord(t *testing.T) {
	const payload = `{"id": 4000001, "username": "jane@example.com", "account_id": 1000001, "first_name": "Jane", "last_name": "Doe", "email": "jane@example.com", "telephone": "000", "status": "active", "last_login_date": "2026-12-24T13:55:12+00:00", "container": {"id": 3000001, "public_id": "x", "name": "Example", "parent_id": 0, "template_id": 5, "ekey": "x", "has_logo": false, "is_active": true}, "access_roles": [{"id": 1, "name": "Administrator"}], "type": "standard", "has_container_assignments": false}`
	var rec userRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &rec))
	assert.Equal(t, int64(4000001), rec.ID)
	assert.Equal(t, "jane@example.com", rec.Username)
	assert.Equal(t, "Jane", rec.FirstName)
	assert.Equal(t, "Doe", rec.LastName)
	assert.Equal(t, "jane@example.com", rec.Email)
	assert.Equal(t, "active", rec.Status)
	assert.Equal(t, "standard", rec.Type)
	assert.Equal(t, []string{"Administrator"}, rec.roleNames())
	require.NotNil(t, rec.LastLoginDate.Time())
	assert.True(t, rec.LastLoginDate.Time().Equal(time.Date(2026, 12, 24, 13, 55, 12, 0, time.UTC)))
}

func TestUserRecordWithoutLoginOrRoles(t *testing.T) {
	// Synthetic: a user who never signed in and has no role; no target
	// showed this.
	var rec userRecord
	require.NoError(t, json.Unmarshal([]byte(`{"id": 5, "last_login_date": ""}`), &rec))
	assert.Nil(t, rec.LastLoginDate.Time())
	assert.Empty(t, rec.roleNames())
	assert.NotNil(t, rec.roleNames())
}

func TestAPIKeyRecord(t *testing.T) {
	const payload = `{"id": 14140, "user": {"id": 4000001, "first_name": "Jane", "last_name": "Doe"}, "status": "active", "create_date": "2026-12-24T13:57:36+00:00", "last_used_date": "2026-12-24T14:12:29+00:00", "name": "testint", "is_legacy": false, "restricted_to_role_id": 0}`
	var rec apiKeyRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &rec))
	assert.Equal(t, int64(14140), rec.ID)
	assert.Equal(t, "testint", rec.Name)
	assert.Equal(t, int64(4000001), rec.User.ID)
	assert.Equal(t, "active", rec.Status)
	assert.False(t, rec.IsLegacy)
	assert.Equal(t, int64(0), rec.RestrictedToRoleID)
	require.NotNil(t, rec.CreateDate.Time())
	assert.True(t, rec.CreateDate.Time().Equal(time.Date(2026, 12, 24, 13, 57, 36, 0, time.UTC)))
	require.NotNil(t, rec.LastUsedDate.Time())
	assert.True(t, rec.LastUsedDate.Time().Equal(time.Date(2026, 12, 24, 14, 12, 29, 0, time.UTC)))
}

func TestAPIKeyRecordRestrictedAndUnused(t *testing.T) {
	// Synthetic: a legacy key restricted to a role and never used; no target
	// showed this.
	var rec apiKeyRecord
	require.NoError(t, json.Unmarshal([]byte(`{"id": 2, "is_legacy": true, "restricted_to_role_id": 102, "last_used_date": null}`), &rec))
	assert.True(t, rec.IsLegacy)
	assert.Equal(t, int64(102), rec.RestrictedToRoleID)
	assert.Nil(t, rec.LastUsedDate.Time())
}

func TestOrganizationRecord(t *testing.T) {
	const payload = `{"id": 2000001, "status": "active", "name": "Example GmbH", "display_name": "Example", "is_active": true, "is_hidden": false, "address": "1 Example Street", "city": "Berlin", "state": "Berlin", "zip": "10000", "country": "DE", "telephone": "000", "container": {"id": 3000001, "parent_id": 0, "name": "Example", "is_active": true}}`
	var rec organizationRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &rec))
	assert.Equal(t, int64(2000001), rec.ID)
	assert.Equal(t, "active", rec.Status)
	assert.Equal(t, "Example GmbH", rec.Name)
	assert.Equal(t, "Example", rec.DisplayName)
	assert.True(t, rec.IsActive)
	assert.Equal(t, "1 Example Street", rec.Address)
	assert.Equal(t, "Berlin", rec.City)
	assert.Equal(t, "Berlin", rec.State)
	assert.Equal(t, "10000", rec.Zip)
	assert.Equal(t, "DE", rec.Country)
}

func TestTimestamp(t *testing.T) {
	decode := func(in string) *time.Time {
		var ts timestamp
		require.NoError(t, json.Unmarshal([]byte(in), &ts), in)
		return ts.Time()
	}

	// Measured: the form of every date and time the instance returned.
	got := decode(`"2026-12-24T13:57:36+00:00"`)
	require.NotNil(t, got)
	assert.True(t, got.Equal(time.Date(2026, 12, 24, 13, 57, 36, 0, time.UTC)))

	// Documented: validity dates are plain days (DigiCert Services API,
	// order info, 2026-12-24). Not measured.
	got = decode(`"2023-03-15"`)
	require.NotNil(t, got)
	assert.True(t, got.Equal(time.Date(2023, 3, 15, 0, 0, 0, 0, time.UTC)))

	// Synthetic: absent and unreadable values are no time, never year 1.
	for _, in := range []string{`null`, `""`, `"0000-00-00"`, `"soon"`, `0`, `{}`} {
		assert.Nil(t, decode(in), in)
	}
}
