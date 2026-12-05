// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func decodeProfileControls(t *testing.T, payload string) googleControls {
	t.Helper()
	var d anthropic.BetaGoogleManagedDataControls
	require.NoError(t, json.Unmarshal([]byte(payload), &d))
	return userProfileGoogleControls(d)
}

func decodeProjectControls(t *testing.T, payload string) googleControls {
	t.Helper()
	var d anthropic.BetaGoogleManagedProjectDataControls
	require.NoError(t, json.Unmarshal([]byte(payload), &d))
	return projectGoogleControls(d)
}

// Synthetic: payload shaped after the SDK's BetaGoogleManagedDataControls
// type; no live organization on the Google-managed deployment was available.
// It covers both controls turned on, an active and a pending region, a region
// that reports a status with nothing configured, and retired entries.
const profileControlsEnabled = `{
	"type": "google_managed_data_controls",
	"user_profile_id": "uprof_0001",
	"bucket_label_value": "label-0001",
	"updated_at": "2026-11-20T10:00:00Z",
	"cmek": {
		"type": "enabled",
		"external_key_ids": {"us": "ekey_us_new", "eu": "ekey_eu"},
		"status": {
			"us": {"type": "pending", "effective_external_key_id": "ekey_us_old", "error": null},
			"eu": {"type": "active", "effective_external_key_id": "ekey_eu", "error": null,
				"last_checked_at": "2026-11-21T08:00:00Z", "validated_at": "2026-11-01T00:00:00Z"},
			"sg": {"type": "not_configured", "effective_external_key_id": null}
		},
		"retired_keys": [{"region": "us", "external_key_id": "ekey_us_older", "expires_at": "2026-12-31T00:00:00Z"}]
	},
	"storage": {
		"type": "enabled",
		"buckets": {
			"us": {"bucket_name": "claude-us", "project_number": "111", "project_id": "proj-us",
				"location": "US", "kms_key_name": "projects/proj-us/locations/us/keyRings/r/cryptoKeys/k"}
		},
		"status": {
			"us": {"type": "failed", "effective_bucket": null, "failed_checks": [
				{"check": "label_mismatch", "message": "label missing", "role": null},
				{"check": "grant_mismatch", "message": "grant missing", "role": "ingest"}
			]}
		},
		"retired_buckets": [{"region": "eu", "bucket_name": "old-eu", "project_number": "222", "expires_at": "2027-01-15T00:00:00Z"}]
	}
}`

func TestUserProfileGoogleControlsDecodesProfileFields(t *testing.T) {
	c := decodeProfileControls(t, profileControlsEnabled)

	assert.Equal(t, "uprof_0001", c.UserProfileID)
	assert.Empty(t, c.ProjectNumber)
	assert.Equal(t, "label-0001", c.BucketLabelValue)
	assert.Equal(t, time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC), c.UpdatedAt)
	require.NotNil(t, c.CMEKEnabled)
	assert.True(t, *c.CMEKEnabled)
	require.NotNil(t, c.StorageEnabled)
	assert.True(t, *c.StorageEnabled)
}

func TestUserProfileGoogleControlsDecodesCMEKRegions(t *testing.T) {
	c := decodeProfileControls(t, profileControlsEnabled)

	regions := []string{}
	for _, r := range c.CMEKRegions {
		regions = append(regions, r.Region)
	}
	assert.Equal(t, []string{"eu", "sg", "us"}, regions)

	eu, sg, us := c.CMEKRegions[0], c.CMEKRegions[1], c.CMEKRegions[2]

	assert.Equal(t, "active", eu.Status)
	assert.Equal(t, "ekey_eu", eu.ExternalKeyID)
	assert.Equal(t, "ekey_eu", eu.EffectiveExternalKey)
	assert.Equal(t, time.Date(2026, 11, 21, 8, 0, 0, 0, time.UTC), eu.LastCheckedAt)
	assert.Equal(t, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC), eu.ValidatedAt)

	// A pending replacement keeps applying the previous key, so the configured
	// and the effective key differ.
	assert.Equal(t, "pending", us.Status)
	assert.Equal(t, "ekey_us_new", us.ExternalKeyID)
	assert.Equal(t, "ekey_us_old", us.EffectiveExternalKey)
	assert.True(t, us.ValidatedAt.IsZero())

	// Status with nothing configured: every value stays absent.
	assert.Equal(t, "not_configured", sg.Status)
	assert.Empty(t, sg.ExternalKeyID)
	assert.Empty(t, sg.EffectiveExternalKey)
	assert.Empty(t, sg.Error)
	assert.True(t, sg.LastCheckedAt.IsZero())

	require.Len(t, c.RetiredKeys, 1)
	assert.Equal(t, googleRetiredKey{
		Region: "us", ExternalKeyID: "ekey_us_older", ExpiresAt: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC),
	}, c.RetiredKeys[0])
}

func TestUserProfileGoogleControlsDecodesStorageRegions(t *testing.T) {
	c := decodeProfileControls(t, profileControlsEnabled)

	require.Len(t, c.StorageRegions, 1)
	us := c.StorageRegions[0]
	assert.Equal(t, "us", us.Region)
	assert.Equal(t, "failed", us.Status)
	assert.Equal(t, "claude-us", us.BucketName)
	assert.Equal(t, "111", us.BucketProjectNumber)
	assert.Equal(t, "proj-us", us.BucketProjectID)
	assert.Equal(t, "US", us.BucketLocation)
	assert.Equal(t, "projects/proj-us/locations/us/keyRings/r/cryptoKeys/k", us.BucketKMSKeyName)
	assert.Empty(t, us.EffectiveBucketName)
	assert.Empty(t, us.EffectiveBucketProjectNumber)
	assert.Equal(t, []googleFailedCheck{
		{Check: "label_mismatch", Message: "label missing"},
		{Check: "grant_mismatch", Message: "grant missing", Role: "ingest"},
	}, us.FailedChecks)

	require.Len(t, c.RetiredBuckets, 1)
	assert.Equal(t, googleRetiredBucket{
		Region: "eu", BucketName: "old-eu", ProjectNumber: "222", ExpiresAt: time.Date(2027, 1, 15, 0, 0, 0, 0, time.UTC),
	}, c.RetiredBuckets[0])
}

// Synthetic: payload shaped after the SDK's
// BetaGoogleManagedProjectDataControls type; no live project was available.
// Both controls are turned off, which leaves only their retired entries.
const projectControlsDisabled = `{
	"type": "google_managed_project_data_controls",
	"project_number": "987654321",
	"updated_at": "2026-11-02T00:00:00Z",
	"cmek": {
		"type": "disabled",
		"retired_keys": [{"region": "global", "external_key_id": "ekey_g", "expires_at": "2026-12-01T00:00:00Z"}]
	},
	"storage": {"type": "disabled", "retired_buckets": []}
}`

func TestProjectGoogleControlsDisabledHasNoRegions(t *testing.T) {
	c := decodeProjectControls(t, projectControlsDisabled)

	assert.Equal(t, "987654321", c.ProjectNumber)
	assert.Empty(t, c.UserProfileID)
	assert.Empty(t, c.BucketLabelValue)
	require.NotNil(t, c.CMEKEnabled)
	assert.False(t, *c.CMEKEnabled)
	require.NotNil(t, c.StorageEnabled)
	assert.False(t, *c.StorageEnabled)
	assert.Empty(t, c.CMEKRegions)
	assert.Empty(t, c.StorageRegions)
	assert.Empty(t, c.RetiredBuckets)
	require.Len(t, c.RetiredKeys, 1)
	assert.Equal(t, "ekey_g", c.RetiredKeys[0].ExternalKeyID)
}

// Synthetic: an enabled project control, to prove the project decoder reads
// the same per-region values as the profile decoder.
func TestProjectGoogleControlsDecodesEnabledRegions(t *testing.T) {
	c := decodeProjectControls(t, `{
		"type": "google_managed_project_data_controls",
		"project_number": "987654321",
		"updated_at": "2026-11-02T00:00:00Z",
		"cmek": {"type": "enabled", "external_key_ids": {"eu": "ekey_eu"}, "retired_keys": [],
			"status": {"eu": {"type": "suspended", "effective_external_key_id": "ekey_eu"}}},
		"storage": {"type": "enabled", "retired_buckets": [],
			"buckets": {"eu": {"bucket_name": "b-eu", "project_number": "333", "project_id": null, "location": null, "kms_key_name": null}},
			"status": {"eu": {"type": "active", "effective_bucket": {"bucket_name": "b-eu", "project_number": "333"},
				"failed_checks": [], "validated_at": "2026-11-03T00:00:00Z"}}}
	}`)

	require.Len(t, c.CMEKRegions, 1)
	assert.Equal(t, googleCMEKRegion{
		Region: "eu", Status: "suspended", ExternalKeyID: "ekey_eu", EffectiveExternalKey: "ekey_eu",
	}, c.CMEKRegions[0])

	require.Len(t, c.StorageRegions, 1)
	s := c.StorageRegions[0]
	assert.Equal(t, "active", s.Status)
	assert.Equal(t, "b-eu", s.BucketName)
	assert.Empty(t, s.BucketProjectID)
	assert.Empty(t, s.BucketLocation)
	assert.Equal(t, "b-eu", s.EffectiveBucketName)
	assert.Equal(t, "333", s.EffectiveBucketProjectNumber)
	assert.Empty(t, s.FailedChecks)
	assert.Equal(t, time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC), s.ValidatedAt)
}

func TestControlEnabled(t *testing.T) {
	require.NotNil(t, controlEnabled("enabled"))
	assert.True(t, *controlEnabled("enabled"))
	require.NotNil(t, controlEnabled("disabled"))
	assert.False(t, *controlEnabled("disabled"))
	// Synthetic: a type this version does not know reads as null, not false.
	assert.Nil(t, controlEnabled("paused"))
	assert.Nil(t, controlEnabled(""))
}

func TestGoogleControlsIDKeepsProfileAndProjectApart(t *testing.T) {
	assert.Equal(t, "uprof_1/googleDataControls", googleControlsID(googleControls{UserProfileID: "uprof_1"}))
	assert.Equal(t, "google/project/123/dataControls", googleControlsID(googleControls{ProjectNumber: "123"}))
}

func TestClassifyGoogleControlsError(t *testing.T) {
	cases := []struct {
		name   string
		status int
		code   string
		on404  notFoundMeaning
		want   llx.ErrorKind
	}{
		{"feature not offered", http.StatusBadRequest, "organization_not_eligible", parentMissing, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
		{"beta not enrolled", http.StatusBadRequest, "organization_not_enrolled_in_beta", parentMissing, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
		{"project not verified", http.StatusBadRequest, "gcp_project_not_verified", parentMissing, llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		{"other bad request stays unclassified", http.StatusBadRequest, "region_not_supported", parentMissing, llx.ErrorKind_ERROR_KIND_UNSPECIFIED},
		{"unknown project", http.StatusNotFound, "", parentMissing, llx.ErrorKind_ERROR_KIND_NOT_FOUND},
		{"endpoint not offered", http.StatusNotFound, "", endpointUnavailable, llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE},
		{"forbidden", http.StatusForbidden, "", parentMissing, llx.ErrorKind_ERROR_KIND_FORBIDDEN},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := testAdminClient(t, func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/v1/organizations/providers/google/projects/123/data_controls", r.URL.Path)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				details := "null"
				if tc.code != "" {
					details = fmt.Sprintf(`{"error_code":%q}`, tc.code)
				}
				_, _ = fmt.Fprintf(w, `{"type":"error","error":{"type":"x","message":"refused","details":%s}}`, details)
			})
			_, err := client.Beta.Organization.Providers.Google.Projects.DataControls.Get(
				context.Background(), "123", anthropic.BetaOrganizationProviderGoogleProjectDataControlGetParams{})
			require.Error(t, err)
			assert.Equal(t, tc.want, llx.KindOf(classifyGoogleControlsError(err, tc.on404)))
		})
	}
}
