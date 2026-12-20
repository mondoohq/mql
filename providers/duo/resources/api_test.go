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

// Synthetic: the Admin API documents values as strings "unless otherwise
// documented" (https://duo.com/docs/adminapi#response-format), and its
// examples spell numbers and flags as numbers, strings, booleans and 1/0.
func TestFlexInt(t *testing.T) {
	for in, want := range map[string]int64{`10`: 10, `"10"`: 10, `" 7 "`: 7, `0`: 0, `true`: 1, `"false"`: 0, `12.0`: 12} {
		var f flexInt
		require.NoError(t, json.Unmarshal([]byte(in), &f), in)
		require.NotNil(t, f.Ptr(), in)
		assert.Equal(t, want, *f.Ptr(), in)
	}
	for _, in := range []string{`null`, `""`} {
		var f flexInt
		require.NoError(t, json.Unmarshal([]byte(in), &f), in)
		assert.Nil(t, f.Ptr(), in)
	}
	// Synthetic: a fraction is malformed, not rounded; no target showed this.
	for _, in := range []string{`"ten"`, `12.5`, `"0.1"`, `1e400`} {
		var f flexInt
		assert.Error(t, json.Unmarshal([]byte(in), &f), in)
	}
	var big flexInt
	require.NoError(t, json.Unmarshal([]byte(`1e3`), &big))
	assert.Equal(t, int64(1000), *big.Ptr())

	// An absent member stays nil.
	var s apiSettings
	require.NoError(t, json.Unmarshal([]byte(`{}`), &s))
	assert.Nil(t, s.LockoutThreshold.Ptr())
	assert.Nil(t, s.SmsRefresh.Ptr())
}

func TestFlexBool(t *testing.T) {
	for in, want := range map[string]bool{`true`: true, `false`: false, `1`: true, `0`: false, `"1"`: true, `"0"`: false, `"True"`: true} {
		var f flexBool
		require.NoError(t, json.Unmarshal([]byte(in), &f), in)
		require.NotNil(t, f.Ptr(), in)
		assert.Equal(t, want, *f.Ptr(), in)
	}
	for _, in := range []string{`null`, `""`} {
		var f flexBool
		require.NoError(t, json.Unmarshal([]byte(in), &f), in)
		assert.Nil(t, f.Ptr(), in)
	}
	var f flexBool
	assert.Error(t, json.Unmarshal([]byte(`"yes"`), &f))
}

func TestFlexFloat(t *testing.T) {
	var f flexFloat
	require.NoError(t, json.Unmarshal([]byte(`"20.5"`), &f))
	assert.Equal(t, 20.5, *f.Ptr())
	require.NoError(t, json.Unmarshal([]byte(`null`), &f))
	assert.Nil(t, f.Ptr())
}

// Synthetic: from https://duo.com/docs/adminapi#retrieve-users (created,
// last_login in Unix seconds, null when the user never logged in).
func TestUnixTime(t *testing.T) {
	var u unixTime
	require.NoError(t, json.Unmarshal([]byte(`1489612729`), &u))
	assert.Equal(t, time.Date(2017, 3, 15, 21, 18, 49, 0, time.UTC), *u.Ptr())
	require.NoError(t, json.Unmarshal([]byte(`"1489612729"`), &u))
	assert.Equal(t, int64(1489612729), u.Ptr().Unix())
	// Synthetic: a fractional second is kept, not a decode error; no target
	// showed this.
	require.NoError(t, json.Unmarshal([]byte(`1489612729.5`), &u))
	assert.Equal(t, time.Date(2017, 3, 15, 21, 18, 49, 500000000, time.UTC), *u.Ptr())
	for _, in := range []string{`null`, `0`, `""`} {
		var v unixTime
		require.NoError(t, json.Unmarshal([]byte(in), &v), in)
		assert.Nil(t, v.Ptr(), in)
	}
}

// Synthetic: from https://duo.com/docs/adminapi#retrieve-phones (last_seen
// written as "2025-03-04T15:04:04", without an offset).
func TestIsoTime(t *testing.T) {
	want := time.Date(2025, 3, 4, 15, 4, 4, 0, time.UTC)
	for _, in := range []string{`"2025-03-04T15:04:04"`, `"2025-03-04T15:04:04+00:00"`, `"2025-03-04T16:04:04+01:00"`, `"2025-03-04 15:04:04"`, `1741100644`} {
		var v isoTime
		require.NoError(t, json.Unmarshal([]byte(in), &v), in)
		require.NotNil(t, v.Ptr(), in)
		assert.True(t, want.Equal(*v.Ptr()), in)
	}
	for _, in := range []string{`null`, `""`} {
		var v isoTime
		require.NoError(t, json.Unmarshal([]byte(in), &v), in)
		assert.Nil(t, v.Ptr(), in)
	}
	var v isoTime
	assert.Error(t, json.Unmarshal([]byte(`"yesterday"`), &v))
}

// Synthetic: from https://duo.com/docs/adminapi#policy-section-data
// (allowed_auth_list as a comma-separated string) and
// #retrieve-integrations (networks_for_api_access likewise).
func TestCommaList(t *testing.T) {
	var c commaList
	require.NoError(t, json.Unmarshal([]byte(`"192.0.2.0/24, 198.51.100.7,,"`), &c))
	assert.Equal(t, commaList{"192.0.2.0/24", "198.51.100.7"}, c)
	require.NoError(t, json.Unmarshal([]byte(`["a", " b ", ""]`), &c))
	assert.Equal(t, commaList{"a", "b"}, c)
	require.NoError(t, json.Unmarshal([]byte(`""`), &c))
	assert.Equal(t, commaList{}, c)
}

// Synthetic: from https://duo.com/docs/adminapi#retrieve-administrators
// (admin_units as a list of IDs) and #retrieve-administrative-unit-details
// (admins, groups, integrations as lists of IDs). Objects carrying the ID
// are accepted too.
func TestDecodeIDList(t *testing.T) {
	ids, err := decodeIDList(json.RawMessage(`["A", "", "B"]`), "admin_unit_id")
	require.NoError(t, err)
	assert.Equal(t, []string{"A", "B"}, ids)

	ids, err = decodeIDList(json.RawMessage(`[{"admin_unit_id": "A", "name": "x"}, {"name": "no id"}]`), "admin_unit_id")
	require.NoError(t, err)
	assert.Equal(t, []string{"A"}, ids)

	ids, err = decodeIDList(nil, "admin_unit_id")
	require.NoError(t, err)
	assert.Empty(t, ids)

	_, err = decodeIDList(json.RawMessage(`{"not": "a list"}`), "admin_unit_id")
	assert.Error(t, err)
}

// Synthetic: from https://duo.com/docs/adminapi#retrieve-users (aliases
// object with up to eight entries, legacy alias1 to alias4 members).
func TestUserAliasList(t *testing.T) {
	a1, a3 := "jsmith", "legacy-only"
	u := apiUser{
		Alias1:  &a1,
		Alias3:  &a3,
		Aliases: map[string]string{"alias2": "john.smith", "alias1": "jsmith", "alias8": "js8"},
	}
	assert.Equal(t, []string{"jsmith", "john.smith", "js8", "legacy-only"}, u.AliasList())
	assert.Equal(t, []string{}, apiUser{}.AliasList())
}

// Synthetic: from https://duo.com/docs/adminapi#retrieve-integrations
// (secret_key masked to its last four characters). The record type has no
// member for it, so it never reaches a resource.
func TestIntegrationDropsSecretKey(t *testing.T) {
	var in apiIntegration
	require.NoError(t, json.Unmarshal([]byte(`{"integration_key": "DIXXXXXXXXXXXXXXXXXX", "name": "VPN", "type": "radius",
		"secret_key": "SECRET-MARKER-1234", "self_service_allowed": "1", "adminapi_read_log": 1}`), &in))
	again, err := json.Marshal(in)
	require.NoError(t, err)
	assert.NotContains(t, string(again), "SECRET-MARKER")
	assert.True(t, *in.SelfServiceAllowed.Ptr())
	assert.True(t, *in.AdminapiReadLog.Ptr())
	assert.Nil(t, in.AdminapiSettings.Ptr())
}
