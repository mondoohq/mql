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

// Documented, not measured: the account these resources were verified on has
// no domains. The first body is the example of DigiCert's Services API
// reference (list domains, read 2026-12-24).

func TestDomainRecord(t *testing.T) {
	const payload = `{
	  "id": 12345,
	  "is_active": true,
	  "name": "example.org",
	  "date_created": "2022-02-10T15:24:08+00:00",
	  "last_submitted_datetime": "2022-02-28T08:03:06+00:00",
	  "dcv_approval_datetime": "2022-02-24T06:49:33+00:00",
	  "organization": {"id": 1560288, "status": "active", "name": "Example Org", "display_name": "Example Org", "is_active": "1"},
	  "validations": [
	    {"type": "ev", "name": "EV", "description": "Extended Organization Validation (EV)", "date_created": "2022-02-24T06:49:33+00:00", "validated_until": "2023-03-27T06:00:00+00:00", "status": "active"},
	    {"type": "ov", "name": "OV", "description": "Normal Organization Validation", "date_created": "2022-02-24T06:49:33+00:00", "validated_until": "2023-03-27T06:00:00+00:00", "status": "active"}
	  ],
	  "dcv_method": "email",
	  "dcv_expiration": {"ev": "2023-03-27", "ov": "2023-04-27", "ov_shortened": "2023-03-27", "ov_status": "valid", "ev_status": "valid", "dcv_approval_date": "2022-02-23"},
	  "container": {"id": 677797, "name": "Example Division"},
	  "base_domain": "example.org",
	  "dcv_approval_method": "dns-txt-token"
	}`
	var rec domainRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &rec))
	assert.Equal(t, int64(12345), rec.ID)
	assert.True(t, rec.IsActive)
	assert.Equal(t, "example.org", rec.Name)
	assert.Equal(t, "example.org", rec.BaseDomain)
	assert.Equal(t, int64(1560288), rec.Organization.ID)
	assert.Equal(t, "email", rec.DCVMethod)
	assert.Equal(t, "dns-txt-token", rec.DCVApprovalMethod)
	require.NotNil(t, rec.DateCreated.Time())
	assert.True(t, rec.DateCreated.Time().Equal(time.Date(2022, 2, 10, 15, 24, 8, 0, time.UTC)))
	require.NotNil(t, rec.DCVApprovalDatetime.Time())
	assert.True(t, rec.DCVApprovalDatetime.Time().Equal(time.Date(2022, 2, 24, 6, 49, 33, 0, time.UTC)))
	// The example's OV date is moved a month here, so that a swap of the two
	// tags fails.
	require.NotNil(t, rec.DCVExpiration.EV.Time())
	assert.True(t, rec.DCVExpiration.EV.Time().Equal(time.Date(2023, 3, 27, 0, 0, 0, 0, time.UTC)))
	require.NotNil(t, rec.DCVExpiration.OV.Time())
	assert.True(t, rec.DCVExpiration.OV.Time().Equal(time.Date(2023, 4, 27, 0, 0, 0, 0, time.UTC)))

	assert.Equal(t, []any{
		map[string]any{"type": "ev", "name": "EV", "status": "active", "validatedUntil": "2023-03-27T06:00:00Z"},
		map[string]any{"type": "ov", "name": "OV", "status": "active", "validatedUntil": "2023-03-27T06:00:00Z"},
	}, rec.validationDicts())
}

func TestDomainRecordNotYetValidated(t *testing.T) {
	// Synthetic: a domain that was submitted and never validated, and the
	// timestamp form the reference describes for
	// include_dcv_expiration_time=true; no target showed either.
	const payload = `{"id": 1, "is_active": true, "name": "example.com", "validations": [{"type": "ov", "name": "OV", "status": "pending"}], "dcv_expiration": {"ov": "2023-03-27T06:00:00+00:00"}}`
	var rec domainRecord
	require.NoError(t, json.Unmarshal([]byte(payload), &rec))
	assert.Nil(t, rec.DCVApprovalDatetime.Time())
	assert.Nil(t, rec.DCVExpiration.EV.Time())
	require.NotNil(t, rec.DCVExpiration.OV.Time())
	assert.True(t, rec.DCVExpiration.OV.Time().Equal(time.Date(2023, 3, 27, 6, 0, 0, 0, time.UTC)))
	assert.Equal(t, int64(0), rec.Organization.ID)
	assert.Equal(t, []any{
		map[string]any{"type": "ov", "name": "OV", "status": "pending", "validatedUntil": nil},
	}, rec.validationDicts())

	var none domainRecord
	require.NoError(t, json.Unmarshal([]byte(`{"id": 2}`), &none))
	assert.Empty(t, none.validationDicts())
	assert.NotNil(t, none.validationDicts())
}
