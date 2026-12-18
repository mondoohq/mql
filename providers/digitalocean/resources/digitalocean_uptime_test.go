// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUptimeAlertArgs(t *testing.T) {
	// Measured: alert on a temporary uptime check, DigitalOcean API, 2026-12-10.
	// The webhook URL was a placeholder set for the test.
	raw := `{
	  "id": "11111111-2222-4333-8444-555555555555",
	  "name": "mql-verify-latency",
	  "type": "latency",
	  "threshold": 2500,
	  "comparison": "greater_than",
	  "notifications": {
	    "email": null,
	    "slack": [{"url": "https://hooks.slack.com/services/T0000000/B0000000/FAKE", "channel": "mql-verify-tmp"}]
	  },
	  "period": "2m"
	}`
	var a godo.UptimeAlert
	require.NoError(t, json.Unmarshal([]byte(raw), &a))

	args, err := uptimeAlertArgs("check-1", &a)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.uptimeCheck.alert/check-1/11111111-2222-4333-8444-555555555555", args["__id"].Value)
	assert.Equal(t, "11111111-2222-4333-8444-555555555555", args["id"].Value)
	assert.Equal(t, "mql-verify-latency", args["name"].Value)
	assert.Equal(t, "latency", args["type"].Value)
	assert.Equal(t, int64(2500), args["threshold"].Value)
	assert.Equal(t, "greater_than", args["comparison"].Value)
	assert.Equal(t, "2m", args["period"].Value)
	assert.Equal(t, []any{}, args["emails"].Value)
	assert.Equal(t, []any{"mql-verify-tmp"}, args["slackChannels"].Value)
	for k, v := range args {
		assert.NotContains(t, fmt.Sprint(v.Value), "hooks.slack.com", "field %s must not carry the webhook URL", k)
	}
}

func TestUptimeAlertArgsDownAlert(t *testing.T) {
	// Synthetic: a down alert carries no threshold or comparison and mails
	// its notifications; no target showed this.
	a := godo.UptimeAlert{
		ID:            "alert-2",
		Name:          "down",
		Type:          "down",
		Notifications: &godo.Notifications{Email: []string{"ops@example.com"}},
	}
	args, err := uptimeAlertArgs("check-1", &a)
	require.NoError(t, err)
	assert.Nil(t, args["threshold"].Value)
	assert.Nil(t, args["comparison"].Value)
	assert.Nil(t, args["period"].Value)
	assert.Equal(t, []any{"ops@example.com"}, args["emails"].Value)
	assert.Equal(t, []any{}, args["slackChannels"].Value)

	_, err = uptimeAlertArgs("check-1", &godo.UptimeAlert{})
	assert.Error(t, err, "an alert without an id has no stable key")
}

func TestUptimeCheckState(t *testing.T) {
	// Measured: state of a temporary uptime check, DigitalOcean API, 2026-12-10.
	raw := `{"alert_count":1,"days_to_ssl_expiry":73,"regions":{"eu_west":{"status":"UP","status_changed_at":"2026-12-11T03:49:53Z","thirty_day_uptime_percentage":100},"us_east":{"status":"UP","status_changed_at":"2026-12-11T03:49:53Z","thirty_day_uptime_percentage":100}},"previous_outage":{}}`
	var st godo.UptimeCheckState
	require.NoError(t, json.Unmarshal([]byte(raw), &st))

	assert.Equal(t, []string{"eu_west", "us_east"}, uptimeRegions(&st))

	args, err := uptimeRegionStateArgs("check-1", "us_east", st.Regions["us_east"])
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.uptimeCheck.regionState/check-1/us_east", args["__id"].Value)
	assert.Equal(t, "us_east", args["region"].Value)
	assert.Equal(t, "UP", args["status"].Value)
	assertRawTime(t, "2026-12-11T03:49:53Z", args["statusChangedAt"], "statusChangedAt")
	assert.Equal(t, float64(100), args["thirtyDayUptimePercentage"].Value)

	// A check that never saw an outage reports an empty object, which is no
	// outage rather than one with blank fields.
	_, ok, err := uptimeOutageArgs("check-1", st.PreviousOutage)
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestUptimeOutageArgs(t *testing.T) {
	// Synthetic: an outage in one region that has ended; no target showed this.
	raw := `{"region":"eu_west","started_at":"2026-12-01T10:00:00Z","ended_at":"2026-12-01T10:05:30Z","duration_seconds":330}`
	var o godo.UptimePreviousOutage
	require.NoError(t, json.Unmarshal([]byte(raw), &o))

	args, ok, err := uptimeOutageArgs("check-1", o)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, "digitalocean.uptimeCheck.outage/check-1", args["__id"].Value)
	assert.Equal(t, "eu_west", args["region"].Value)
	assertRawTime(t, "2026-12-01T10:00:00Z", args["startedAt"], "startedAt")
	assertRawTime(t, "2026-12-01T10:05:30Z", args["endedAt"], "endedAt")
	assert.Equal(t, int64(330), args["durationSeconds"].Value)

	// Synthetic: an outage still in progress has no end time.
	o.EndedAt = ""
	args, ok, err = uptimeOutageArgs("check-1", o)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Nil(t, args["endedAt"].Value)

	assert.Nil(t, uptimeRegions(nil))
}
