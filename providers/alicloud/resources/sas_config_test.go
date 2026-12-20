// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	sasclient "github.com/alibabacloud-go/sas-20181203/v12/client"
	tea "github.com/alibabacloud-go/tea/tea"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSasNoticeChannels covers the notification route decode. The API packs the
// delivery channels into one integer, and every bit has to be read: dropping
// one would report an event type as unnotified when it does raise a message,
// and inventing one would report a channel nobody configured.
func TestSasNoticeChannels(t *testing.T) {
	for _, tc := range []struct {
		name  string
		route *int32
		want  []any
	}{
		{"nil raises nothing", nil, []any{}},
		{"zero raises nothing", tea.Int32(0), []any{}},
		{"1 is text message", tea.Int32(1), []any{"sms"}},
		{"2 is email", tea.Int32(2), []any{"email"}},
		{"3 is text message and email", tea.Int32(3), []any{"sms", "email"}},
		{"4 is internal message", tea.Int32(4), []any{"internal"}},
		{"5 is text message and internal", tea.Int32(5), []any{"sms", "internal"}},
		{"6 is email and internal", tea.Int32(6), []any{"email", "internal"}},
		{"7 is all three", tea.Int32(7), []any{"sms", "email", "internal"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, sasNoticeChannels(tc.route))
		})
	}

	t.Run("an unknown high bit does not invent a channel", func(t *testing.T) {
		// bit 4 is not a documented channel; the three known ones still decode
		assert.Equal(t, []any{"sms", "email", "internal"}, sasNoticeChannels(tea.Int32(15)))
	})
}

// TestSasSwitchEnabled covers the vulnerability scan on/off switch. Only "on"
// counts, so a type nobody could read fails a "scanning is enabled" check
// rather than passing it.
func TestSasSwitchEnabled(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value *string
		want  bool
	}{
		{"nil is off", nil, false},
		{"empty is off", new(""), false},
		{"on", new("on"), true},
		{"case insensitive", new("ON"), true},
		{"surrounding space", new(" on "), true},
		{"off", new("off"), false},
		{"unknown value is off", new("partial"), false},
		{"substring must not match", new("gone"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, sasSwitchEnabled(tc.value))
		})
	}
}

// TestSasScheduleHours covers the fingerprint collection interval conversion.
// An unreadable value has to land on 0, which reads as "not scheduled" rather
// than as a collection frequency nobody configured.
func TestSasScheduleHours(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value *string
		want  int64
	}{
		{"nil is zero", nil, 0},
		{"empty is zero", new(""), 0},
		{"garbage is zero", new("daily"), 0},
		{"negative is zero", new("-12"), 0},
		{"twice a day", new("12"), 12},
		{"daily", new("24"), 24},
		{"weekly", new("168"), 168},
		{"surrounding space", new(" 24 "), 24},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, sasScheduleHours(tc.value))
		})
	}
}

// TestSasStrings covers the path-list flattening. A nil or empty entry must be
// dropped rather than surfacing as a blank, which would read as a configured
// scan path covering nothing.
func TestSasStrings(t *testing.T) {
	assert.Equal(t, []any{}, sasStrings(nil))
	assert.Equal(t, []any{}, sasStrings([]*string{nil, new("")}))
	assert.Equal(t, []any{"/var/www"}, sasStrings([]*string{new("/var/www"), nil}))
	assert.Equal(t, []any{"/var/www", "/srv/http"},
		sasStrings([]*string{new("/var/www"), new(""), new("/srv/http")}))
}

// TestSasPropertyScheduleTypes pins the fingerprint kinds walked by
// propertySchedules. GetPropertyScheduleConfig answers for one kind per
// request, so a kind missing from this list is never asked about and silently
// reports no schedule at all rather than an error.
func TestSasPropertyScheduleTypes(t *testing.T) {
	assert.Equal(t, []string{
		"scheduler_software_period",
		"scheduler_cron_period",
		"scheduler_sca_period",
		"scheduler_autorun_period",
		"scheduler_lkm_period",
		"scheduler_sca_proxy_period",
	}, sasPropertyScheduleTypes)
}

func TestSasConfigAssessmentSchedule(t *testing.T) {
	// Synthetic: a monthly policy; no live Security Center tenant was available.
	monthly := &mqlAlicloudSasConfig{}
	monthly.checkDone = true
	monthly.check = &sasclient.GetCheckConfigResponseBody{
		Frequency:   tea.String("MONTHLY"),
		DaysOfMonth: []*int32{tea.Int32(1), nil, tea.Int32(15)},
	}
	freq, err := monthly.configAssessmentFrequency()
	assert.NoError(t, err)
	assert.Equal(t, "MONTHLY", freq)
	days, err := monthly.configAssessmentDaysOfMonth()
	assert.NoError(t, err)
	assert.Equal(t, []any{int64(1), int64(15)}, days)

	// Synthetic: a policy that reports no frequency reads null, not empty.
	unset := &mqlAlicloudSasConfig{}
	unset.checkDone = true
	unset.check = &sasclient.GetCheckConfigResponseBody{}
	_, err = unset.configAssessmentFrequency()
	assert.NoError(t, err)
	assert.True(t, unset.ConfigAssessmentFrequency.IsNull())
	days, err = unset.configAssessmentDaysOfMonth()
	assert.NoError(t, err)
	assert.Empty(t, days)
}

func TestSasAutoFixConfigDecode(t *testing.T) {
	// Synthetic: field names and example values from the DescribeAutoFixConfig
	// reference; no target showed this.
	body := `{"Code":"200","Success":true,"Data":{"AllRule":0,"AllUuid":0,"ConfigId":"12345","Enable":1,"FixInterval":2,"Necessity":"asap,later","NeedSnapshot":1,"PeriodUnit":"week","Rules":[{"AliasName":"polkit pkexec","Name":"anolisos:8.4:ANSA-2022:0001","Type":"cve"}],"SnapshotTime":7,"StartTime":1657244824669,"Type":"cron","Uuids":["uuid-a","uuid-b"]}}`
	var resp sasclient.DescribeAutoFixConfigResponseBody
	require.NoError(t, json.Unmarshal([]byte(body), &resp))
	cfg := resp.Data
	require.NotNil(t, cfg)

	assert.True(t, sasAutoFixFlag(cfg.Enable))
	assert.False(t, sasAutoFixFlag(cfg.AllUuid))
	assert.False(t, sasAutoFixFlag(cfg.AllRule))
	assert.True(t, sasAutoFixFlag(cfg.NeedSnapshot))
	assert.Equal(t, "cron", tea.StringValue(cfg.Type))
	assert.Equal(t, int32(7), tea.Int32Value(cfg.SnapshotTime))
	assert.Equal(t, []string{"uuid-a", "uuid-b"}, strPtrsToStrings(cfg.Uuids))
	require.Len(t, cfg.Rules, 1)
	assert.Equal(t, "cve", tea.StringValue(cfg.Rules[0].Type))
	assert.Equal(t, "anolisos:8.4:ANSA-2022:0001", tea.StringValue(cfg.Rules[0].Name))

	days := sasAutoFixIntervalDays(cfg.FixInterval, cfg.PeriodUnit)
	require.NotNil(t, days)
	assert.Equal(t, int64(14), *days)
	assert.Equal(t, []any{"asap", "later"}, sasAutoFixPriorities(cfg.Necessity))
}

func TestSasAutoFixFlag(t *testing.T) {
	// Synthetic: only 1 is on; an absent or unknown value must not read as on.
	assert.True(t, sasAutoFixFlag(tea.Int32(1)))
	assert.False(t, sasAutoFixFlag(tea.Int32(0)))
	assert.False(t, sasAutoFixFlag(tea.Int32(2)))
	assert.False(t, sasAutoFixFlag(nil))
}

func TestSasAutoFixIntervalDays(t *testing.T) {
	// Synthetic: the documented units are day and week.
	for _, tc := range []struct {
		name     string
		interval *int32
		unit     *string
		want     *int64
	}{
		{"days stay days", tea.Int32(3), tea.String("day"), new(int64(3))},
		{"weeks become days", tea.Int32(2), tea.String("week"), new(int64(14))},
		{"unit is case-insensitive", tea.Int32(1), tea.String("Week"), new(int64(7))},
		{"unknown unit is null", tea.Int32(1), tea.String("month"), nil},
		{"absent unit is null", tea.Int32(1), nil, nil},
		{"absent interval is null", nil, tea.String("day"), nil},
		{"zero interval is null", tea.Int32(0), tea.String("day"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, sasAutoFixIntervalDays(tc.interval, tc.unit))
		})
	}
}

func TestSasAutoFixPriorities(t *testing.T) {
	// Synthetic: the comma-separated Necessity value.
	assert.Equal(t, []any{"asap", "later", "nntf"}, sasAutoFixPriorities(tea.String("asap,later,nntf")))
	assert.Equal(t, []any{"asap", "nntf"}, sasAutoFixPriorities(tea.String(" asap, ,nntf ")))
	assert.Equal(t, []any{}, sasAutoFixPriorities(tea.String("")))
	assert.Equal(t, []any{}, sasAutoFixPriorities(nil))
}

func TestSasMatchByKey(t *testing.T) {
	// Synthetic: items stand in for resources, keyed by their own value.
	items := []any{"a", "b", "c"}
	key := func(x any) string { return x.(string) }

	assert.Equal(t, []any{"c", "a"}, sasMatchByKey(items, []string{"c", "a"}, key), "keeps the order of the keys")
	assert.Equal(t, []any{"b"}, sasMatchByKey(items, []string{"b", "b"}, key), "returns each item once")
	assert.Equal(t, []any{"a"}, sasMatchByKey(items, []string{"gone", "a"}, key), "drops keys with no item")
	assert.Equal(t, []any{}, sasMatchByKey(items, nil, key))
}
