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

func TestParseEtcTable(t *testing.T) {
	content := "# a comment\n127.0.0.1\tlocalhost loopback   # local\n\n" +
		"::1 localhost\n   \n10.0.0.5   host.example.com host\n"
	rows := parseEtcTable(content)
	require.Len(t, rows, 3)

	assert.Equal(t, 2, rows[0].line)
	assert.Equal(t, []string{"127.0.0.1", "localhost", "loopback"}, rows[0].fields)
	assert.Equal(t, "local", rows[0].comment)

	assert.Equal(t, 4, rows[1].line)
	assert.Equal(t, []string{"::1", "localhost"}, rows[1].fields)

	assert.Equal(t, 6, rows[2].line)
	assert.Equal(t, []string{"10.0.0.5", "host.example.com", "host"}, rows[2].fields)
}

func TestParseDriverDate(t *testing.T) {
	// PS 5.1 / .NET "/Date(ms)/" with a timezone offset
	ts := parseDriverDate(json.RawMessage(`"/Date(1150848000000+0000)/"`))
	require.NotNil(t, ts)
	assert.Equal(t, int64(1150848000), ts.Unix())

	// PS 7 ISO-8601
	ts = parseDriverDate(json.RawMessage(`"2006-06-21T00:00:00Z"`))
	require.NotNil(t, ts)
	assert.Equal(t, int64(1150848000), ts.Unix())

	// null / object / empty -> no timestamp (never errors)
	assert.Nil(t, parseDriverDate(json.RawMessage(`null`)))
	assert.Nil(t, parseDriverDate(json.RawMessage(`{"foo":1}`)))
	assert.Nil(t, parseDriverDate(nil))
}

func TestParseCodesignTimestamp(t *testing.T) {
	// codesign on current macOS separates the time from AM/PM with U+202F,
	// not a plain space; parsing has to tolerate both.
	narrow := "Apr 1, 2026 at 6:38:28\u202fAM"
	got := parseCodesignTimestamp(narrow)
	require.NotNil(t, got, "narrow no-break space before AM must still parse")
	assert.Equal(t, time.Date(2026, time.April, 1, 6, 38, 28, 0, time.UTC), got.UTC())

	got = parseCodesignTimestamp("Apr 1, 2026 at 6:38:28 AM")
	require.NotNil(t, got, "plain ASCII space must still parse")
	assert.Equal(t, time.Date(2026, time.April, 1, 6, 38, 28, 0, time.UTC), got.UTC())

	got = parseCodesignTimestamp("Dec 25, 2025 at 11:59:59\u00a0PM")
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2025, time.December, 25, 23, 59, 59, 0, time.UTC), got.UTC())

	// an unparseable (e.g. non-English locale) value stays null rather than
	// becoming the zero time
	for _, v := range []string{"", "not a date", "1 avr. 2026 \u00e0 06:38:28"} {
		assert.Nil(t, parseCodesignTimestamp(v), "should stay null: %q", v)
	}
}
