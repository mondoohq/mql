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

func mustParse(t *testing.T, layout, value string) time.Time {
	t.Helper()
	parsed, err := time.Parse(layout, value)
	require.NoError(t, err)
	return parsed
}

// Synthetic: ISO 8601 strings and epoch seconds and milliseconds; no live
// account showed this.
func TestNrTimeDecoding(t *testing.T) {
	tests := []struct {
		name    string
		json    string
		want    *time.Time
		wantErr bool
	}{
		// An absent timestamp has to stay null. Decoding it to the zero time
		// would report 1 January year 1 as a real date, and to a zero epoch
		// would report 1 January 1970, either of which an age check reads as a
		// very old record.
		{name: "null", json: `null`},
		{name: "empty string", json: `""`},
		{name: "zero epoch", json: `0`},

		{
			name: "rfc3339",
			json: `"2024-03-01T10:20:30Z"`,
			want: ptrTime(mustParse(t, time.RFC3339, "2024-03-01T10:20:30Z")),
		},
		{
			name: "rfc3339 with offset",
			json: `"2024-03-01T10:20:30+02:00"`,
			want: ptrTime(mustParse(t, time.RFC3339, "2024-03-01T10:20:30+02:00")),
		},
		{
			name: "rfc3339 with milliseconds",
			json: `"2024-03-01T10:20:30.123Z"`,
			want: ptrTime(mustParse(t, time.RFC3339Nano, "2024-03-01T10:20:30.123Z")),
		},
		{
			name: "naive datetime",
			json: `"2024-03-01T10:20:30"`,
			want: ptrTime(mustParse(t, "2006-01-02T15:04:05", "2024-03-01T10:20:30")),
		},
		{
			name: "date only",
			json: `"2024-03-01"`,
			want: ptrTime(mustParse(t, "2006-01-02", "2024-03-01")),
		},
		{
			// API keys report their creation time as epoch seconds.
			name: "epoch seconds",
			json: `1709288430`,
			want: ptrTime(time.Unix(1709288430, 0).UTC()),
		},
		{
			// Anything at or beyond the seconds cutoff is milliseconds.
			name: "epoch milliseconds",
			json: `1709288430000`,
			want: ptrTime(time.UnixMilli(1709288430000).UTC()),
		},
		{
			name: "epoch seconds inside a string",
			json: `"1709288430"`,
			want: ptrTime(time.Unix(1709288430, 0).UTC()),
		},

		// A shape nobody recognizes is a failure, not a null. Reporting "no
		// timestamp" for every record would make every key look newly created
		// and every rotation check pass.
		{name: "garbage string", json: `"march the first"`, wantErr: true},
		{name: "object", json: `{"seconds":1}`, wantErr: true},
		{name: "boolean", json: `true`, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var wrapper struct {
				At nrTime `json:"at"`
			}
			err := json.Unmarshal([]byte(`{"at":`+tc.json+`}`), &wrapper)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)

			got := wrapper.At.Time()
			if tc.want == nil {
				assert.Nil(t, got, "an absent timestamp must stay null")
				assert.True(t, wrapper.At.IsZero())
				return
			}
			require.NotNil(t, got)
			assert.True(t, tc.want.Equal(*got), "want %s, got %s", tc.want, got)
		})
	}
}

// Synthetic: an absent timestamp field; no live account showed this.
func TestNrTimeAbsentFieldStaysNull(t *testing.T) {
	var wrapper struct {
		At nrTime `json:"at"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{}`), &wrapper))
	assert.Nil(t, wrapper.At.Time())
	assert.True(t, wrapper.At.IsZero())
}

func ptrTime(t time.Time) *time.Time { return &t }

// Synthetic: digit, sign and date strings; no live account showed this.
func TestIsAllDigits(t *testing.T) {
	assert.True(t, isAllDigits("12345"))
	assert.True(t, isAllDigits("-12345"))
	assert.False(t, isAllDigits(""))
	assert.False(t, isAllDigits("-"))
	assert.False(t, isAllDigits("12a45"))
	assert.False(t, isAllDigits("2024-03-01"))
}
