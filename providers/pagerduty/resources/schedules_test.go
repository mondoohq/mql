// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func entry(start, end, user string) renderedEntry {
	e := renderedEntry{Start: &start, End: &end}
	if user != "" {
		e.User = &ref{ID: user, Type: "user_reference"}
	}
	return e
}

func TestCoverageGaps(t *testing.T) {
	since := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	until := since.Add(24 * time.Hour)
	at := func(h int) time.Time { return since.Add(time.Duration(h) * time.Hour) }

	// Synthetic: full coverage by two back-to-back shifts; no gaps.
	assert.Empty(t, coverageGaps([]renderedEntry{
		entry("2026-01-01T00:00:00Z", "2026-01-01T12:00:00Z", "PA"),
		entry("2026-01-01T12:00:00Z", "2026-01-02T00:00:00Z", "PB"),
	}, since, until))

	// Synthetic: an empty schedule is one gap over the whole window.
	assert.Equal(t, []gap{{since, until}}, coverageGaps(nil, since, until))

	// Synthetic: unordered, overlapping entries that extend past both ends of
	// the window, with a hole in the middle.
	assert.Equal(t, []gap{{at(10), at(14)}}, coverageGaps([]renderedEntry{
		entry("2026-01-01T14:00:00Z", "2026-01-02T03:00:00Z", "PB"),
		entry("2025-12-31T20:00:00Z", "2026-01-01T08:00:00Z", "PA"),
		entry("2026-01-01T06:00:00Z", "2026-01-01T10:00:00Z", "PC"),
	}, since, until))

	// Synthetic: gaps at the start and the end of the window.
	assert.Equal(t, []gap{{since, at(2)}, {at(20), until}}, coverageGaps([]renderedEntry{
		entry("2026-01-01T02:00:00Z", "2026-01-01T20:00:00Z", "PA"),
	}, since, until))

	// Synthetic: an entry without a user covers nothing, and an entry with
	// an unreadable or inverted time is skipped.
	assert.Equal(t, []gap{{since, until}}, coverageGaps([]renderedEntry{
		entry("2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z", ""),
		entry("not-a-time", "2026-01-02T00:00:00Z", "PA"),
		entry("2026-01-01T10:00:00Z", "2026-01-01T09:00:00Z", "PA"),
	}, since, until))

	// Synthetic: an entry entirely after the window leaves the window uncovered.
	assert.Equal(t, []gap{{since, until}}, coverageGaps([]renderedEntry{
		entry("2026-01-03T00:00:00Z", "2026-01-04T00:00:00Z", "PA"),
	}, since, until))
}

// Synthetic: from the documented GET /schedules and GET /schedules/{id}
// examples. The documented final schedule covers 08:00 to 17:00 (-05:00) on
// 2015-11-10, so a window starting at midnight UTC that day has a gap before
// and after the shift.
func TestSchedules(t *testing.T) {
	orig := now
	now = func() time.Time { return time.Date(2015, 11, 10, 0, 0, 30, 0, time.UTC) }
	t.Cleanup(func() { now = orig })

	r, seen := testRuntime(t, defaultRoutes(t))
	schedules := r.GetSchedules()
	require.NoError(t, schedules.Error)
	require.Len(t, schedules.Data, 1)
	s := schedules.Data[0].(*mqlPagerdutySchedule)
	assert.Equal(t, "PI7DH85", s.Id.Data)
	assert.Equal(t, "America/New_York", s.TimeZone.Data)
	assert.Equal(t, "Rotation schedule for engineering", s.Description.Data)

	users := s.GetUsers()
	require.NoError(t, users.Error)
	assert.Empty(t, users.Data) // PEYSGVF is not in the documented user list

	cov := s.GetFinalScheduleCoveragePercentage()
	require.NoError(t, cov.Error)
	assert.Equal(t, 37.5, cov.Data)

	gaps := s.GetCoverageGaps()
	require.NoError(t, gaps.Error)
	assert.Equal(t, []any{
		map[string]any{"start": "2015-11-10T00:00:00Z", "end": "2015-11-10T13:00:00Z"},
		map[string]any{"start": "2015-11-10T22:00:00Z", "end": "2015-11-24T00:00:00Z"},
	}, gaps.Data)

	layers := s.GetLayers()
	require.NoError(t, layers.Error)
	require.Len(t, layers.Data, 1)
	l := layers.Data[0].(*mqlPagerdutyScheduleLayer)
	assert.Equal(t, "PG68P1M", l.Id.Data)
	assert.Equal(t, "Layer 1", l.Name.Data)
	assert.True(t, l.StartsAt.Data.Equal(time.Date(2015, 11, 7, 2, 0, 0, 0, time.UTC)))
	assert.True(t, l.EndsAt.IsNull())
	assert.Equal(t, int64(86400), l.RotationTurnLengthSeconds.Data)
	assert.Equal(t, 37.5, l.RenderedCoveragePercentage.Data)
	assert.Equal(t, []any{map[string]any{
		"type": "daily_restriction", "startTimeOfDay": "08:00:00", "durationSeconds": int64(32400),
	}}, l.Restrictions.Data)
	lu := l.GetUsers()
	require.NoError(t, lu.Error)
	require.Len(t, lu.Data, 1)
	assert.Equal(t, "Earline Greenholt", lu.Data[0].(*mqlPagerdutyUser).Name.Data)

	// one detail request serves layers, coverage and gaps
	details := 0
	for _, req := range *seen {
		if req.URL.Path == "/schedules/PI7DH85" {
			details++
			assert.Equal(t, "2015-11-10T00:00:00Z", req.URL.Query().Get("since"))
			assert.Equal(t, "2015-11-24T00:00:00Z", req.URL.Query().Get("until"))
			assert.Equal(t, "UTC", req.URL.Query().Get("time_zone"))
		}
	}
	assert.Equal(t, 1, details)
}

// Synthetic: a weekly restriction as documented for schedule layers; no
// account showed this.
func TestRestrictionDicts(t *testing.T) {
	day := int64(1)
	assert.Equal(t, []any{
		map[string]any{"type": "weekly_restriction", "startTimeOfDay": "09:00:00", "durationSeconds": int64(28800), "startDayOfWeek": int64(1)},
		map[string]any{"type": "daily_restriction", "startTimeOfDay": "08:00:00", "durationSeconds": int64(3600)},
	}, restrictionDicts([]restrictionRecord{
		{Type: "weekly_restriction", StartTimeOfDay: "09:00:00", StartDayOfWeek: &day, DurationSeconds: 28800},
		{Type: "daily_restriction", StartTimeOfDay: "08:00:00", DurationSeconds: 3600},
	}))
}
