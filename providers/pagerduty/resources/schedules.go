// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"sort"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/pagerduty/connection"
	"go.mondoo.com/mql/types"
)

// scheduleWindow is how far ahead the final schedule is rendered to find
// coverage gaps.
const scheduleWindow = 14 * 24 * time.Hour

// now is replaced in tests.
var now = time.Now

// scheduleRecord is a schedule as GET /schedules returns it. The list omits the
// layers and the rendered final schedule; scheduleDetail carries those.
type scheduleRecord struct {
	ID                 string  `json:"id"`
	Name               string  `json:"name"`
	Description        *string `json:"description"`
	TimeZone           string  `json:"time_zone"`
	HTMLURL            string  `json:"html_url"`
	Users              []ref   `json:"users"`
	Teams              []ref   `json:"teams"`
	EscalationPolicies []ref   `json:"escalation_policies"`
}

// scheduleDetail is GET /schedules/{id}?since=...&until=..., which renders
// every layer and the final schedule over the window.
type scheduleDetail struct {
	Schedule struct {
		ScheduleLayers []layerRecord `json:"schedule_layers"`
		FinalSchedule  struct {
			RenderedScheduleEntries    []renderedEntry `json:"rendered_schedule_entries"`
			RenderedCoveragePercentage *float64        `json:"rendered_coverage_percentage"`
		} `json:"final_schedule"`
	} `json:"schedule"`
}

type layerRecord struct {
	ID                         string              `json:"id"`
	Name                       string              `json:"name"`
	Start                      *string             `json:"start"`
	End                        *string             `json:"end"`
	RotationVirtualStart       *string             `json:"rotation_virtual_start"`
	RotationTurnLengthSeconds  int64               `json:"rotation_turn_length_seconds"`
	Users                      []layerUserRecord   `json:"users"`
	Restrictions               []restrictionRecord `json:"restrictions"`
	RenderedCoveragePercentage *float64            `json:"rendered_coverage_percentage"`
}

type layerUserRecord struct {
	User ref `json:"user"`
}

type restrictionRecord struct {
	Type            string `json:"type"`
	StartTimeOfDay  string `json:"start_time_of_day"`
	StartDayOfWeek  *int64 `json:"start_day_of_week"`
	DurationSeconds int64  `json:"duration_seconds"`
}

type renderedEntry struct {
	Start *string `json:"start"`
	End   *string `json:"end"`
	User  *ref    `json:"user"`
}

// scheduleSummary is what the schedule keeps of the rendered detail: the
// layers, the final coverage and the computed gaps. The rendered entries can
// run to thousands per schedule and are dropped once the gaps are known.
type scheduleSummary struct {
	layers   []layerRecord
	coverage *float64
	gaps     []gap
}

func summarize(d *scheduleDetail, since, until time.Time) *scheduleSummary {
	return &scheduleSummary{
		layers:   d.Schedule.ScheduleLayers,
		coverage: d.Schedule.FinalSchedule.RenderedCoveragePercentage,
		gaps:     coverageGaps(d.Schedule.FinalSchedule.RenderedScheduleEntries, since, until),
	}
}

type mqlPagerdutyScheduleInternal struct {
	userIDs   []string
	teamIDs   []string
	policyIDs []string

	detailLock sync.Mutex
	summary    *scheduleSummary
}

type mqlPagerdutyScheduleLayerInternal struct {
	userIDs []string
}

func (r *mqlPagerduty) schedules() ([]any, error) {
	recs, err := connection.ListAll[scheduleRecord](context.Background(), client(r.MqlRuntime), "/schedules", "schedules", nil)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		created, err := CreateResource(r.MqlRuntime, "pagerduty.schedule", map[string]*llx.RawData{
			"__id":        llx.StringData(rec.ID),
			"id":          llx.StringData(rec.ID),
			"name":        llx.StringData(rec.Name),
			"description": llx.StringDataPtr(rec.Description),
			"timeZone":    llx.StringData(rec.TimeZone),
			"htmlUrl":     llx.StringData(rec.HTMLURL),
		})
		if err != nil {
			return nil, err
		}
		s := created.(*mqlPagerdutySchedule)
		s.userIDs = refIDs(rec.Users)
		s.teamIDs = refIDs(rec.Teams)
		s.policyIDs = refIDs(rec.EscalationPolicies)
		res = append(res, s)
	}
	return res, nil
}

// fetchDetail renders the schedule over the next scheduleWindow, once. Layers,
// coverage and gaps all read from the one response. A failed fetch is not
// stored, so a later field retries it; the client already retried rate limits
// and transient server errors.
func (s *mqlPagerdutySchedule) fetchDetail() (*scheduleSummary, error) {
	s.detailLock.Lock()
	defer s.detailLock.Unlock()
	if s.summary != nil {
		return s.summary, nil
	}
	since := now().UTC().Truncate(time.Minute)
	until := since.Add(scheduleWindow)
	q := url.Values{
		"since":     {since.Format(time.RFC3339)},
		"until":     {until.Format(time.RFC3339)},
		"time_zone": {"UTC"},
	}
	var d scheduleDetail
	if err := client(s.MqlRuntime).Get(context.Background(), "/schedules/"+url.PathEscape(s.Id.Data), q, &d); err != nil {
		return nil, err
	}
	s.summary = summarize(&d, since, until)
	return s.summary, nil
}

func (s *mqlPagerdutySchedule) users() ([]any, error) {
	return usersByID(s.MqlRuntime, s.userIDs)
}

func (s *mqlPagerdutySchedule) teams() ([]any, error) {
	return teamsByID(s.MqlRuntime, s.teamIDs)
}

func (s *mqlPagerdutySchedule) escalationPolicies() ([]any, error) {
	return policiesByID(s.MqlRuntime, s.policyIDs)
}

func (s *mqlPagerdutySchedule) layers() ([]any, error) {
	d, err := s.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(d.layers))
	for _, l := range d.layers {
		restrictions := restrictionDicts(l.Restrictions)
		coverage := llx.NilData
		if l.RenderedCoveragePercentage != nil {
			coverage = llx.FloatData(*l.RenderedCoveragePercentage)
		}
		created, err := CreateResource(s.MqlRuntime, "pagerduty.schedule.layer", map[string]*llx.RawData{
			"__id":                       llx.StringData(s.Id.Data + "/" + l.ID),
			"id":                         llx.StringData(l.ID),
			"name":                       llx.StringData(l.Name),
			"startsAt":                   llx.TimeDataPtr(parseTime(l.Start)),
			"endsAt":                     llx.TimeDataPtr(parseTime(l.End)),
			"rotationVirtualStartAt":     llx.TimeDataPtr(parseTime(l.RotationVirtualStart)),
			"rotationTurnLengthSeconds":  llx.IntData(l.RotationTurnLengthSeconds),
			"restrictions":               llx.ArrayData(restrictions, types.Dict),
			"renderedCoveragePercentage": coverage,
		})
		if err != nil {
			return nil, err
		}
		layer := created.(*mqlPagerdutyScheduleLayer)
		layer.userIDs = make([]string, 0, len(l.Users))
		for _, u := range l.Users {
			if u.User.ID != "" {
				layer.userIDs = append(layer.userIDs, u.User.ID)
			}
		}
		res = append(res, layer)
	}
	return res, nil
}

// restrictionDicts turns layer restrictions into dicts with camelCase keys.
// startDayOfWeek is only set for weekly restrictions.
func restrictionDicts(recs []restrictionRecord) []any {
	res := make([]any, 0, len(recs))
	for _, r := range recs {
		entry := map[string]any{
			"type":            r.Type,
			"startTimeOfDay":  r.StartTimeOfDay,
			"durationSeconds": r.DurationSeconds,
		}
		if r.StartDayOfWeek != nil {
			entry["startDayOfWeek"] = *r.StartDayOfWeek
		}
		res = append(res, entry)
	}
	return res
}

func (l *mqlPagerdutyScheduleLayer) users() ([]any, error) {
	return usersByID(l.MqlRuntime, l.userIDs)
}

func (s *mqlPagerdutySchedule) finalScheduleCoveragePercentage() (float64, error) {
	d, err := s.fetchDetail()
	if err != nil {
		return 0, err
	}
	if d.coverage == nil {
		s.FinalScheduleCoveragePercentage.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return *d.coverage, nil
}

func (s *mqlPagerdutySchedule) coverageGaps() ([]any, error) {
	d, err := s.fetchDetail()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(d.gaps))
	for _, g := range d.gaps {
		res = append(res, map[string]any{
			"start": g.start.UTC().Format(time.RFC3339),
			"end":   g.end.UTC().Format(time.RFC3339),
		})
	}
	return res, nil
}

type gap struct {
	start, end time.Time
}

// coverageGaps returns the periods in [since, until) that no rendered entry
// covers. Entries may overlap, extend past the window, or arrive unordered.
// An entry without a user covers nothing; one with an unreadable time is
// skipped.
func coverageGaps(entries []renderedEntry, since, until time.Time) []gap {
	type span struct{ start, end time.Time }
	spans := make([]span, 0, len(entries))
	for _, e := range entries {
		if e.User == nil || e.User.ID == "" {
			continue
		}
		start, end := parseTime(e.Start), parseTime(e.End)
		if start == nil || end == nil || !end.After(*start) {
			continue
		}
		spans = append(spans, span{*start, *end})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start.Before(spans[j].start) })

	var gaps []gap
	cursor := since
	for _, sp := range spans {
		if !sp.end.After(cursor) {
			continue
		}
		if sp.start.After(cursor) {
			end := sp.start
			if end.After(until) {
				end = until
			}
			if end.After(cursor) {
				gaps = append(gaps, gap{cursor, end})
			}
		}
		cursor = sp.end
		if !cursor.Before(until) {
			return gaps
		}
	}
	if cursor.Before(until) {
		gaps = append(gaps, gap{cursor, until})
	}
	return gaps
}
