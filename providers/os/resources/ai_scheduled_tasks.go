// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"time"

	"go.mondoo.com/mql/llx"
)

// aiScheduledTask is one job of an AI tool's own scheduler. It has no field
// for what the job is told to do: prompts, scripts, parameters and messages
// are not read.
type aiScheduledTask struct {
	tool string
	// store tells tasks of one file apart that share an id
	store            string
	id               string
	name             string
	schedule         string
	enabled          bool
	lastRunAt        *time.Time
	nextRunAt        *time.Time
	workingDirectory string
	configPath       string
	owner            targetUser
}

// scheduledTasks returns the scheduled jobs of every tool in the home.
func (h *aiHome) scheduledTasks() []aiScheduledTask {
	return slices.Concat(h.gooseTasks(), h.openclawTasks(), h.hermesTasks(), h.clineTasks())
}

// gooseDataDir returns Goose's data directory relative to the user's home,
// resolved like its configuration directory (see gooseConfigDir).
func gooseDataDir(osFamily string) string {
	if osFamily == "windows" {
		return `AppData\Roaming\Block\goose\data`
	}
	return ".local/share/goose"
}

// gooseTasks reads the job list of Goose's scheduler, a JSON array
// (ScheduledJob in crates/goose/src/scheduler/common.rs).
func (h *aiHome) gooseTasks() []aiScheduledTask {
	path := h.path(gooseDataDir(h.osFamily), "schedule.json")
	var jobs []struct {
		ID      string `json:"id"`
		Cron    string `json:"cron"`
		LastRun string `json:"last_run"`
		Paused  bool   `json:"paused"`
	}
	if !h.readJSON(path, &jobs) {
		return nil
	}
	var res []aiScheduledTask
	for _, job := range jobs {
		res = append(res, aiScheduledTask{
			tool: "goose", id: job.ID, schedule: job.Cron, enabled: !job.Paused,
			lastRunAt: parseRFC3339Ptr(job.LastRun), configPath: path,
		})
	}
	return res
}

// openclawJob is a job of OpenClaw's jobs.json, which releases before the
// SQLite state database wrote.
type openclawJob struct {
	ID       string `json:"id"`
	JobID    string `json:"jobId"`
	Enabled  *bool  `json:"enabled"`
	Schedule struct {
		Kind    string      `json:"kind"`
		Expr    string      `json:"expr"`
		EveryMs json.Number `json:"everyMs"`
		At      string      `json:"at"`
		AtMs    json.Number `json:"atMs"`
	} `json:"schedule"`
	State struct {
		LastRunAtMs json.Number `json:"lastRunAtMs"`
		NextRunAtMs json.Number `json:"nextRunAtMs"`
	} `json:"state"`
}

// openclawTasks reads the cron_jobs table of OpenClaw's state database
// (src/state/openclaw-state-schema.sql), or jobs.json where there is no such
// table. OpenClaw names a job after the first line of its message when it was
// given no name, and does not record which of the two a name is, so names are
// not reported.
func (h *aiHome) openclawTasks() []aiScheduledTask {
	path := h.path(".openclaw/state/openclaw.sqlite")
	failed := len(h.unreadable)
	rows, found := h.readSQLite(path, "cron_jobs", []untrustedSQLiteColumn{
		{name: "store_key"}, {name: "job_id"}, {name: "enabled"},
		{name: "job_json", jsonPath: "$.schedule.kind"},
		{name: "job_json", jsonPath: "$.schedule.expr"},
		{name: "job_json", jsonPath: "$.schedule.everyMs"},
		{name: "job_json", jsonPath: "$.schedule.at"},
		{name: "state_json", jsonPath: "$.lastRunAtMs"},
		{name: "state_json", jsonPath: "$.nextRunAtMs"},
	})
	if len(h.unreadable) > failed {
		// jobs.json may hold jobs from before the database
		return nil
	}
	var res []aiScheduledTask
	if found {
		for _, row := range rows {
			res = append(res, aiScheduledTask{
				tool: "openclaw", store: row["store_key"], id: row["job_id"], enabled: row["enabled"] == "1",
				schedule: openclawSchedule(row["job_json.schedule.kind"], row["job_json.schedule.expr"],
					row["job_json.schedule.everyMs"], row["job_json.schedule.at"]),
				lastRunAt: unixMsPtr(row["state_json.lastRunAtMs"]), nextRunAt: unixMsPtr(row["state_json.nextRunAtMs"]),
				configPath: path,
			})
		}
		return res
	}

	path = h.path(".openclaw/cron/jobs.json")
	var file struct {
		Jobs []openclawJob `json:"jobs"`
	}
	if !h.readJSON(path, &file) {
		return nil
	}
	for _, job := range file.Jobs {
		id := job.ID
		if id == "" {
			id = job.JobID
		}
		at := job.Schedule.At
		if t := unixMsPtr(job.Schedule.AtMs.String()); at == "" && t != nil {
			at = t.Format(time.RFC3339)
		}
		res = append(res, aiScheduledTask{
			tool: "openclaw", id: id, enabled: job.Enabled == nil || *job.Enabled,
			schedule:  openclawSchedule(job.Schedule.Kind, job.Schedule.Expr, job.Schedule.EveryMs.String(), at),
			lastRunAt: unixMsPtr(job.State.LastRunAtMs.String()), nextRunAt: unixMsPtr(job.State.NextRunAtMs.String()),
			configPath: path,
		})
	}
	return res
}

// openclawSchedule spells a schedule as text. The kinds that wait for a
// command or an event have no time and give "".
func openclawSchedule(kind, expr, everyMs, at string) string {
	switch kind {
	case "cron":
		return expr
	case "every":
		if ms, err := strconv.ParseInt(everyMs, 10, 64); err == nil && ms > 0 {
			return "every " + (time.Duration(ms) * time.Millisecond).String()
		}
	case "at":
		if at != "" {
			return "at " + at
		}
	}
	return ""
}

// unixMsPtr parses a count of milliseconds since the epoch, nil when it is
// absent, malformed or not positive.
func unixMsPtr(s string) *time.Time {
	ms, err := strconv.ParseInt(s, 10, 64)
	if err != nil || ms <= 0 {
		return nil
	}
	t := time.UnixMilli(ms).UTC()
	return &t
}

// hermesJob is a job of Hermes Agent's cron/jobs.json (cron/jobs.py).
type hermesJob struct {
	ID       string         `json:"id"`
	Schedule hermesSchedule `json:"schedule"`
	Enabled  *bool          `json:"enabled"`
	State    string         `json:"state"`
	PausedAt string         `json:"paused_at"`
	LastRun  string         `json:"last_run_at"`
	NextRun  string         `json:"next_run_at"`
	Workdir  string         `json:"workdir"`
}

type hermesSchedule struct {
	Kind    string      `json:"kind"`
	Expr    string      `json:"expr"`
	Minutes json.Number `json:"minutes"`
	RunAt   string      `json:"run_at"`
}

func (s hermesSchedule) String() string {
	switch s.Kind {
	case "cron":
		return s.Expr
	case "interval":
		if m, err := s.Minutes.Int64(); err == nil && m > 0 {
			return "every " + (time.Duration(m) * time.Minute).String()
		}
	case "once":
		if s.RunAt != "" {
			return "at " + s.RunAt
		}
	}
	return ""
}

// hermesTasks reads the jobs of Hermes Agent's default profile and of each
// named one, which has a home of its own in profiles. Hermes names a job
// after the start of its prompt when it was given no name, and does not
// record which of the two a name is, so names are not reported.
func (h *aiHome) hermesTasks() []aiScheduledTask {
	files := []string{h.path(".hermes/cron/jobs.json")}
	profiles := h.path(".hermes/profiles")
	entries, err := listSubdirsAfero(h.afs, profiles)
	if err != nil && !isAbsentPath(err) {
		h.fail(profiles, err)
	}
	for _, e := range entries {
		files = append(files, targetPathJoin(h.osFamily, e.path, "cron/jobs.json"))
	}

	var res []aiScheduledTask
	for _, path := range files {
		var file struct {
			Jobs []hermesJob `json:"jobs"`
		}
		if !h.readJSON(path, &file) {
			continue
		}
		for _, job := range file.Jobs {
			res = append(res, aiScheduledTask{
				tool: "hermes", id: job.ID, schedule: job.Schedule.String(),
				// a job runs only when it is enabled and carries no pause mark
				enabled:   (job.Enabled == nil || *job.Enabled) && job.State != "paused" && job.PausedAt == "",
				lastRunAt: parseRFC3339Ptr(job.LastRun), nextRunAt: parseRFC3339Ptr(job.NextRun),
				workingDirectory: job.Workdir, configPath: path,
			})
		}
	}
	return res
}

// clineTasks reads the cron_specs table of Cline's cron.db
// (sdk/packages/core/src/cron/store/cron-schema.ts). Cline keeps a spec whose
// file was deleted, marked as removed. A title is the one the user gave or
// the spec's id.
func (h *aiHome) clineTasks() []aiScheduledTask {
	path := h.path(".cline/data/db/cron.db")
	rows, _ := h.readSQLite(path, "cron_specs", []untrustedSQLiteColumn{
		{name: "spec_id"}, {name: "title"}, {name: "schedule_expr"}, {name: "enabled"},
		{name: "removed"}, {name: "last_run_at"}, {name: "next_run_at"}, {name: "workspace_root"},
	})
	var res []aiScheduledTask
	for _, row := range rows {
		if row["removed"] == "1" {
			continue
		}
		res = append(res, aiScheduledTask{
			tool: "cline", id: row["spec_id"], name: row["title"], schedule: row["schedule_expr"],
			enabled: row["enabled"] == "1", lastRunAt: parseRFC3339Ptr(row["last_run_at"]),
			nextRunAt: parseRFC3339Ptr(row["next_run_at"]), workingDirectory: row["workspace_root"],
			configPath: path,
		})
	}
	return res
}

func (a *mqlAi) loadScheduledTasks() error {
	a.schedulesOnce.Do(func() {
		a.scheduleFails, a.schedulesErr = eachAiHome(a.MqlRuntime, func(u targetUser, h *aiHome) {
			for _, task := range h.scheduledTasks() {
				task.owner = u
				a.scheduleList = append(a.scheduleList, task)
			}
		})
	})
	return a.schedulesErr
}

func (a *mqlAi) scheduledTasks() ([]any, error) {
	if err := a.loadScheduledTasks(); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(a.scheduleList))
	ids := map[string]int{}
	for _, task := range a.scheduleList {
		id := aiChildID("ai.scheduledTask", task.configPath, task.tool, task.store, task.id)
		// a hand-edited file can repeat an id or leave it out
		ids[id]++
		if n := ids[id]; n > 1 {
			id += fmt.Sprintf("#%d", n)
		}
		r, err := CreateResource(a.MqlRuntime, "ai.scheduledTask", map[string]*llx.RawData{
			"__id":             llx.StringData(id),
			"tool":             llx.StringData(task.tool),
			"id":               optString(task.id),
			"name":             optString(task.name),
			"schedule":         optString(task.schedule),
			"enabled":          llx.BoolData(task.enabled),
			"lastRunAt":        llx.TimeDataPtr(task.lastRunAt),
			"nextRunAt":        llx.TimeDataPtr(task.nextRunAt),
			"workingDirectory": optString(task.workingDirectory),
			"configPath":       llx.StringData(task.configPath),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlAiScheduledTask).owner = task.owner
		res = append(res, r)
	}
	return res, nil
}

func (a *mqlAi) unreadableScheduleFiles() ([]any, error) {
	if err := a.loadScheduledTasks(); err != nil {
		return nil, err
	}
	return llx.TArr2Raw(a.scheduleFails), nil
}

type mqlAiScheduledTaskInternal struct {
	owner targetUser
}

func (t *mqlAiScheduledTask) user() (*mqlUser, error) {
	return targetUserAccount(t.MqlRuntime, t.owner, &t.User)
}
