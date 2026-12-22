// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"
	"time"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func utcTime(t *testing.T, s string) *time.Time {
	t.Helper()
	parsed, err := time.Parse(time.RFC3339, s)
	require.NoError(t, err)
	parsed = parsed.UTC()
	return &parsed
}

// inUTC makes the times of tasks comparable: a parsed one keeps its offset.
func inUTC(tasks []aiScheduledTask) []aiScheduledTask {
	for i := range tasks {
		for _, at := range []**time.Time{&tasks[i].lastRunAt, &tasks[i].nextRunAt} {
			if *at != nil {
				utc := (*at).UTC()
				*at = &utc
			}
		}
	}
	return tasks
}

const testPromptText = "read the finance inbox"

// Synthetic: ScheduledJob records as crates/goose/src/scheduler/common.rs
// serializes them.
func TestAiHomeGooseTasks(t *testing.T) {
	content := []byte(`[{"id":"nightly","source":"/r/nightly.yaml","cron":"0 0 2 * * *","last_run":"2026-12-01T02:00:00.123Z",
		"currently_running":false,"paused":false,"parameters":[["token","s3cret"]]},
		{"id":"held","source":"/r/held.yaml","cron":"0 0 3 * * *","last_run":null,"paused":true}]`)
	for osFamily, path := range map[string]string{
		"linux":   "/home/alice/.local/share/goose/schedule.json",
		"windows": `C:\Users\alice\AppData\Roaming\Block\goose\data\schedule.json`,
	} {
		t.Run(osFamily, func(t *testing.T) {
			fs := afero.NewMemMapFs()
			require.NoError(t, afero.WriteFile(fs, path, content, 0o644))
			home := "/home/alice"
			if osFamily == "windows" {
				home = `C:\Users\alice`
			}
			h := testAiHome(fs, osFamily, home)
			tasks := h.gooseTasks()
			require.Len(t, tasks, 2)
			assert.Equal(t, "nightly", tasks[0].id)
			assert.Equal(t, "0 0 2 * * *", tasks[0].schedule)
			assert.True(t, tasks[0].enabled)
			assert.Equal(t, 2026, tasks[0].lastRunAt.Year())
			assert.Equal(t, path, tasks[0].configPath)
			assert.False(t, tasks[1].enabled)
			assert.Nil(t, tasks[1].lastRunAt)
		})
	}
}

// Synthetic: rows as OpenClaw's src/cron/store/row-codec.ts writes them.
func TestAiHomeOpenclawTasks(t *testing.T) {
	const path = "/home/alice/.openclaw/state/openclaw.sqlite"
	insert := func(store, id string, enabled int, job, state string) string {
		return fmt.Sprintf("INSERT INTO cron_jobs VALUES ('%s', '%s', '%s', %d, '%s', '%s')", store, id, testPromptText, enabled, job, state)
	}
	fs := afero.NewMemMapFs()
	for p, content := range ollamaAppDB(t, path,
		"CREATE TABLE cron_jobs (store_key TEXT NOT NULL, job_id TEXT NOT NULL, name TEXT NOT NULL, enabled INTEGER NOT NULL, job_json TEXT NOT NULL, state_json TEXT NOT NULL, PRIMARY KEY (store_key, job_id)) STRICT",
		insert("s1", "j1", 1, `{"schedule":{"kind":"cron","expr":"0 9 * * 1"},"payload":{"message":"`+testPromptText+`"}}`, `{"lastRunAtMs":1764579600000,"nextRunAtMs":1765184400000}`),
		insert("s2", "j1", 0, `{"schedule":{"kind":"every","everyMs":5400000}}`, `{}`),
		insert("s1", "j2", 1, `{"schedule":{"kind":"at","at":"2027-01-01T00:00:00Z"}}`, `{}`),
		insert("s1", "j3", 1, `{"schedule":{"kind":"stream","command":["tail","-f","/secret"]}}`, `{}`),
		insert("s1", "j4", 1, `not json`, `{}`),
	) {
		writeMemFSFile(t, fs, p, []byte(content))
	}
	// the file older releases used is not read next to the database
	writeMemFSFile(t, fs, "/home/alice/.openclaw/cron/jobs.json", []byte(`{"jobs":[{"id":"migrated"}]}`))

	h := testAiHome(fs, "linux", "/home/alice")
	byKey := map[string]aiScheduledTask{}
	for _, task := range h.openclawTasks() {
		assert.Empty(t, task.name)
		assert.Equal(t, path, task.configPath)
		byKey[task.store+"/"+task.id] = task
	}
	require.Len(t, byKey, 5)
	assert.Empty(t, h.unreadable)
	assert.Equal(t, "0 9 * * 1", byKey["s1/j1"].schedule)
	assert.Equal(t, time.UnixMilli(1764579600000).UTC(), *byKey["s1/j1"].lastRunAt)
	assert.Equal(t, time.UnixMilli(1765184400000).UTC(), *byKey["s1/j1"].nextRunAt)
	assert.Equal(t, "every 1h30m0s", byKey["s2/j1"].schedule)
	assert.False(t, byKey["s2/j1"].enabled)
	assert.Nil(t, byKey["s2/j1"].lastRunAt)
	assert.Equal(t, "at 2027-01-01T00:00:00Z", byKey["s1/j2"].schedule)
	assert.Empty(t, byKey["s1/j3"].schedule, "a stream schedule holds a command, not a time")
	assert.Empty(t, byKey["s1/j4"].schedule)
	assert.True(t, byKey["s1/j4"].enabled)
}

// Synthetic: jobs.json of an OpenClaw release before the state database.
func TestAiHomeOpenclawLegacyTasks(t *testing.T) {
	const path = "/home/alice/.openclaw/cron/jobs.json"
	fs := afero.NewMemMapFs()
	writeMemFSFile(t, fs, path, []byte(`{"version":1,"jobs":[
		{"id":"j1","name":"`+testPromptText+`","schedule":{"kind":"cron","expr":"0 9 * * *"},"state":{"nextRunAtMs":1765184400000}},
		{"jobId":"j2","enabled":false,"schedule":{"kind":"at","atMs":1765184400000}}]}`))
	h := testAiHome(fs, "linux", "/home/alice")
	next := time.UnixMilli(1765184400000).UTC()
	assert.Equal(t, []aiScheduledTask{
		{tool: "openclaw", id: "j1", schedule: "0 9 * * *", enabled: true, nextRunAt: &next, configPath: path},
		{tool: "openclaw", id: "j2", schedule: "at 2025-12-08T09:00:00Z", configPath: path},
	}, h.openclawTasks())
}

// Synthetic: jobs as Hermes Agent's cron/jobs.py saves them, in the default
// profile and in a named one.
func TestAiHomeHermesTasks(t *testing.T) {
	fs := afero.NewMemMapFs()
	writeMemFSFile(t, fs, "/home/alice/.hermes/cron/jobs.json", []byte(`{"jobs":[
		{"id":"a1","name":"`+testPromptText+`","prompt":"`+testPromptText+`","schedule":{"kind":"cron","expr":"0 4 * * *","display":"0 4 * * *"},
		 "enabled":true,"state":"scheduled","paused_at":null,"next_run_at":"2026-12-02T04:00:00+01:00","last_run_at":null,"workdir":"/srv/app"},
		{"id":"a2","schedule":{"kind":"interval","minutes":30},"enabled":true,"state":"paused"},
		{"id":"a3","schedule":{"kind":"once","run_at":"2027-01-01T00:00:00+00:00"},"enabled":false}]}`))
	writeMemFSFile(t, fs, "/home/alice/.hermes/profiles/coder/cron/jobs.json", []byte(`{"jobs":[{"id":"a1","schedule":{"kind":"cron","expr":"5 5 * * *"},"enabled":true}]}`))
	writeMemFSFile(t, fs, "/home/alice/.hermes/profiles/broken/cron/jobs.json", []byte(`{"jobs":`))

	h := testAiHome(fs, "linux", "/home/alice")
	const path, coder = "/home/alice/.hermes/cron/jobs.json", "/home/alice/.hermes/profiles/coder/cron/jobs.json"
	assert.Equal(t, []aiScheduledTask{
		{tool: "hermes", id: "a1", schedule: "0 4 * * *", enabled: true, nextRunAt: utcTime(t, "2026-12-02T03:00:00Z"), workingDirectory: "/srv/app", configPath: path},
		{tool: "hermes", id: "a2", schedule: "every 30m0s", configPath: path},
		{tool: "hermes", id: "a3", schedule: "at 2027-01-01T00:00:00+00:00", configPath: path},
		{tool: "hermes", id: "a1", schedule: "5 5 * * *", enabled: true, configPath: coder},
	}, inUTC(h.hermesTasks()))
	assert.Equal(t, []string{"/home/alice/.hermes/profiles/broken/cron/jobs.json"}, h.unreadable)
}

// Synthetic: cron_specs rows of Cline's cron-schema.ts.
func TestAiHomeClineTasks(t *testing.T) {
	const path = "/home/alice/.cline/data/db/cron.db"
	fs := afero.NewMemMapFs()
	for p, content := range ollamaAppDB(t, path,
		"CREATE TABLE cron_specs (spec_id TEXT PRIMARY KEY, title TEXT NOT NULL, prompt TEXT, enabled INTEGER, removed INTEGER, workspace_root TEXT, schedule_expr TEXT, last_run_at TEXT, next_run_at TEXT)",
		"INSERT INTO cron_specs VALUES ('s1', 'Daily review', '"+testPromptText+"', 1, 0, '/srv/app', '0 9 * * *', '2026-12-01T09:00:00.000Z', NULL)",
		"INSERT INTO cron_specs VALUES ('s2', 'On PR', '"+testPromptText+"', 0, 0, '/srv/app', NULL, NULL, NULL)",
		"INSERT INTO cron_specs VALUES ('s3', 'Deleted', '', 0, 1, '', '', NULL, NULL)",
	) {
		writeMemFSFile(t, fs, p, []byte(content))
	}
	h := testAiHome(fs, "linux", "/home/alice")
	assert.Equal(t, []aiScheduledTask{
		{tool: "cline", id: "s1", name: "Daily review", schedule: "0 9 * * *", enabled: true, lastRunAt: utcTime(t, "2026-12-01T09:00:00Z"), workingDirectory: "/srv/app", configPath: path},
		{tool: "cline", id: "s2", name: "On PR", workingDirectory: "/srv/app", configPath: path},
	}, inUTC(h.clineTasks()))
}

// Synthetic: a database that is not one is counted, and other tools' tasks
// and other users' are still reported.
func TestAiScheduledTasksAcrossUsers(t *testing.T) {
	fs := afero.NewMemMapFs()
	job := []byte(`[{"id":"nightly","cron":"0 0 2 * * *"},{"id":"nightly","cron":"0 0 3 * * *"}]`)
	writeMemFSFile(t, fs, "/home/alice/.local/share/goose/schedule.json", job)
	writeMemFSFile(t, fs, "/home/bob/.local/share/goose/schedule.json", job)
	writeMemFSFile(t, fs, "/home/bob/.cline/data/db/cron.db", []byte("not a database, but long enough to be read as one"))

	// FreeBSD and other systems have no OS family of their own
	runtime := memFSRuntime(t, fs)
	bob := testHomeUser("bob", 1001)
	seedUsersCache(t, runtime, testHomeUser("alice", 1000), bob)
	raw, err := CreateResource(runtime, "ai", nil)
	require.NoError(t, err)
	tasks := raw.(*mqlAi).GetScheduledTasks()
	require.NoError(t, tasks.Error)
	require.Len(t, tasks.Data, 4)
	seen := map[string]string{}
	for _, entry := range tasks.Data {
		task := entry.(*mqlAiScheduledTask)
		seen[task.MqlID()] = task.Schedule.Data
	}
	assert.Len(t, seen, 4, "a repeated id keeps its own row")
	assert.Same(t, bob, tasks.Data[3].(*mqlAiScheduledTask).GetUser().Data)
	assert.Equal(t, []any{"/home/bob/.cline/data/db/cron.db"}, raw.(*mqlAi).GetUnreadableScheduleFiles().Data)
}
