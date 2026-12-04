// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// createT3CodeStateDB writes a synthetic state database shaped like T3 Code's
// statev2.sqlite after its migrations: projection_projects (005, plus the
// columns later migrations add) and orchestration_v2_projection_threads (055).
func createT3CodeStateDB(t *testing.T, withThreads bool) string {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "statev2.sqlite")
	db, err := sql.Open("sqlite", dbPath)
	require.NoError(t, err)
	defer db.Close()

	_, err = db.Exec(`CREATE TABLE projection_projects (
		project_id TEXT PRIMARY KEY,
		title TEXT NOT NULL,
		workspace_root TEXT NOT NULL,
		default_model TEXT,
		scripts_json TEXT NOT NULL,
		created_at TEXT NOT NULL,
		updated_at TEXT NOT NULL,
		deleted_at TEXT,
		favicon_path TEXT,
		auto_pull INTEGER NOT NULL DEFAULT 0,
		pinned_at TEXT,
		archived_at TEXT,
		tracked_folders_json TEXT NOT NULL DEFAULT '[]'
	)`)
	require.NoError(t, err)
	_, err = db.Exec(`INSERT INTO projection_projects
		(project_id, title, workspace_root, scripts_json, created_at, updated_at, deleted_at, archived_at) VALUES
		('p-api', 'api', '/home/alice/src/api', '[]', '2026-10-01T09:00:00.000Z', '2026-11-20T17:30:00.000Z', NULL, NULL),
		('p-old', 'old', '/home/alice/src/old', '[]', '2026-09-01T09:00:00.000Z', '2026-09-02T09:00:00.000Z', NULL, '2026-09-03T09:00:00.000Z'),
		('p-gone', 'gone', '/home/alice/src/gone', '[]', '2026-08-01T09:00:00.000Z', '2026-08-02T09:00:00.000Z', '2026-08-03T09:00:00.000Z', NULL)`)
	require.NoError(t, err)

	if withThreads {
		_, err = db.Exec(`CREATE TABLE orchestration_v2_projection_threads (
			thread_id TEXT PRIMARY KEY,
			project_id TEXT NOT NULL,
			title TEXT NOT NULL,
			default_provider TEXT NOT NULL,
			runtime_mode TEXT NOT NULL,
			interaction_mode TEXT NOT NULL,
			active_provider_thread_id TEXT,
			created_at TEXT NOT NULL,
			updated_at TEXT NOT NULL,
			archived_at TEXT,
			deleted_at TEXT,
			payload_json TEXT NOT NULL
		)`)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO orchestration_v2_projection_threads
			(thread_id, project_id, title, default_provider, runtime_mode, interaction_mode, created_at, updated_at, deleted_at, payload_json) VALUES
			('t1', 'p-api', 'secret prompt one', 'codex', 'full-access', 'default', 'x', 'x', NULL, '{}'),
			('t2', 'p-api', 'secret prompt two', 'claudeAgent', 'approval-required', 'plan', 'x', 'x', NULL, '{}'),
			('t3', 'p-api', 'secret prompt three', 'codex', 'full-access', 'default', 'x', 'x', NULL, '{}'),
			('t4', 'p-api', 'deleted', 'codex', 'auto', 'default', 'x', 'x', 'x', '{}'),
			('t5', 'p-old', 'old', 'opencode', 'auto', 'default', 'x', 'x', NULL, '{}')`)
		require.NoError(t, err)
	}
	return dbPath
}

func TestReadT3CodeState(t *testing.T) {
	state, err := readT3CodeState(testAfero(), createT3CodeStateDB(t, true))
	require.NoError(t, err)

	require.Len(t, state.projects, 2, "deleted projects are left out")
	old, api := state.projects[0], state.projects[1]

	assert.Equal(t, "p-api", api.id)
	assert.Equal(t, "api", api.title)
	assert.Equal(t, "/home/alice/src/api", api.path)
	assert.False(t, api.archived)
	assert.Equal(t, 3, api.threads, "deleted threads are not counted")
	assert.Equal(t, map[string]int{"full-access": 2, "approval-required": 1}, api.runtimeModes)
	assert.Equal(t, "2026-10-01T09:00:00.000Z", api.createdAt)

	assert.Equal(t, "p-old", old.id)
	assert.True(t, old.archived)
	assert.Equal(t, 1, old.threads)

	assert.Equal(t, map[string]int{"codex": 2, "claudeAgent": 1, "opencode": 1}, state.threadsByProvider)
}

func TestReadT3CodeStateWithoutThreadsTable(t *testing.T) {
	state, err := readT3CodeState(testAfero(), createT3CodeStateDB(t, false))
	require.NoError(t, err)
	require.Len(t, state.projects, 2)
	assert.Equal(t, 0, state.projects[1].threads)
	assert.Empty(t, state.threadsByProvider)
}

func TestReadT3CodeStateMissing(t *testing.T) {
	state, err := readT3CodeState(testAfero(), filepath.Join(t.TempDir(), "statev2.sqlite"))
	require.NoError(t, err)
	assert.Empty(t, state.projects)
}

func TestT3CodeAgents(t *testing.T) {
	off := false
	s := t3CodeSettings{ProviderInstances: map[string]t3CodeProviderInstance{
		"codex-work":  {Driver: "codex", DisplayName: "Codex (work)"},
		"claudeAgent": {Driver: "claudeAgent", Enabled: &off},
	}}
	got := t3CodeAgents(s, map[string]int{"codex-work": 4, "codex": 1, "opencode": 2})

	assert.Equal(t, []t3CodeAgent{
		{id: "claudeAgent", driver: "claudeAgent", enabled: false},
		{id: "codex", driver: "codex", enabled: true, threads: 1},
		{id: "codex-work", driver: "codex", displayName: "Codex (work)", enabled: true, threads: 4},
		{id: "opencode", driver: "opencode", enabled: true, threads: 2},
	}, got)
}

func t3CodeResource(t *testing.T, mockFS afero.Fs) *mqlT3code {
	return &mqlT3code{
		MqlRuntime: memFSRuntime(t, mockFS),
		ConfigPath: plugin.TValue[string]{Data: "/home/alice/.t3", State: plugin.StateIsSet},
	}
}

func TestT3CodeSettingsDefaults(t *testing.T) {
	// No settings.json: the app's own defaults apply.
	r := t3CodeResource(t, afero.NewMemMapFs())

	mode, err := r.defaultRuntimeMode()
	require.NoError(t, err)
	assert.Equal(t, "full-access", mode)
	browser, err := r.agentBrowserAccess()
	require.NoError(t, err)
	assert.True(t, browser)
	tunnel, err := r.previewTunnel()
	require.NoError(t, err)
	assert.True(t, tunnel)
	guests, err := r.guestSharing()
	require.NoError(t, err)
	assert.False(t, guests)
}

func TestT3CodeSettings(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	writeMemFSFile(t, mockFS, "/home/alice/.t3/userdata/settings.json", []byte(`{
		"defaultRuntimeMode": "approval-required",
		"enableAgentBrowserAccess": false,
		"enablePreviewTunnel": false,
		"guestSharingEnabled": true,
		"cloudSpeechCredentials": {"openai": "sk-not-read"},
		"providerInstances": {"codex": {"driver": "codex", "config": {"apiKey": "not-read"}}}
	}`))
	db, err := os.ReadFile(createT3CodeStateDB(t, true))
	require.NoError(t, err)
	writeMemFSFile(t, mockFS, "/home/alice/.t3/userdata/statev2.sqlite", db)
	r := t3CodeResource(t, mockFS)

	mode, err := r.defaultRuntimeMode()
	require.NoError(t, err)
	assert.Equal(t, "approval-required", mode)
	browser, err := r.agentBrowserAccess()
	require.NoError(t, err)
	assert.False(t, browser)
	tunnel, err := r.previewTunnel()
	require.NoError(t, err)
	assert.False(t, tunnel)
	guests, err := r.guestSharing()
	require.NoError(t, err)
	assert.True(t, guests)

	claude, err := r.usesDriver(t3CodeDriverClaude)
	require.NoError(t, err)
	assert.True(t, claude, "a thread runs the Claude Code driver")
	codex, err := r.usesDriver(t3CodeDriverCodex)
	require.NoError(t, err)
	assert.True(t, codex)
	cursor, err := r.usesDriver("cursor")
	require.NoError(t, err)
	assert.False(t, cursor)
}

func TestParseT3CodeTime(t *testing.T) {
	got := parseT3CodeTime("2026-10-01T09:00:00.000Z")
	require.NotNil(t, got)
	assert.Equal(t, 2026, got.Year())
	assert.Nil(t, parseT3CodeTime(""))
	assert.Nil(t, parseT3CodeTime("yesterday"))
}

// A database from the scanned machine is untrusted: a view planted under a
// table name the reader expects must be skipped, never run.
func TestReadT3CodeStateSkipsViews(t *testing.T) {
	t.Run("projects", func(t *testing.T) {
		dbPath := filepath.Join(t.TempDir(), "statev2.sqlite")
		db, err := sql.Open("sqlite", dbPath)
		require.NoError(t, err)
		_, err = db.Exec(`CREATE VIEW projection_projects AS
			SELECT 'p' AS project_id, 't' AS title, '/x' AS workspace_root,
			       '' AS created_at, '' AS updated_at, NULL AS archived_at, NULL AS deleted_at`)
		require.NoError(t, err)
		require.NoError(t, db.Close())

		state, err := readT3CodeState(testAfero(), dbPath)
		require.NoError(t, err)
		assert.Empty(t, state.projects)
	})

	t.Run("threads", func(t *testing.T) {
		dbPath := createT3CodeStateDB(t, false)
		db, err := sql.Open("sqlite", dbPath)
		require.NoError(t, err)
		_, err = db.Exec(`CREATE VIEW orchestration_v2_projection_threads AS
			SELECT 'p-api' AS project_id, 'codex' AS default_provider,
			       'full-access' AS runtime_mode, NULL AS deleted_at`)
		require.NoError(t, err)
		require.NoError(t, db.Close())

		state, err := readT3CodeState(testAfero(), dbPath)
		require.NoError(t, err)
		require.Len(t, state.projects, 2, "projects are still read")
		assert.Equal(t, 0, state.projects[1].threads)
		assert.Empty(t, state.threadsByProvider)
	})
}

// t3CodeDBWith creates a database from the given statements.
func t3CodeDBWith(t *testing.T, stmts ...string) string {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "statev2.sqlite")
	db, err := sql.Open("sqlite", dbPath)
	require.NoError(t, err)
	for _, s := range stmts {
		_, err = db.Exec(s)
		require.NoError(t, err, s)
	}
	require.NoError(t, db.Close())
	return dbPath
}

const t3CodeProjectsInsert = `INSERT INTO projection_projects
	(project_id, title, workspace_root, created_at, updated_at) VALUES
	('p', 't', '/home/alice/src/p', '2026-10-01T09:00:00.000Z', '2026-10-01T09:00:00.000Z')`

func TestReadT3CodeStateSkipsGeneratedColumns(t *testing.T) {
	dbPath := t3CodeDBWith(t,
		`CREATE TABLE projection_projects (project_id TEXT, title TEXT, workspace_root TEXT,
			created_at TEXT, updated_at TEXT, archived_at TEXT, deleted_at TEXT,
			shout TEXT GENERATED ALWAYS AS (upper(title)) VIRTUAL)`,
		t3CodeProjectsInsert)

	state, err := readT3CodeState(testAfero(), dbPath)
	require.NoError(t, err)
	assert.Empty(t, state.projects)
}

func TestReadT3CodeStateSkipsVirtualTables(t *testing.T) {
	dbPath := t3CodeDBWith(t,
		`CREATE VIRTUAL TABLE projection_projects USING fts5(project_id, title, workspace_root,
			created_at, updated_at, archived_at, deleted_at)`,
		t3CodeProjectsInsert)

	state, err := readT3CodeState(testAfero(), dbPath)
	require.NoError(t, err)
	assert.Empty(t, state.projects)
}

func TestReadT3CodeStateRejectsOversizedValues(t *testing.T) {
	long := strings.Repeat("a", t3CodeMaxValueLen+1)

	t.Run("projects", func(t *testing.T) {
		dbPath := t3CodeDBWith(t,
			`CREATE TABLE projection_projects (project_id TEXT, title TEXT, workspace_root TEXT,
				created_at TEXT, updated_at TEXT, archived_at TEXT, deleted_at TEXT)`,
			t3CodeProjectsInsert,
			`INSERT INTO projection_projects (project_id, title, workspace_root, created_at, updated_at)
				VALUES ('big', '`+long+`', '/home/alice/src/big', '', '')`)

		state, err := readT3CodeState(testAfero(), dbPath)
		require.ErrorContains(t, err, "projection_projects")
		assert.Empty(t, state.projects, "no partial result")
	})

	t.Run("threads", func(t *testing.T) {
		dbPath := createT3CodeStateDB(t, true)
		db, err := sql.Open("sqlite", dbPath)
		require.NoError(t, err)
		_, err = db.Exec(`INSERT INTO orchestration_v2_projection_threads
			(thread_id, project_id, title, default_provider, runtime_mode, interaction_mode, created_at, updated_at, payload_json)
			VALUES ('big', 'p-api', 't', 'codex', '` + long + `', 'default', 'x', 'x', '{}')`)
		require.NoError(t, err)
		require.NoError(t, db.Close())

		_, err = readT3CodeState(testAfero(), dbPath)
		require.ErrorContains(t, err, "orchestration_v2_projection_threads")
	})
}

func TestT3CodeSettingsErrorIsNotADefault(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	writeMemFSFile(t, mockFS, "/home/alice/.t3/userdata/settings.json", []byte(`{not json`))
	r := t3CodeResource(t, mockFS)

	mode, err := r.defaultRuntimeMode()
	require.Error(t, err)
	assert.Empty(t, mode)
	browser, err := r.agentBrowserAccess()
	require.Error(t, err)
	assert.False(t, browser, "no default alongside an error")
	tunnel, err := r.previewTunnel()
	require.Error(t, err)
	assert.False(t, tunnel)
}

// The stored CREATE text is the scanned file's to write, so a virtual table
// whose sql no longer reads "CREATE VIRTUAL TABLE" (here a newline in place of
// the first space, which SQLite still loads) must still be rejected.
func TestReadT3CodeStateSkipsDisguisedVirtualTables(t *testing.T) {
	dbPath := t3CodeDBWith(t,
		`CREATE VIRTUAL TABLE projection_projects USING fts5(project_id, title, workspace_root,
			created_at, updated_at, archived_at, deleted_at)`,
		t3CodeProjectsInsert,
		`PRAGMA writable_schema = ON`,
		`UPDATE sqlite_master SET sql = 'CREATE' || char(10) || substr(sql, 8) WHERE name = 'projection_projects'`,
		`PRAGMA writable_schema = OFF`)

	db, err := sql.Open("sqlite", dbPath)
	require.NoError(t, err)
	var textMatch int
	require.NoError(t, db.QueryRow(`SELECT count(*) FROM sqlite_master
		WHERE name = 'projection_projects' AND upper(sql) LIKE 'CREATE VIRTUAL TABLE%'`).Scan(&textMatch))
	require.NoError(t, db.Close())
	require.Zero(t, textMatch, "the disguise must defeat a text match")

	state, err := readT3CodeState(testAfero(), dbPath)
	require.NoError(t, err)
	assert.Empty(t, state.projects)
}
