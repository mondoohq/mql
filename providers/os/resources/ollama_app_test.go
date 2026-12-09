// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"database/sql"
	"os"
	"path"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/resources/ollama"
	"go.mondoo.com/mql/utils/syncx"
)

// ollamaAppSettingsTable is the settings table the Ollama app creates
// (app/store/database.go, schema version 19, ollama/ollama@3c4ad494).
const ollamaAppSettingsTable = `CREATE TABLE IF NOT EXISTS settings (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	device_id TEXT NOT NULL DEFAULT '',
	has_completed_first_run BOOLEAN NOT NULL DEFAULT 0,
	expose BOOLEAN NOT NULL DEFAULT 0,
	survey BOOLEAN NOT NULL DEFAULT TRUE,
	browser BOOLEAN NOT NULL DEFAULT 0,
	models TEXT NOT NULL DEFAULT '',
	agent BOOLEAN NOT NULL DEFAULT 0,
	tools BOOLEAN NOT NULL DEFAULT 0,
	working_dir TEXT NOT NULL DEFAULT '',
	context_length INTEGER NOT NULL DEFAULT 0,
	window_width INTEGER NOT NULL DEFAULT 0,
	window_height INTEGER NOT NULL DEFAULT 0,
	config_migrated BOOLEAN NOT NULL DEFAULT 0,
	airplane_mode BOOLEAN NOT NULL DEFAULT 0,
	turbo_enabled BOOLEAN NOT NULL DEFAULT 0,
	websearch_enabled BOOLEAN NOT NULL DEFAULT 0,
	selected_model TEXT NOT NULL DEFAULT '',
	sidebar_open BOOLEAN NOT NULL DEFAULT 0,
	last_home_view TEXT NOT NULL DEFAULT 'chat',
	onboarding_version INTEGER NOT NULL DEFAULT 0,
	think_enabled BOOLEAN NOT NULL DEFAULT 0,
	think_level TEXT NOT NULL DEFAULT '',
	cloud_setting_migrated BOOLEAN NOT NULL DEFAULT 0,
	remote TEXT NOT NULL DEFAULT '',
	auto_update_enabled BOOLEAN NOT NULL DEFAULT 1,
	claude_desktop_used BOOLEAN NOT NULL DEFAULT 0,
	codex_desktop_used BOOLEAN NOT NULL DEFAULT 0,
	schema_version INTEGER NOT NULL DEFAULT 19
);
INSERT OR IGNORE INTO settings (id) VALUES (1);`

// ollamaAppDB builds an app database the way the app leaves it while it
// runs: in WAL mode, with the latest commits still in the log. It returns
// the database and its log, keyed by the names next to dbPath.
func ollamaAppDB(t *testing.T, dbPath string, stmts ...string) map[string]string {
	t.Helper()
	local := filepath.Join(t.TempDir(), "db.sqlite")
	db, err := sql.Open("sqlite", "file:"+local+"?_pragma=journal_mode(WAL)")
	require.NoError(t, err)
	db.SetMaxOpenConns(1)
	for _, s := range stmts {
		_, err := db.Exec(s)
		require.NoError(t, err)
	}
	files := map[string]string{}
	for _, suffix := range []string{"", "-wal"} {
		data, err := os.ReadFile(local + suffix)
		require.NoError(t, err)
		files[dbPath+suffix] = string(data)
	}
	require.NoError(t, db.Close())
	return files
}

const ollamaAppDBPath = "/Users/admin/Library/Application Support/Ollama/db.sqlite"

// ollamaAppRuntime is a live macOS connection that runs commands.
func ollamaAppRuntime(t *testing.T, files map[string]string, commands map[string]*mock.Command) *plugin.Runtime {
	t.Helper()
	mockFiles := map[string]*mock.MockFileData{}
	for p, content := range files {
		mockFiles[p] = &mock.MockFileData{Path: p, Content: content}
		for dir := path.Dir(p); dir != "/" && mockFiles[dir] == nil; dir = path.Dir(dir) {
			mockFiles[dir] = &mock.MockFileData{Path: dir, StatData: mock.FileInfo{IsDir: true, Mode: os.ModeDir | 0o755}}
		}
	}
	conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "macos", Family: []string{"darwin", "bsd", "unix", "os"}}},
		mock.WithData(&mock.TomlData{Files: mockFiles, Commands: commands}))
	require.NoError(t, err)
	rt := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}
	seedUsersCache(t, rt, &mqlUser{
		Name: plugin.TValue[string]{Data: "admin", State: plugin.StateIsSet},
		Home: plugin.TValue[string]{Data: "/Users/admin", State: plugin.StateIsSet},
		Uid:  plugin.TValue[int64]{Data: 501, State: plugin.StateIsSet},
	})
	return rt
}

var ollamaAppBinary = map[string]string{ollama.AppBinary: "\xcf\xfa\xed\xfe"}

func launchctlCommand(prefix string) string {
	return prefix + "/bin/sh -c '" + ollama.LaunchctlGetenvScript() + "'"
}

func TestOllamaConfigMacApp(t *testing.T) {
	t.Run("expose on", func(t *testing.T) {
		files := mergeFiles(ollamaAppBinary, ollamaAppDB(t, ollamaAppDBPath, ollamaAppSettingsTable,
			"UPDATE settings SET expose = 1, browser = 1, context_length = 8192"))
		cfg := ollamaConfOf(t, ollamaMacRuntime(t, files))
		require.NoError(t, cfg.GetBindAddress().Error)
		assert.Equal(t, "0.0.0.0", cfg.GetBindAddress().Data)
		assert.True(t, cfg.GetListensOnAllInterfaces().Data)
		assert.Equal(t, "http://0.0.0.0:11434", cfg.GetHost().Data)
		assert.True(t, cfg.GetAllowsAnyOrigin().Data)
		assert.Equal(t, int64(8192), cfg.GetContextLength().Data)
		assert.Equal(t, map[string]any{
			"OLLAMA_HOST":           "0.0.0.0",
			"OLLAMA_ORIGINS":        "*",
			"OLLAMA_CONTEXT_LENGTH": "8192",
		}, cfg.GetVariables().Data)
		assert.Equal(t, ollamaAppDBPath, cfg.GetVariableSources().Data["OLLAMA_HOST"])
		assert.Equal(t, []any{ollamaAppDBPath}, cfg.GetFiles().Data)
		assert.True(t, cfg.GetInstalled().Data)
	})

	t.Run("expose off", func(t *testing.T) {
		files := mergeFiles(ollamaAppBinary, ollamaAppDB(t, ollamaAppDBPath, ollamaAppSettingsTable))
		cfg := ollamaConfOf(t, ollamaMacRuntime(t, files))
		assert.Equal(t, "127.0.0.1", cfg.GetBindAddress().Data)
		assert.False(t, cfg.GetListensOnAllInterfaces().Data)
		assert.Empty(t, cfg.GetVariables().Data)
		assert.Equal(t, []any{ollamaAppDBPath}, cfg.GetFiles().Data)
	})

	t.Run("a models directory only when it exists", func(t *testing.T) {
		db := ollamaAppDB(t, ollamaAppDBPath, ollamaAppSettingsTable, "UPDATE settings SET models = '/Volumes/ext/models'")
		cfg := ollamaConfOf(t, ollamaMacRuntime(t, mergeFiles(ollamaAppBinary, db)))
		assert.Equal(t, "/Users/admin/.ollama/models", cfg.GetModelsPath().Data)

		db = mergeFiles(db, map[string]string{"/Volumes/ext/models/manifests/.keep": ""})
		cfg = ollamaConfOf(t, ollamaMacRuntime(t, mergeFiles(ollamaAppBinary, db)))
		assert.Equal(t, "/Volumes/ext/models", cfg.GetModelsPath().Data)
	})

	t.Run("a release without context_length", func(t *testing.T) {
		files := mergeFiles(ollamaAppBinary, ollamaAppDB(t, ollamaAppDBPath,
			"CREATE TABLE settings (id INTEGER PRIMARY KEY, expose BOOLEAN NOT NULL DEFAULT 0, browser BOOLEAN NOT NULL DEFAULT 0, models TEXT NOT NULL DEFAULT '')",
			"INSERT INTO settings (id, expose) VALUES (1, 1)"))
		cfg := ollamaConfOf(t, ollamaMacRuntime(t, files))
		assert.Equal(t, "0.0.0.0", cfg.GetBindAddress().Data)
		assert.Equal(t, int64(0), cfg.GetContextLength().Data)
	})

	t.Run("server.json disables cloud for the app's server", func(t *testing.T) {
		files := mergeFiles(ollamaAppBinary, ollamaAppDB(t, ollamaAppDBPath, ollamaAppSettingsTable),
			map[string]string{"/Users/admin/.ollama/server.json": `{"disable_ollama_cloud": true}`})
		cfg := ollamaConfOf(t, ollamaMacRuntime(t, files))
		assert.False(t, cfg.GetCloudEnabled().Data)
		assert.Equal(t, "both", cfg.GetCloudDisabledSource().Data)
		assert.Equal(t, "/Users/admin/.ollama/server.json", cfg.GetVariableSources().Data["OLLAMA_NO_CLOUD"])
	})

	t.Run("no database: the app has not run", func(t *testing.T) {
		cfg := ollamaConfOf(t, ollamaMacRuntime(t, ollamaAppBinary))
		assert.True(t, cfg.GetInstalled().Data)
		assert.Equal(t, "127.0.0.1", cfg.GetBindAddress().Data)
		assert.Empty(t, cfg.GetFiles().Data)
	})

	t.Run("an unreadable database is not listed", func(t *testing.T) {
		files := mergeFiles(ollamaAppBinary, map[string]string{ollamaAppDBPath: "not a database"})
		cfg := ollamaConfOf(t, ollamaMacRuntime(t, files))
		require.NoError(t, cfg.GetBindAddress().Error)
		assert.Equal(t, "127.0.0.1", cfg.GetBindAddress().Data)
		assert.Empty(t, cfg.GetFiles().Data)
	})

	t.Run("a launchd job wins over the app", func(t *testing.T) {
		const agent = "/Users/admin/Library/LaunchAgents/sh.brew.ollama.plist"
		files := mergeFiles(ollamaAppBinary, ollamaAppDB(t, ollamaAppDBPath, ollamaAppSettingsTable, "UPDATE settings SET browser = 1"),
			map[string]string{agent: ollamaBrewAgentPlist})
		cfg := ollamaConfOf(t, ollamaMacRuntime(t, files))
		assert.False(t, cfg.GetAllowsAnyOrigin().Data)
		assert.Equal(t, []any{agent}, cfg.GetFiles().Data)
	})
}

func TestOllamaConfigMacAppLaunchctl(t *testing.T) {
	session := "OLLAMA_HOST=\x00OLLAMA_KEEP_ALIVE=7m\x00OLLAMA_ORIGINS=https://example.com\x00HTTPS_PROXY=http://proxy:3128\x00"
	db := ollamaAppDB(t, ollamaAppDBPath, ollamaAppSettingsTable, "UPDATE settings SET browser = 1")

	t.Run("the scanning user's session, under the app's settings", func(t *testing.T) {
		rt := ollamaAppRuntime(t, mergeFiles(ollamaAppBinary, db), map[string]*mock.Command{
			"id -u":              {Stdout: "501\n"},
			launchctlCommand(""): {Stdout: session},
		})
		cfg := ollamaConfOf(t, rt)
		assert.Equal(t, int64(420), cfg.GetKeepAliveSeconds().Data)
		assert.Equal(t, "http://proxy:3128", cfg.GetHttpsProxy().Data)
		assert.Equal(t, "127.0.0.1", cfg.GetBindAddress().Data)
		// the app sets OLLAMA_ORIGINS over the session's
		assert.Equal(t, []any{"*"}, cfg.GetOrigins().Data)
		sources := cfg.GetVariableSources().Data
		assert.Equal(t, "launchctl getenv (admin)", sources["OLLAMA_KEEP_ALIVE"])
		assert.Equal(t, ollamaAppDBPath, sources["OLLAMA_ORIGINS"])
		assert.NotContains(t, cfg.GetVariables().Data, "OLLAMA_HOST")
	})

	t.Run("root asks in the user's session", func(t *testing.T) {
		rt := ollamaAppRuntime(t, mergeFiles(ollamaAppBinary, db), map[string]*mock.Command{
			"id -u": {Stdout: "0\n"},
			launchctlCommand("launchctl asuser 501 "): {Stdout: session},
		})
		assert.Equal(t, int64(420), ollamaConfOf(t, rt).GetKeepAliveSeconds().Data)
	})

	t.Run("another user cannot reach the session", func(t *testing.T) {
		rt := ollamaAppRuntime(t, mergeFiles(ollamaAppBinary, db), map[string]*mock.Command{
			"id -u":              {Stdout: "502\n"},
			launchctlCommand(""): {Stdout: session},
		})
		assert.Equal(t, int64(300), ollamaConfOf(t, rt).GetKeepAliveSeconds().Data)
	})

	t.Run("launchctl unavailable", func(t *testing.T) {
		rt := ollamaAppRuntime(t, mergeFiles(ollamaAppBinary, db), map[string]*mock.Command{
			"id -u":              {Stdout: "501\n"},
			launchctlCommand(""): {ExitStatus: 127, Stderr: "sh: launchctl: command not found\n"},
		})
		cfg := ollamaConfOf(t, rt)
		require.NoError(t, cfg.GetKeepAliveSeconds().Error)
		assert.Equal(t, int64(300), cfg.GetKeepAliveSeconds().Data)
	})
}
