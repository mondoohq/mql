// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// The fixtures below follow the layout of Orca's user data directory as its
// source writes it (orca-profile-index.json, profiles/<id>/profile-state.db
// with a profile_state_documents table, orca-devices.json). The values are
// made up.

const orcaTestSettings = `{
	"agentPermissionDefault": "full-access",
	"agentPermissionOverrides": {"codex": "ask"},
	"defaultTuiAgent": "claude",
	"disabledTuiAgents": ["pi"],
	"agentCmdOverrides": {"claude": "/opt/claude/bin/claude", "codex": "env OPENAI_API_KEY=sk-proj-inline codex --auth secret-value"},
	"agentDefaultArgs": {"claude": "--model opus --api-key sk-ant-api03-abcdefghijklmnopqrstuvwxyz"},
	"agentDefaultEnv": {"codex": {"OPENAI_API_KEY": "sk-proj-secret", "CODEX_HOME": "/tmp/codex"}},
	"agentStatusHooksEnabled": false,
	"orchestrationCoordinatorApprovalsEnabled": true
}`

const orcaTestRepos = `[
	{"id": "r1", "path": "/home/dev/src/app", "displayName": "app", "addedAt": 1},
	{"id": "r2", "path": "/srv/remote", "displayName": "remote", "addedAt": 2, "connectionId": "ssh-1"},
	{"id": "r3", "path": "/home/dev/wsl", "displayName": "wsl", "addedAt": 3, "executionHostId": "runtime:wsl"},
	{"id": "r4", "path": "/home/dev/src/lib", "displayName": "lib", "addedAt": 4, "executionHostId": "local"}
]`

const orcaTestSSHTargets = `[
	{"id": "ssh-1", "label": "build box", "host": "build.example.com", "port": 22, "username": "dev"},
	{"id": "ssh-2", "label": "alias", "configHost": "devbox", "host": "", "port": 22, "username": "dev"},
	{"id": "ssh-3", "label": "runtime", "host": "10.0.0.5", "port": 22, "username": "orca", "owner": {"type": "on-demand-runtime", "runtimeId": "x"}},
	{"id": "ssh-4", "label": "again", "host": "build.example.com", "port": 2222, "username": "ci"}
]`

func writeOrcaStateDB(t *testing.T, path string, domains map[string]string) *sql.DB {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	db, err := sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	// One connection, so the pragmas apply to the writes below.
	db.SetMaxOpenConns(1)
	for _, stmt := range []string{
		"PRAGMA journal_mode = WAL",
		"PRAGMA wal_autocheckpoint = 0",
		`CREATE TABLE profile_state_documents (
			domain TEXT PRIMARY KEY NOT NULL, payload TEXT NOT NULL,
			domain_version INTEGER NOT NULL, revision INTEGER NOT NULL,
			updated_at INTEGER NOT NULL, content_hash TEXT NOT NULL)`,
	} {
		_, err := db.Exec(stmt)
		require.NoError(t, err)
	}
	for domain, payload := range domains {
		_, err := db.Exec("INSERT INTO profile_state_documents VALUES (?, ?, 1, 1, 0, '')", domain, payload)
		require.NoError(t, err)
	}
	return db
}

func TestOrcaConfigDir(t *testing.T) {
	assert.Equal(t, filepath.Join("Library", "Application Support", "Orca"), orcaConfigDir("darwin"))
	assert.Equal(t, filepath.Join("AppData", "Roaming", "Orca"), orcaConfigDir("windows"))
	assert.Equal(t, filepath.Join(".config", "Orca"), orcaConfigDir("linux"))
}

func TestReadOrcaProfileStateSQLite(t *testing.T) {
	dir := t.TempDir()
	writeOrcaFile(t, dir, "orca-profile-index.json", `{"schemaVersion": 1, "activeProfileId": "p2", "profiles": [{"id": "p1"}, {"id": "p2"}]}`)
	// The inactive profile must not be read.
	other := writeOrcaStateDB(t, filepath.Join(dir, "profiles", "p1", "profile-state.db"), map[string]string{"settings": `{"agentPermissionDefault": "ask"}`})
	require.NoError(t, other.Close())

	// Left open: the rows are still only in the write-ahead log, as on a
	// machine where Orca is running.
	db := writeOrcaStateDB(t, filepath.Join(dir, "profiles", "p2", "profile-state.db"), map[string]string{
		"settings":   orcaTestSettings,
		"repos":      orcaTestRepos,
		"sshTargets": orcaTestSSHTargets,
		"ui":         `{"sidebarWidth": 300}`,
	})
	defer db.Close()
	_, err := os.Stat(filepath.Join(dir, "profiles", "p2", "profile-state.db-wal"))
	require.NoError(t, err, "the fixture must leave its rows in the write-ahead log")

	state, err := readOrcaProfileState(testAfero(), dir)
	require.NoError(t, err)
	assert.Equal(t, "full-access", orcaDefaultPermission(state.settings))
	assert.Len(t, state.repos, 4)
	assert.Len(t, state.sshTargets, 4)
}

func TestReadOrcaProfileStateJSON(t *testing.T) {
	t.Run("profile orca-data.json", func(t *testing.T) {
		dir := t.TempDir()
		writeOrcaFile(t, dir, "orca-profile-index.json", `{"activeProfileId": "p1"}`)
		writeOrcaFile(t, dir, "profiles/p1/orca-data.json", `{"schemaVersion": 3, "settings": {"agentPermissionDefault": "auto"}, "repos": `+orcaTestRepos+`}`)
		writeOrcaFile(t, dir, "orca-data.json", `{"settings": {"agentPermissionDefault": "ask"}}`)

		state, err := readOrcaProfileState(testAfero(), dir)
		require.NoError(t, err)
		assert.Equal(t, "auto", orcaDefaultPermission(state.settings))
		assert.Len(t, state.repos, 4)
	})

	t.Run("legacy top-level orca-data.json", func(t *testing.T) {
		dir := t.TempDir()
		writeOrcaFile(t, dir, "orca-data.json", `{"settings": {"defaultTuiAgent": "codex"}, "sshTargets": `+orcaTestSSHTargets+`}`)

		state, err := readOrcaProfileState(testAfero(), dir)
		require.NoError(t, err)
		// Saved before permissions were stored: Orca reads that as "own".
		assert.Equal(t, "own", orcaDefaultPermission(state.settings))
		assert.Equal(t, "codex", state.settings["defaultTuiAgent"])
		assert.Equal(t, []string{"build.example.com", "devbox"}, orcaSSHHosts(state.sshTargets))
	})

	t.Run("no state", func(t *testing.T) {
		state, err := readOrcaProfileState(testAfero(), t.TempDir())
		require.NoError(t, err)
		assert.Nil(t, state.settings)
		assert.Equal(t, "", orcaDefaultPermission(state.settings))
	})

	t.Run("profile id cannot leave the directory", func(t *testing.T) {
		dir := t.TempDir()
		writeOrcaFile(t, dir, "orca-profile-index.json", `{"activeProfileId": "../elsewhere"}`)
		writeOrcaFile(t, dir, "orca-data.json", `{"settings": {"agentPermissionDefault": "ask"}}`)

		state, err := readOrcaProfileState(testAfero(), dir)
		require.NoError(t, err)
		assert.Equal(t, "ask", orcaDefaultPermission(state.settings))
	})
}

func TestOrcaAgentSettingsList(t *testing.T) {
	state := orcaStateFromDomains(map[string]json.RawMessage{"settings": json.RawMessage(orcaTestSettings)})
	agents := orcaAgentSettingsList(state.settings)
	require.Len(t, agents, 3)

	claude := agents[0]
	assert.Equal(t, "claude", claude.name)
	assert.False(t, claude.disabled)
	assert.Equal(t, "full-access", claude.permissionMode)
	assert.Equal(t, "/opt/claude/bin/claude", claude.command)
	assert.Equal(t, []string{"--model", "opus", "--api-key", redactedValue}, claude.args)

	codex := agents[1]
	assert.Equal(t, "codex", codex.name)
	assert.Equal(t, "ask", codex.permissionMode)
	assert.Equal(t, "env OPENAI_API_KEY="+redactedValue+" codex --auth "+redactedValue, codex.command)
	assert.Equal(t, []string{"CODEX_HOME", "OPENAI_API_KEY"}, codex.envNames)

	pi := agents[2]
	assert.Equal(t, "pi", pi.name)
	assert.True(t, pi.disabled)

	assert.Nil(t, orcaAgentSettingsList(nil))
}

func TestOrcaLocalRepoPaths(t *testing.T) {
	state := orcaStateFromDomains(map[string]json.RawMessage{"repos": json.RawMessage(orcaTestRepos)})
	assert.Equal(t, []string{"/home/dev/src/app", "/home/dev/src/lib"}, orcaLocalRepoPaths(state.repos))
}

func TestOrcaLinearConnected(t *testing.T) {
	afs := testAfero()

	home := t.TempDir()
	ok, err := orcaLinearConnected(afs, home)
	require.NoError(t, err)
	assert.False(t, ok)

	writeOrcaFile(t, home, ".orca/linear-workspaces.json", `{"version": 1, "workspaces": []}`)
	ok, err = orcaLinearConnected(afs, home)
	require.NoError(t, err)
	assert.False(t, ok, "the workspace list alone holds no credential")

	writeOrcaFile(t, home, ".orca/linear-tokens/d29ya3NwYWNl.enc", "x")
	ok, err = orcaLinearConnected(afs, home)
	require.NoError(t, err)
	assert.True(t, ok)

	legacy := t.TempDir()
	writeOrcaFile(t, legacy, ".orca/linear-token.enc", "x")
	ok, err = orcaLinearConnected(afs, legacy)
	require.NoError(t, err)
	assert.True(t, ok)
}

func TestOrcaPairedMobileDevices(t *testing.T) {
	dir := t.TempDir()
	n, err := orcaPairedMobileDevices(testAfero(), dir)
	require.NoError(t, err)
	assert.Equal(t, int64(0), n)

	writeOrcaFile(t, dir, "orca-devices.json", `[
		{"deviceId": "a", "name": "phone", "scope": "mobile", "pairedAt": 1, "lastSeenAt": 2, "tokenHash": "00"},
		{"deviceId": "b", "name": "offer", "scope": "mobile", "pairedAt": 1, "lastSeenAt": 0},
		{"deviceId": "c", "name": "laptop", "scope": "runtime", "pairedAt": 1, "lastSeenAt": 5}
	]`)
	n, err = orcaPairedMobileDevices(testAfero(), dir)
	require.NoError(t, err)
	assert.Equal(t, int64(1), n)
}

// writeOrcaFile writes content to base/rel, creating rel's directories.
func writeOrcaFile(t *testing.T, base, rel, content string) {
	t.Helper()
	p := filepath.Join(base, rel)
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
	require.NoError(t, os.WriteFile(p, []byte(content), 0o644))
}

func TestReadOrcaProfileStateSkipsView(t *testing.T) {
	dir := t.TempDir()
	writeOrcaFile(t, dir, "orca-profile-index.json", `{"activeProfileId": "p1"}`)
	path := filepath.Join(dir, "profiles", "p1", "profile-state.db")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	db, err := sql.Open("sqlite", "file:"+path)
	require.NoError(t, err)
	// A recursive view under the table's name would never finish if queried.
	_, err = db.Exec(`CREATE VIEW profile_state_documents AS
		WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n)
		SELECT 'settings' AS domain, '{}' AS payload FROM n`)
	require.NoError(t, err)
	require.NoError(t, db.Close())

	state, err := readOrcaProfileState(testAfero(), dir)
	require.NoError(t, err)
	assert.Nil(t, state.settings)
}

func TestReadOrcaProfileStateOversizedPayloadFails(t *testing.T) {
	dir := t.TempDir()
	writeOrcaFile(t, dir, "orca-profile-index.json", `{"activeProfileId": "p1"}`)
	big := `{"agentPermissionDefault": "ask", "pad": "` + strings.Repeat("x", untrustedSQLiteMaxValue) + `"}`
	db := writeOrcaStateDB(t, filepath.Join(dir, "profiles", "p1", "profile-state.db"), map[string]string{
		"settings": big,
		"repos":    orcaTestRepos,
	})
	require.NoError(t, db.Close())

	// Skipping the settings would report Orca's defaults instead of them.
	state, err := readOrcaProfileState(testAfero(), dir)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "settings state")
	assert.Nil(t, state.settings)
	assert.Nil(t, state.repos)
}

// orca.agentHooks read true, the insecure setting, on a Mac with no Orca at
// all: a missing user data directory read as an empty profile.
func TestOrcaAbsent(t *testing.T) {
	// Synthetic: no Orca user data directory; macOS 26/27 VMs had none.
	state, err := readOrcaProfileState(testAfero(), filepath.Join(t.TempDir(), "Orca"))
	require.NoError(t, err)
	assert.True(t, state.absent)

	// Synthetic: the directory exists but holds no profile yet; Orca's
	// defaults apply.
	state, err = readOrcaProfileState(testAfero(), t.TempDir())
	require.NoError(t, err)
	assert.False(t, state.absent)

	r := &mqlOrca{
		MqlRuntime: memFSRuntime(t, afero.NewMemMapFs()),
		ConfigPath: plugin.TValue[string]{Data: "/Users/alice/Library/Application Support/Orca", State: plugin.StateIsSet},
	}
	_, err = r.agentHooks()
	require.NoError(t, err)
	assert.True(t, r.AgentHooks.IsNull())
	_, err = r.coordinatorApprovals()
	require.NoError(t, err)
	assert.True(t, r.CoordinatorApprovals.IsNull())
	_, err = r.claudeCode()
	require.NoError(t, err)
	assert.True(t, r.ClaudeCode.IsNull())
}

func TestOrcaAgentHooksDefaultWhenPresent(t *testing.T) {
	// Synthetic: Orca's directory exists without settings: hooks are on.
	mem := afero.NewMemMapFs()
	require.NoError(t, mem.MkdirAll("/Users/alice/Library/Application Support/Orca", 0o755))
	r := &mqlOrca{
		MqlRuntime: memFSRuntime(t, mem),
		ConfigPath: plugin.TValue[string]{Data: "/Users/alice/Library/Application Support/Orca", State: plugin.StateIsSet},
	}
	hooks, err := r.agentHooks()
	require.NoError(t, err)
	assert.True(t, hooks)
	assert.False(t, r.AgentHooks.IsNull())
}
