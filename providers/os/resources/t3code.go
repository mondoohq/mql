// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"

	_ "github.com/glebarez/go-sqlite" // registers the "sqlite" database/sql driver
)

// T3 Code keeps everything under one home directory, ~/.t3 on every platform
// (T3CODE_HOME overrides it). Settings and the state database live in its
// userdata directory. The Electron profile the desktop app also creates
// (t3code-v2, formerly "T3 Code (Alpha)", under the platform's app-data
// directory) holds only browser state.
const (
	defaultT3CodeConfigDir = ".t3"
	t3CodeStateDir         = "userdata"
	t3CodeSettingsFile     = "settings.json"
	t3CodeStateDB          = "statev2.sqlite"

	// t3CodeDefaultRuntimeMode is the app's DEFAULT_RUNTIME_MODE.
	t3CodeDefaultRuntimeMode = "full-access"
	t3CodeDriverClaude       = "claudeAgent"
	t3CodeDriverCodex        = "codex"
)

func initT3code(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initConfigPath(runtime, args, "t3code", defaultT3CodeConfigDir)
}

func (r *mqlT3code) id() (string, error) {
	return "t3code/" + r.ConfigPath.Data, nil
}

func (r *mqlT3codeAgent) id() (string, error) {
	return "t3code.agent/" + r.Id.Data, nil
}

func (r *mqlT3codeProject) id() (string, error) {
	return "t3code.project/" + r.Id.Data, nil
}

func (r *mqlT3codeRepo) id() (string, error) {
	return "t3code.repo/" + r.Path.Data, nil
}

// t3CodeProviderInstance is a provider instance in settings.json. Its config
// and environment can carry secrets, so only these fields are decoded.
type t3CodeProviderInstance struct {
	Driver      string `json:"driver"`
	DisplayName string `json:"displayName"`
	Enabled     *bool  `json:"enabled"`
}

// t3CodeSettings holds the settings.json fields the resource reports. The app
// writes only the values that differ from its defaults, so each pointer is nil
// when the default applies.
type t3CodeSettings struct {
	DefaultRuntimeMode       string                            `json:"defaultRuntimeMode"`
	EnableAgentBrowserAccess *bool                             `json:"enableAgentBrowserAccess"`
	EnablePreviewTunnel      *bool                             `json:"enablePreviewTunnel"`
	GuestSharingEnabled      *bool                             `json:"guestSharingEnabled"`
	ProviderInstances        map[string]t3CodeProviderInstance `json:"providerInstances"`
}

type t3CodeProjectRow struct {
	id, title, path      string
	createdAt, updatedAt string
	archived             bool
	threads              int
	runtimeModes         map[string]int
}

type t3CodeState struct {
	projects []t3CodeProjectRow
	// threadsByProvider counts threads by their default provider instance.
	threadsByProvider map[string]int
}

type mqlT3codeInternal struct {
	settingsOnce sync.Once
	settings     t3CodeSettings
	settingsErr  error

	stateOnce sync.Once
	state     t3CodeState
	stateErr  error
}

func (r *mqlT3code) loadSettings() (t3CodeSettings, error) {
	r.settingsOnce.Do(func() {
		afs := connectionAfs(r.MqlRuntime)
		data, err := afs.ReadFile(filepath.Join(r.ConfigPath.Data, t3CodeStateDir, t3CodeSettingsFile))
		if err != nil {
			if !os.IsNotExist(err) {
				r.settingsErr = err
			}
			return
		}
		r.settings, r.settingsErr = parseT3CodeSettings(data)
	})
	return r.settings, r.settingsErr
}

func parseT3CodeSettings(data []byte) (t3CodeSettings, error) {
	var s t3CodeSettings
	if err := json.Unmarshal(data, &s); err != nil {
		return t3CodeSettings{}, err
	}
	return s, nil
}

func (r *mqlT3code) defaultRuntimeMode() (string, error) {
	s, err := r.loadSettings()
	if err != nil {
		return "", err
	}
	if s.DefaultRuntimeMode == "" {
		return t3CodeDefaultRuntimeMode, nil
	}
	return s.DefaultRuntimeMode, nil
}

// t3CodeBoolOr returns *b, or def when settings.json leaves the key unset.
func t3CodeBoolOr(b *bool, def bool) bool {
	if b == nil {
		return def
	}
	return *b
}

func (r *mqlT3code) agentBrowserAccess() (bool, error) {
	s, err := r.loadSettings()
	if err != nil {
		return false, err
	}
	return t3CodeBoolOr(s.EnableAgentBrowserAccess, true), nil
}

func (r *mqlT3code) previewTunnel() (bool, error) {
	s, err := r.loadSettings()
	if err != nil {
		return false, err
	}
	return t3CodeBoolOr(s.EnablePreviewTunnel, true), nil
}

func (r *mqlT3code) guestSharing() (bool, error) {
	s, err := r.loadSettings()
	if err != nil {
		return false, err
	}
	return t3CodeBoolOr(s.GuestSharingEnabled, false), nil
}

func (r *mqlT3code) loadState() (t3CodeState, error) {
	r.stateOnce.Do(func() {
		afs := connectionAfs(r.MqlRuntime)
		r.state, r.stateErr = readT3CodeState(afs, filepath.Join(r.ConfigPath.Data, t3CodeStateDir, t3CodeStateDB))
	})
	return r.state, r.stateErr
}

// t3CodeAgent is one row of agents(), before it becomes a resource.
type t3CodeAgent struct {
	id, driver, displayName string
	enabled                 bool
	threads                 int
}

// t3CodeAgents merges the provider instances in settings.json with the
// providers threads use. A thread's provider is an instance ID; the default
// instance of each driver is named after the driver, so an ID with no
// configured instance is taken to be a driver.
func t3CodeAgents(s t3CodeSettings, threadsByProvider map[string]int) []t3CodeAgent {
	byID := map[string]*t3CodeAgent{}
	for id, inst := range s.ProviderInstances {
		driver := inst.Driver
		if driver == "" {
			driver = id
		}
		byID[id] = &t3CodeAgent{id: id, driver: driver, displayName: inst.DisplayName, enabled: t3CodeBoolOr(inst.Enabled, true)}
	}
	for id, n := range threadsByProvider {
		if a, ok := byID[id]; ok {
			a.threads = n
			continue
		}
		byID[id] = &t3CodeAgent{id: id, driver: id, enabled: true, threads: n}
	}
	ids := make([]string, 0, len(byID))
	for id := range byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]t3CodeAgent, 0, len(ids))
	for _, id := range ids {
		out = append(out, *byID[id])
	}
	return out
}

func (r *mqlT3code) agentRows() ([]t3CodeAgent, error) {
	s, err := r.loadSettings()
	if err != nil {
		return nil, err
	}
	state, err := r.loadState()
	if err != nil {
		return nil, err
	}
	return t3CodeAgents(s, state.threadsByProvider), nil
}

func (r *mqlT3code) agents() ([]any, error) {
	rows, err := r.agentRows()
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(rows))
	for _, a := range rows {
		res, err := CreateResource(r.MqlRuntime, "t3code.agent", map[string]*llx.RawData{
			"id":          llx.StringData(a.id),
			"driver":      llx.StringData(a.driver),
			"displayName": llx.StringData(a.displayName),
			"enabled":     llx.BoolData(a.enabled),
			"threads":     llx.IntData(int64(a.threads)),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// usesDriver reports whether an enabled agent runs the given driver.
func (r *mqlT3code) usesDriver(driver string) (bool, error) {
	rows, err := r.agentRows()
	if err != nil {
		return false, err
	}
	for _, a := range rows {
		if a.driver == driver && a.enabled {
			return true, nil
		}
	}
	return false, nil
}

func (r *mqlT3code) claudeCode() (*mqlClaudeCode, error) {
	ok, err := r.usesDriver(t3CodeDriverClaude)
	if err != nil || !ok {
		r.ClaudeCode.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, err
	}
	res, err := CreateResource(r.MqlRuntime, "claude.code", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlClaudeCode), nil
}

func (r *mqlT3code) codex() (*mqlOpenaiCodex, error) {
	ok, err := r.usesDriver(t3CodeDriverCodex)
	if err != nil || !ok {
		r.Codex.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, err
	}
	res, err := CreateResource(r.MqlRuntime, "openai.codex", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenaiCodex), nil
}

func (r *mqlT3code) projects() ([]any, error) {
	state, err := r.loadState()
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(state.projects))
	for _, p := range state.projects {
		modes := make(map[string]any, len(p.runtimeModes))
		for k, v := range p.runtimeModes {
			modes[k] = int64(v)
		}
		res, err := CreateResource(r.MqlRuntime, "t3code.project", map[string]*llx.RawData{
			"id":           llx.StringData(p.id),
			"title":        llx.StringData(p.title),
			"path":         llx.StringData(p.path),
			"createdAt":    llx.TimeDataPtr(parseT3CodeTime(p.createdAt)),
			"updatedAt":    llx.TimeDataPtr(parseT3CodeTime(p.updatedAt)),
			"archived":     llx.BoolData(p.archived),
			"threads":      llx.IntData(int64(p.threads)),
			"runtimeModes": llx.MapData(modes, types.Int),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlT3code) repos() ([]any, error) {
	state, err := r.loadState()
	if err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(state.projects))
	for _, p := range state.projects {
		paths = append(paths, p.path)
	}
	return gitReposFromPaths(r.MqlRuntime, "t3code.repo", paths)
}

// parseT3CodeTime parses the ISO 8601 timestamps the app stores; nil when the
// value is empty or unparsable.
func parseT3CodeTime(s string) *time.Time {
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return nil
	}
	return &t
}

// t3CodeQueryTimeout bounds every query against the state database. The file
// comes from the scanned machine, so a crafted database must not stall a scan.
const t3CodeQueryTimeout = 5 * time.Second

// t3CodeMaxValueLen caps every value read from the state database. A longer
// value is an error, so a crafted database can neither load a huge value nor
// hide a row. The driver does not expose sqlite3_limit, so each query applies
// the cap itself and reads at most this many characters of any value.
const t3CodeMaxValueLen = 4096

func errT3CodeOversized(table string) error {
	return fmt.Errorf("t3code state database: a value in %s is longer than %d characters", table, t3CodeMaxValueLen)
}

// readT3CodeState reads projects and per-project thread counts from the state
// database. A missing database is no error: the app creates it on first start.
// Only metadata columns are selected; thread titles and messages are never
// read.
//
// The file comes from the scanned machine, so it is treated as untrusted. It
// is copied to a local temp file (it may be on a remote connection) and opened
// read-only and immutable, with query_only and trusted_schema off. Each table
// is read only when it is a plain table (see t3CodeIsTable), so a view,
// virtual table or generated column planted under one of the names is never
// run. Every query has a deadline, and a value longer than t3CodeMaxValueLen
// is an error.
// Immutable mode skips the write-ahead log, so changes the app has not yet
// checkpointed into the main file are not seen.
func readT3CodeState(afs *afero.Afero, dbPath string) (t3CodeState, error) {
	state := t3CodeState{threadsByProvider: map[string]int{}}
	data, err := afs.ReadFile(dbPath)
	if err != nil {
		if os.IsNotExist(err) {
			return state, nil
		}
		return state, err
	}

	tmp, err := os.CreateTemp("", "t3code-*.sqlite")
	if err != nil {
		return state, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return state, err
	}
	if err := tmp.Close(); err != nil {
		return state, err
	}

	db, err := sql.Open("sqlite", "file:"+tmp.Name()+
		"?mode=ro&immutable=1&_pragma=query_only(1)&_pragma=trusted_schema(0)")
	if err != nil {
		return state, err
	}
	defer db.Close()

	ctx, cancel := context.WithTimeout(context.Background(), t3CodeQueryTimeout)
	defer cancel()

	isTable, err := t3CodeIsTable(ctx, db, "projection_projects")
	if err != nil || !isTable {
		if err != nil {
			log.Debug().Err(err).Msg("cannot inspect t3code state database")
		}
		return state, nil
	}

	// Each value is read only when it is within the cap; a longer one is an
	// error, never a missing row, so a crafted database cannot hide a project.
	rows, err := db.QueryContext(ctx, `SELECT
		max(length(project_id), length(title), length(workspace_root),
		    length(coalesce(created_at, '')), length(coalesce(updated_at, '')),
		    length(coalesce(archived_at, ''))) > ?1,
		substr(project_id, 1, ?1), substr(title, 1, ?1), substr(workspace_root, 1, ?1),
		substr(created_at, 1, ?1), substr(updated_at, 1, ?1), substr(archived_at, 1, ?1)
		FROM projection_projects WHERE deleted_at IS NULL
		ORDER BY created_at, project_id`, t3CodeMaxValueLen)
	if err != nil {
		return state, err
	}
	for rows.Next() {
		var p t3CodeProjectRow
		var oversized bool
		var created, updated, archived sql.NullString
		if err := rows.Scan(&oversized, &p.id, &p.title, &p.path, &created, &updated, &archived); err != nil {
			rows.Close()
			return state, err
		}
		if oversized {
			rows.Close()
			return t3CodeState{}, errT3CodeOversized("projection_projects")
		}
		p.createdAt, p.updatedAt = created.String, updated.String
		p.archived = archived.Valid && archived.String != ""
		p.runtimeModes = map[string]int{}
		state.projects = append(state.projects, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return state, err
	}
	byProject := make(map[string]*t3CodeProjectRow, len(state.projects))
	for i := range state.projects {
		byProject[state.projects[i].id] = &state.projects[i]
	}

	// Builds from before the orchestration v2 schema have no threads table;
	// their projects are still worth reporting.
	isTable, err = t3CodeIsTable(ctx, db, "orchestration_v2_projection_threads")
	if err != nil || !isTable {
		return state, nil
	}
	threads, err := db.QueryContext(ctx, `SELECT
		max(length(project_id), length(default_provider), length(runtime_mode)) > ?1,
		substr(project_id, 1, ?1), substr(default_provider, 1, ?1), substr(runtime_mode, 1, ?1)
		FROM orchestration_v2_projection_threads WHERE deleted_at IS NULL`, t3CodeMaxValueLen)
	if err != nil {
		return state, err
	}
	defer threads.Close()
	for threads.Next() {
		var oversized bool
		var projectID, provider, mode string
		if err := threads.Scan(&oversized, &projectID, &provider, &mode); err != nil {
			return state, err
		}
		if oversized {
			return t3CodeState{}, errT3CodeOversized("orchestration_v2_projection_threads")
		}
		state.threadsByProvider[provider]++
		if p, ok := byProject[projectID]; ok {
			p.threads++
			p.runtimeModes[mode]++
		}
	}
	return state, threads.Err()
}

// t3CodeIsTable reports whether name is a plain table the reader may query:
// sqlite_master lists it as a table with a root page, pragma_table_list types
// it "table" (not "view" or "virtual"), and none of its columns is generated
// or hidden (table_xinfo hidden != 0). A view,
// virtual table or generated column could run code the scanned machine
// planted, so any of them makes the table unreadable.
func t3CodeIsTable(ctx context.Context, db *sql.DB, name string) (bool, error) {
	var n int
	// Decided by structure, never by the stored CREATE text, which the
	// scanned file controls: a virtual table has rootpage 0, and
	// pragma_table_list types it "virtual".
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master m
		WHERE m.type = 'table' AND m.name = ?1 AND m.rootpage != 0
		AND EXISTS (SELECT 1 FROM pragma_table_list WHERE schema = 'main' AND name = ?1 AND type = 'table')`,
		name).Scan(&n)
	if err != nil || n != 1 {
		return false, err
	}

	var hidden int
	err = db.QueryRowContext(ctx,
		`SELECT count(*) FROM pragma_table_xinfo(?) WHERE hidden != 0`, name).Scan(&hidden)
	return hidden == 0, err
}
