// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
)

// Orca (https://github.com/stablyai/orca) is an Electron app, so its state
// lives in Electron's userData directory for the product name "Orca":
// ~/Library/Application Support/Orca, ~/.config/Orca, %APPDATA%\Orca.
// Integration credentials live apart from it, in ~/.orca.
func orcaConfigDir(osFamily string) string {
	switch osFamily {
	case "darwin":
		return filepath.Join("Library", "Application Support", "Orca")
	case "windows":
		return filepath.Join("AppData", "Roaming", "Orca")
	default:
		return filepath.Join(".config", "Orca")
	}
}

// orcaStateDBMaxSize bounds the profile database copied off the target. The
// database holds the whole profile (sessions, automation runs), so it is
// allowed to be much larger than a configuration file.
const orcaStateDBMaxSize int64 = 256 << 20

// orcaDomains are the top-level profile state keys read. Each is stored
// whole: as a key of orca-data.json, or as one row of the SQLite database's
// profile_state_documents table, keyed by domain.
var orcaDomains = []string{"settings", "repos", "sshTargets"}

// orcaProfileState is what is read from the active profile.
type orcaProfileState struct {
	settings   map[string]any
	repos      []map[string]any
	sshTargets []map[string]any
	// absent is set when the user data directory does not exist: Orca never
	// ran for this user, so no setting applies, not even a default.
	absent bool
}

type mqlOrcaInternal struct {
	stateOnce sync.Once
	state     orcaProfileState
	stateErr  error
}

func initOrca(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initOSConfigPath(runtime, args, "orca", orcaConfigDir)
}

func (r *mqlOrca) id() (string, error) {
	return "orca/" + r.ConfigPath.Data, nil
}

func (r *mqlOrca) profileState() (orcaProfileState, error) {
	r.stateOnce.Do(func() {
		r.state, r.stateErr = readOrcaProfileState(connectionAfs(r.MqlRuntime), r.ConfigPath.Data)
	})
	return r.state, r.stateErr
}

// readOrcaProfileState reads the active profile's settings, repos and SSH
// targets from an Orca user data directory. Releases from v1.4.214 keep each
// profile in profiles/<id>/profile-state.db (SQLite), naming the active one in
// orca-profile-index.json. Older releases wrote profiles/<id>/orca-data.json,
// and the oldest a single orca-data.json at the top. A directory with none of
// them is an empty profile, not an error; a missing directory is absent.
func readOrcaProfileState(afs *afero.Afero, configPath string) (orcaProfileState, error) {
	var index struct {
		ActiveProfileID string `json:"activeProfileId"`
	}
	err := readJSONFileAfero(afs, configPath, "orca-profile-index.json", &index)
	if err != nil && !isAbsentPath(err) {
		return orcaProfileState{}, classifyFsError(err)
	}

	var candidates []string
	if id := index.ActiveProfileID; id != "" && !strings.ContainsAny(id, `/\`) && id != "." && id != ".." {
		profileDir := filepath.Join(configPath, "profiles", id)
		dbPath := filepath.Join(profileDir, "profile-state.db")
		if _, err := afs.Stat(dbPath); err == nil {
			return readOrcaStateDB(afs, dbPath)
		} else if !isAbsentPath(err) {
			return orcaProfileState{}, classifyFsError(err)
		}
		candidates = append(candidates, filepath.Join(profileDir, "orca-data.json"))
	}
	candidates = append(candidates, filepath.Join(configPath, "orca-data.json"))

	for _, p := range candidates {
		data, err := readBoundedRegularFile(afs, p, orcaStateDBMaxSize)
		if err != nil {
			if isAbsentPath(err) {
				continue
			}
			return orcaProfileState{}, err
		}
		var root map[string]json.RawMessage
		if err := unmarshalJSONConfig(data, &root); err != nil {
			return orcaProfileState{}, fmt.Errorf("cannot parse %s: %w", p, err)
		}
		return orcaStateFromDomains(root), nil
	}
	if _, err := afs.Stat(configPath); err != nil {
		if isAbsentPath(err) {
			return orcaProfileState{absent: true}, nil
		}
		return orcaProfileState{}, classifyFsError(err)
	}
	return orcaProfileState{}, nil
}

// readOrcaStateDB copies the profile database (and its write-ahead log, which
// holds the latest commits until a checkpoint) off the target into a local
// temp directory, since the target may be remote, and reads the wanted domain
// rows from it.
func readOrcaStateDB(afs *afero.Afero, dbPath string) (orcaProfileState, error) {
	tmpDir, err := os.MkdirTemp("", "orca-state-*")
	if err != nil {
		return orcaProfileState{}, err
	}
	defer os.RemoveAll(tmpDir)

	localDB := filepath.Join(tmpDir, "profile-state.db")
	hasWAL := false
	for _, suffix := range []string{"", "-wal"} {
		data, err := readBoundedRegularFile(afs, dbPath+suffix, orcaStateDBMaxSize)
		if err != nil {
			if suffix != "" && isAbsentPath(err) {
				continue
			}
			return orcaProfileState{}, err
		}
		if err := os.WriteFile(localDB+suffix, data, 0o600); err != nil {
			return orcaProfileState{}, err
		}
		hasWAL = suffix != ""
	}

	db, err := openUntrustedSQLite(localDB, hasWAL)
	if err != nil {
		return orcaProfileState{}, fmt.Errorf("cannot open Orca profile database %s: %w", dbPath, err)
	}
	defer db.Close()

	// A view or anything else under the table's name is not Orca's data.
	ok, err := untrustedSQLiteHasTable(db, "profile_state_documents")
	if err != nil {
		return orcaProfileState{}, fmt.Errorf("cannot read Orca profile database %s: %w", dbPath, err)
	}
	if !ok {
		return orcaProfileState{}, nil
	}

	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(orcaDomains)), ",")
	args := make([]any, len(orcaDomains))
	for i, d := range orcaDomains {
		args[i] = d
	}
	ctx, cancel := untrustedSQLiteContext()
	defer cancel()

	// A domain over the size cap fails the read. Skipping it would report
	// Orca's defaults in place of whatever the profile really holds.
	sizes, err := db.QueryContext(ctx, "SELECT domain, length(payload) FROM profile_state_documents WHERE domain IN ("+placeholders+")", args...)
	if err != nil {
		return orcaProfileState{}, fmt.Errorf("cannot read Orca profile database %s: %w", dbPath, err)
	}
	for sizes.Next() {
		var domain string
		var size int64
		if err := sizes.Scan(&domain, &size); err != nil {
			sizes.Close()
			return orcaProfileState{}, err
		}
		if size > untrustedSQLiteMaxValue {
			sizes.Close()
			return orcaProfileState{}, fmt.Errorf("cannot read Orca profile database %s: the %s state is %d bytes, over the %d byte limit", dbPath, domain, size, untrustedSQLiteMaxValue)
		}
	}
	if err := sizes.Close(); err != nil {
		return orcaProfileState{}, err
	}

	args = append(args, untrustedSQLiteMaxValue)
	rows, err := db.QueryContext(ctx, "SELECT domain, payload FROM profile_state_documents WHERE domain IN ("+placeholders+") AND length(payload) <= ?", args...)
	if err != nil {
		return orcaProfileState{}, fmt.Errorf("cannot read Orca profile database %s: %w", dbPath, err)
	}
	defer rows.Close()

	domains := map[string]json.RawMessage{}
	for rows.Next() {
		var domain, payload string
		if err := rows.Scan(&domain, &payload); err != nil {
			return orcaProfileState{}, err
		}
		domains[domain] = json.RawMessage(payload)
	}
	if err := rows.Err(); err != nil {
		return orcaProfileState{}, err
	}
	return orcaStateFromDomains(domains), nil
}

// orcaStateFromDomains decodes the domains read. A domain of an unexpected
// shape is skipped rather than failing the whole profile.
func orcaStateFromDomains(domains map[string]json.RawMessage) orcaProfileState {
	var state orcaProfileState
	if raw, ok := domains["settings"]; ok {
		_ = json.Unmarshal(raw, &state.settings)
	}
	if raw, ok := domains["repos"]; ok {
		_ = json.Unmarshal(raw, &state.repos)
	}
	if raw, ok := domains["sshTargets"]; ok {
		_ = json.Unmarshal(raw, &state.sshTargets)
	}
	return state
}

// orcaPermissionChoices are the permission levels Orca stores.
var orcaPermissionChoices = []string{"own", "ask", "accept-edits", "auto", "full-access"}

// orcaPermission returns a stored permission level, or "" when the value is
// absent or not one Orca knows.
func orcaPermission(v any) string {
	s, _ := v.(string)
	if slices.Contains(orcaPermissionChoices, s) {
		return s
	}
	return ""
}

// orcaDefaultPermission is the level every agent gets unless it has its own.
// A profile saved before Orca stored permissions apart from the agents'
// arguments has none, which Orca reads as "own".
func orcaDefaultPermission(settings map[string]any) string {
	if settings == nil {
		return ""
	}
	if p := orcaPermission(settings["agentPermissionDefault"]); p != "" {
		return p
	}
	return "own"
}

// orcaDisabledAgents returns the agents turned off in Orca.
func orcaDisabledAgents(settings map[string]any) []string {
	var out []string
	if list, ok := settings["disabledTuiAgents"].([]any); ok {
		for _, v := range list {
			if s, ok := v.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// orcaAgentSettings is one agent's stored launch settings.
type orcaAgentSettings struct {
	name           string
	disabled       bool
	permissionMode string
	command        string
	args           []string
	envNames       []string
}

// orcaAgentSettingsList collects every agent Orca stores a setting for,
// sorted by name.
func orcaAgentSettingsList(settings map[string]any) []orcaAgentSettings {
	if settings == nil {
		return nil
	}
	defaultMode := orcaDefaultPermission(settings)
	overrides, _ := settings["agentPermissionOverrides"].(map[string]any)
	commands, _ := settings["agentCmdOverrides"].(map[string]any)
	argStrings, _ := settings["agentDefaultArgs"].(map[string]any)
	envs, _ := settings["agentDefaultEnv"].(map[string]any)
	disabled := orcaDisabledAgents(settings)

	names := map[string]struct{}{}
	for _, m := range []map[string]any{overrides, commands, argStrings, envs} {
		for k := range m {
			names[k] = struct{}{}
		}
	}
	for _, d := range disabled {
		names[d] = struct{}{}
	}

	out := make([]orcaAgentSettings, 0, len(names))
	for _, name := range slices.Sorted(func(yield func(string) bool) {
		for k := range names {
			if !yield(k) {
				return
			}
		}
	}) {
		a := orcaAgentSettings{name: name, disabled: slices.Contains(disabled, name), permissionMode: defaultMode}
		if p := orcaPermission(overrides[name]); p != "" {
			a.permissionMode = p
		}
		if c, ok := commands[name].(string); ok && c != "" {
			// An override is a command line, which can carry a credential
			// (`claude --api-key ...`, `env TOKEN=... codex`).
			a.command = strings.Join(redactArgs(strings.Fields(c)), " ")
		}
		if s, ok := argStrings[name].(string); ok {
			a.args = redactArgs(strings.Fields(s))
		}
		if env, ok := envs[name].(map[string]any); ok {
			for k := range env {
				a.envNames = append(a.envNames, k)
			}
			slices.Sort(a.envNames)
		}
		out = append(out, a)
	}
	return out
}

func (r *mqlOrca) permissionMode() (string, error) {
	state, err := r.profileState()
	if err != nil {
		return "", err
	}
	return orcaDefaultPermission(state.settings), nil
}

func (r *mqlOrca) defaultAgent() (string, error) {
	state, err := r.profileState()
	if err != nil {
		return "", err
	}
	s, _ := state.settings["defaultTuiAgent"].(string)
	return s, nil
}

func (r *mqlOrca) agents() ([]any, error) {
	state, err := r.profileState()
	if err != nil {
		return nil, err
	}
	var out []any
	for _, a := range orcaAgentSettingsList(state.settings) {
		res, err := CreateResource(r.MqlRuntime, "orca.agent", map[string]*llx.RawData{
			"__id":           llx.StringData("orca.agent/" + r.ConfigPath.Data + "/" + a.name),
			"name":           llx.StringData(a.name),
			"disabled":       llx.BoolData(a.disabled),
			"permissionMode": llx.StringData(a.permissionMode),
			"command":        llx.StringData(a.command),
			"args":           llx.ArrayData(llx.TArr2Raw(a.args), types.String),
			"envNames":       llx.ArrayData(llx.TArr2Raw(a.envNames), types.String),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlOrca) agentHooks() (bool, error) {
	state, err := r.profileState()
	if err != nil {
		return false, err
	}
	if state.absent {
		r.AgentHooks.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	// On unless turned off, as Orca reads it.
	v, ok := state.settings["agentStatusHooksEnabled"].(bool)
	return !ok || v, nil
}

func (r *mqlOrca) coordinatorApprovals() (bool, error) {
	state, err := r.profileState()
	if err != nil {
		return false, err
	}
	if state.absent {
		r.CoordinatorApprovals.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	v, _ := state.settings["orchestrationCoordinatorApprovalsEnabled"].(bool)
	return v, nil
}

// orcaLocalRepoPaths returns the paths of the repositories that live on this
// machine. A repo on an SSH target, or owned by another execution host,
// names a path on that host.
func orcaLocalRepoPaths(repos []map[string]any) []string {
	var out []string
	for _, repo := range repos {
		if conn, _ := repo["connectionId"].(string); conn != "" {
			continue
		}
		if host, _ := repo["executionHostId"].(string); host != "" && host != "local" {
			continue
		}
		if p, _ := repo["path"].(string); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func (r *mqlOrcaRepo) id() (string, error) {
	return "orca.repo/" + r.Path.Data, nil
}

func (r *mqlOrca) repos() ([]any, error) {
	state, err := r.profileState()
	if err != nil {
		return nil, err
	}
	return gitReposFromPaths(r.MqlRuntime, "orca.repo", orcaLocalRepoPaths(state.repos))
}

// orcaSSHHosts returns the deduplicated host names of the SSH targets the
// user added. Targets Orca creates for its own on-demand runtimes carry an
// owner and are not listed in its host management, so they are skipped.
func orcaSSHHosts(targets []map[string]any) []string {
	var out []string
	for _, t := range targets {
		if owner, ok := t["owner"]; ok && owner != nil {
			continue
		}
		h, _ := t["host"].(string)
		if h == "" {
			h, _ = t["configHost"].(string)
		}
		if h != "" && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

func (r *mqlOrca) sshHosts() ([]any, error) {
	state, err := r.profileState()
	if err != nil {
		return nil, err
	}
	return llx.TArr2Raw(orcaSSHHosts(state.sshTargets)), nil
}

// orcaHome returns the home directory configPath sits in, for the files Orca
// keeps in ~/.orca. A configPath outside the default layout falls back to the
// target's home.
func (r *mqlOrca) orcaHome() (string, error) {
	osFamily := runtimeOSFamily(r.MqlRuntime)
	suffix := targetPathJoin(osFamily, "", orcaConfigDir(osFamily))
	if home, ok := strings.CutSuffix(r.ConfigPath.Data, suffix); ok && home != "" {
		return strings.TrimRight(home, `/\`), nil
	}
	return targetHomeDir(r.MqlRuntime)
}

// orcaLinearConnected reports whether Orca holds a Linear credential in
// <home>/.orca: linear-token.enc from older releases, or one file per
// workspace under linear-tokens. Only presence is checked.
func orcaLinearConnected(afs *afero.Afero, home string) (bool, error) {
	orcaDir := filepath.Join(home, ".orca")
	if _, err := afs.Stat(filepath.Join(orcaDir, "linear-token.enc")); err == nil {
		return true, nil
	} else if !isAbsentPath(err) {
		return false, classifyFsError(err)
	}
	entries, err := afs.ReadDir(filepath.Join(orcaDir, "linear-tokens"))
	if err != nil {
		if isAbsentPath(err) {
			return false, nil
		}
		return false, classifyFsError(err)
	}
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".enc") {
			return true, nil
		}
	}
	return false, nil
}

func (r *mqlOrca) linearConnected() (bool, error) {
	home, err := r.orcaHome()
	if err != nil {
		return false, err
	}
	return orcaLinearConnected(connectionAfs(r.MqlRuntime), home)
}

// orcaPairedMobileDevices counts the phones in orca-devices.json that have
// connected at least once, as Orca's own pairing list does. Device names and
// tokens are not read.
func orcaPairedMobileDevices(afs *afero.Afero, configPath string) (int64, error) {
	var devices []struct {
		Scope      string  `json:"scope"`
		LastSeenAt float64 `json:"lastSeenAt"`
	}
	if err := readJSONFileAfero(afs, configPath, "orca-devices.json", &devices); err != nil {
		if isAbsentPath(err) {
			return 0, nil
		}
		return 0, classifyFsError(err)
	}
	var n int64
	for _, d := range devices {
		if d.Scope == "mobile" && d.LastSeenAt > 0 {
			n++
		}
	}
	return n, nil
}

func (r *mqlOrca) pairedMobileDevices() (int64, error) {
	return orcaPairedMobileDevices(connectionAfs(r.MqlRuntime), r.ConfigPath.Data)
}

// orcaAgentEnabled reports whether at least one of the given Orca agent ids
// is enabled. Claude Code has two: "claude" and Agent Teams,
// "claude-agent-teams". None is when Orca is absent.
func (r *mqlOrca) orcaAgentEnabled(ids ...string) (bool, error) {
	state, err := r.profileState()
	if err != nil {
		return false, err
	}
	if state.absent {
		return false, nil
	}
	disabled := orcaDisabledAgents(state.settings)
	for _, id := range ids {
		if !slices.Contains(disabled, id) {
			return true, nil
		}
	}
	return false, nil
}

func (r *mqlOrca) claudeCode() (*mqlClaudeCode, error) {
	ok, err := r.orcaAgentEnabled("claude", "claude-agent-teams")
	if err != nil || !ok {
		r.ClaudeCode.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, err
	}
	res, err := NewResource(r.MqlRuntime, "claude.code", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlClaudeCode), nil
}

func (r *mqlOrca) openaiCodex() (*mqlOpenaiCodex, error) {
	ok, err := r.orcaAgentEnabled("codex")
	if err != nil || !ok {
		r.OpenaiCodex.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, err
	}
	res, err := NewResource(r.MqlRuntime, "openai.codex", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenaiCodex), nil
}

func (r *mqlOrca) opencode() (*mqlOpencode, error) {
	ok, err := r.orcaAgentEnabled("opencode", "opencode2")
	if err != nil || !ok {
		r.Opencode.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, err
	}
	res, err := NewResource(r.MqlRuntime, "opencode", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpencode), nil
}

func (r *mqlOrca) pi() (*mqlPi, error) {
	ok, err := r.orcaAgentEnabled("pi")
	if err != nil || !ok {
		r.Pi.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, err
	}
	res, err := NewResource(r.MqlRuntime, "pi", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return res.(*mqlPi), nil
}
