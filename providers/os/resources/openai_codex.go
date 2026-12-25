// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/core/resources/versions/semver"
	"go.mondoo.com/mql/types"
)

const defaultCodexConfigDir = ".codex"

func initOpenaiCodex(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initConfigPath(runtime, args, "openai.codex", defaultCodexConfigDir)
}

func (r *mqlOpenaiCodex) id() (string, error) {
	return "openai.codex/" + r.ConfigPath.Data, nil
}

func (r *mqlOpenaiCodex) codexDir() string {
	return r.ConfigPath.Data
}

// afs returns an afero.Afero wrapping the connection's filesystem.
func (r *mqlOpenaiCodex) afs() *afero.Afero {
	return connectionAfs(r.MqlRuntime)
}

func (r *mqlOpenaiCodex) authMode() (string, error) {
	auth, err := r.loadAuth()
	if err != nil {
		return "", err
	}
	return auth.AuthMode, nil
}

func (r *mqlOpenaiCodex) accountId() (string, error) {
	auth, err := r.loadAuth()
	if err != nil {
		return "", err
	}
	if auth.Tokens == nil {
		return "", nil
	}
	return auth.Tokens.AccountID, nil
}

// idToken returns the account claims of the ChatGPT login in auth.json, all
// empty when there is no such login.
func (r *mqlOpenaiCodex) idToken() (codexIDToken, error) {
	auth, err := r.loadAuth()
	if err != nil {
		return codexIDToken{}, err
	}
	if auth.Tokens == nil {
		return codexIDToken{}, nil
	}
	if auth.Tokens.IDToken.malformed {
		return codexIDToken{}, llx.MalformedData(errors.New("cannot decode the id token in Codex's auth.json"))
	}
	return auth.Tokens.IDToken, nil
}

func (r *mqlOpenaiCodex) email() (string, error) {
	token, err := r.idToken()
	if err != nil {
		return "", err
	}
	return stringOrNull(&r.Email, token.email), nil
}

func (r *mqlOpenaiCodex) plan() (string, error) {
	token, err := r.idToken()
	if err != nil {
		return "", err
	}
	return stringOrNull(&r.Plan, token.plan), nil
}

func (r *mqlOpenaiCodex) userId() (string, error) {
	token, err := r.idToken()
	if err != nil {
		return "", err
	}
	return stringOrNull(&r.UserId, token.userID), nil
}

func (r *mqlOpenaiCodex) lastRefresh() (string, error) {
	auth, err := r.loadAuth()
	if err != nil {
		return "", err
	}
	return auth.LastRefresh, nil
}

// codexConfig captures the top-level model settings and the user-configured
// MCP servers from config.toml.
type codexConfig struct {
	Model         string `toml:"model"`
	ModelProvider string `toml:"model_provider"`
	// Profile names the `[profiles.<name>]` table that applies by default.
	Profile  string                  `toml:"profile"`
	Profiles map[string]codexProfile `toml:"profiles"`
	// ModelProviders are the `[model_providers.<id>]` tables that define
	// providers beyond the built-in ones.
	ModelProviders map[string]codexModelProvider `toml:"model_providers"`
	// McpServers are the `[mcp_servers.<name>]` tables. A stdio server sets
	// command/args/env; a streamable HTTP server sets url.
	McpServers map[string]codexTomlMcpServer `toml:"mcp_servers"`
	// Plugins are the `[plugins."<plugin>@<marketplace>"]` tables. Codex loads an
	// installed plugin only when its table sets enabled = true.
	Plugins map[string]struct {
		Enabled bool `toml:"enabled"`
	} `toml:"plugins"`
}

// codexEnabledPlugins returns the active directory of every plugin installed in
// codexDir and enabled in its config.toml. Codex installs a plugin under
// plugins/cache/<marketplace>/<plugin>/<version> and enables it with
// [plugins."<plugin>@<marketplace>"] enabled = true. The active version is
// "local" when present, otherwise the highest one.
//
// .tmp/plugins is not read: it is Codex's copy of the whole curated plugin
// catalog (github.com/openai/plugins), refreshed at startup, not what the user
// installed.
func codexEnabledPlugins(afs *afero.Afero, codexDir string) []subdirEntry {
	data, err := afs.ReadFile(filepath.Join(codexDir, "config.toml"))
	if err != nil {
		return nil
	}
	var cfg codexConfig
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return nil
	}
	return codexPluginDirs(afs, codexDir, &cfg)
}

// codexPluginDirs is codexEnabledPlugins for an already parsed config.toml.
func codexPluginDirs(afs *afero.Afero, codexDir string, cfg *codexConfig) []subdirEntry {
	var result []subdirEntry
	for key, p := range cfg.Plugins {
		name, marketplace, ok := strings.Cut(key, "@")
		if !p.Enabled || !ok || !isSafePathSegment(name) || !isSafePathSegment(marketplace) {
			continue
		}
		versions, err := listSubdirsAfero(afs, filepath.Join(codexDir, "plugins", "cache", marketplace, name))
		if err != nil || len(versions) == 0 {
			continue
		}
		result = append(result, subdirEntry{name: name, path: codexActiveVersion(versions).path})
	}
	sort.Slice(result, func(i, j int) bool { return result[i].name < result[j].name })
	return result
}

// codexActiveVersion picks the version directory Codex loads: "local" when
// present, otherwise the highest version. versions must not be empty.
func codexActiveVersion(versions []subdirEntry) subdirEntry {
	active := versions[0]
	for _, v := range versions {
		if v.name == "local" {
			return v
		}
		if c, err := (semver.Parser{}).Compare(v.name, active.name); err == nil && c > 0 {
			active = v
		}
	}
	return active
}

// isSafePathSegment reports whether s can be joined as one path element.
func isSafePathSegment(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, `/\`)
}

// codexTomlMcpServer is one `[mcp_servers.<name>]` table in config.toml.
// A streamable HTTP server sends static http_headers, headers whose values
// come from environment variables (env_http_headers), a bearer token read
// from bearer_token_env_var, or headers printed by http_headers_helper.
// env_vars lists more environment variables passed to a stdio server, as
// names or {name, source} tables. enabled = false turns the server off.
type codexTomlMcpServer struct {
	Command string            `toml:"command"`
	Args    []string          `toml:"args"`
	Env     map[string]string `toml:"env"`
	URL     string            `toml:"url"`

	EnvVars           []any             `toml:"env_vars"`
	HTTPHeaders       map[string]string `toml:"http_headers"`
	EnvHTTPHeaders    map[string]string `toml:"env_http_headers"`
	BearerTokenEnvVar string            `toml:"bearer_token_env_var"`
	HTTPHeadersHelper string            `toml:"http_headers_helper"`
	Enabled           *bool             `toml:"enabled"`
}

// envNames returns the names of the environment variables the server gets:
// the keys of env and every entry of env_vars.
func (s codexTomlMcpServer) envNames() []string {
	names := mapKeys(s.Env)
	for _, v := range s.EnvVars {
		switch e := v.(type) {
		case string:
			names = append(names, e)
		case map[string]any:
			if n, ok := e["name"].(string); ok {
				names = append(names, n)
			}
		}
	}
	return mcpNames(names)
}

// hasEnv reports whether the server gets environment variables, set in env or
// passed through from Codex's environment by env_vars.
func (s codexTomlMcpServer) hasEnv() bool {
	return len(s.envNames()) > 0
}

// headerNames returns the names of the HTTP headers configured for the
// server, from http_headers and env_http_headers.
func (s codexTomlMcpServer) headerNames() []string {
	return mcpNames(mapKeys(s.HTTPHeaders), mapKeys(s.EnvHTTPHeaders))
}

// hasHeaders reports whether the server sends configured HTTP headers,
// including a bearer token or headers from a helper command.
func (s codexTomlMcpServer) hasHeaders() bool {
	return len(s.HTTPHeaders) > 0 || len(s.EnvHTTPHeaders) > 0 ||
		s.BearerTokenEnvVar != "" || s.HTTPHeadersHelper != ""
}

// enabled reports whether the server is on. Codex runs a server unless its
// table sets enabled = false.
func (s codexTomlMcpServer) enabled() bool {
	return s.Enabled == nil || *s.Enabled
}

// mqlOpenaiCodexInternal caches the parsed config.toml so that model() and
// modelProvider() do not each re-read and re-parse it, and the approval and
// sandbox posture computed from every configuration layer.
type mqlOpenaiCodexInternal struct {
	configOnce      sync.Once
	cachedConfig    *codexConfig
	cachedConfigErr error

	policyOnce sync.Once
	policy     *codexPolicy
	policyErr  error

	pluginsOnce    sync.Once
	enabledPlugins []subdirEntry
	enabledErr     error
}

// loadEnabledPlugins returns the enabled plugins of the configuration directory,
// computed once from the cached config.toml and shared by plugins(),
// mcpServers() and connectors().
func (r *mqlOpenaiCodex) loadEnabledPlugins() ([]subdirEntry, error) {
	r.pluginsOnce.Do(func() {
		cfg, err := r.loadConfig()
		if err != nil {
			r.enabledErr = err
			return
		}
		r.enabledPlugins = codexPluginDirs(r.afs(), r.codexDir(), cfg)
	})
	return r.enabledPlugins, r.enabledErr
}

func (r *mqlOpenaiCodex) loadConfig() (*codexConfig, error) {
	r.configOnce.Do(func() {
		r.cachedConfig, r.cachedConfigErr = r.readConfig()
	})
	return r.cachedConfig, r.cachedConfigErr
}

func (r *mqlOpenaiCodex) readConfig() (*codexConfig, error) {
	data, err := r.afs().ReadFile(filepath.Join(r.codexDir(), "config.toml"))
	if err != nil {
		if os.IsNotExist(err) {
			return &codexConfig{}, nil
		}
		return nil, err
	}
	var cfg codexConfig
	if err := toml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse codex config.toml: %w", err)
	}
	return &cfg, nil
}

func (r *mqlOpenaiCodex) model() (string, error) {
	cfg, err := r.loadConfig()
	if err != nil {
		return "", err
	}
	return cfg.Model, nil
}

func (r *mqlOpenaiCodex) modelProvider() (string, error) {
	cfg, err := r.loadConfig()
	if err != nil {
		return "", err
	}
	return cfg.ModelProvider, nil
}

func (r *mqlOpenaiCodex) plugins() ([]any, error) {
	afs := r.afs()
	var result []any
	enabled, err := r.loadEnabledPlugins()
	if err != nil {
		return nil, err
	}
	for _, dir := range enabled {
		p := codexPluginInfo{name: dir.name}

		// Read plugin.json
		var pj codexPluginJSON
		if err := readJSONFileAfero(afs, dir.path, ".codex-plugin/plugin.json", &pj); err == nil {
			p.version = pj.Version
			p.description = pj.Description
			if pj.Author != nil {
				p.author = pj.Author.Name
			}
			if pj.Interface != nil {
				p.category = pj.Interface.Category
				p.capabilities = pj.Interface.Capabilities
			}
		}

		// Collect skill names from skills directory
		skillsDir := filepath.Join(dir.path, "skills")
		if skillSubdirs, err := listSubdirsAfero(afs, skillsDir); err == nil {
			for _, sd := range skillSubdirs {
				p.skillNames = append(p.skillNames, sd.name)
			}
		}

		// Check for MCP config
		mcpExists, _ := afs.Exists(filepath.Join(dir.path, ".mcp.json"))
		p.hasMcp = mcpExists

		p.hasHooks = codexPluginHasHooks(afs, dir.path, pj.Hooks)

		capAny := make([]any, len(p.capabilities))
		for i, c := range p.capabilities {
			capAny[i] = c
		}
		skillAny := make([]any, len(p.skillNames))
		for i, s := range p.skillNames {
			skillAny[i] = s
		}

		res, err := NewResource(r.MqlRuntime, "openai.codex.plugin", map[string]*llx.RawData{
			"__id":         llx.StringData(aiChildID("openai.codex.plugin", r.codexDir(), dir.name)),
			"name":         llx.StringData(dir.name),
			"version":      llx.StringData(p.version),
			"description":  llx.StringData(p.description),
			"author":       llx.StringData(p.author),
			"category":     llx.StringData(p.category),
			"capabilities": llx.ArrayData(capAny, types.String),
			"skillNames":   llx.ArrayData(skillAny, types.String),
			"hasMcp":       llx.BoolData(p.hasMcp),
			"hasHooks":     llx.BoolData(p.hasHooks),
		})
		if err != nil {
			return nil, err
		}
		result = append(result, res)
	}
	return result, nil
}

func (r *mqlOpenaiCodex) skills() ([]any, error) {
	afs := r.afs()
	var result []any
	seen := map[string]struct{}{}

	dirs, err := r.codexDirs()
	if err != nil {
		return nil, err
	}
	for _, codexDir := range dirs {
		for _, dir := range codexSkillDirs(afs, codexDir) {
			res, err := r.readCodexSkill(afs, dir.name, dir.path, dir.plugin, seen)
			if err != nil {
				return nil, err
			}
			if res != nil {
				result = append(result, res)
			}
		}
	}

	return result, nil
}

// codexSkillDir is a directory that may hold a Codex skill's SKILL.md.
type codexSkillDir struct {
	name   string
	path   string
	plugin string // "system" for bundled skills, the plugin name, or "" for user skills
}

// codexSkillDirs lists the skill directories under one Codex config dir:
//
//   - user skills, installed directly under skills/<name>
//   - Codex's bundled skills under skills/.system/<name>
//   - skills of enabled plugins under plugins/cache/<marketplace>/<plugin>/<version>/skills/<name>
//
// Hidden directories under skills/ other than .system are not skills.
// Missing or unreadable directories are skipped.
func codexSkillDirs(afs *afero.Afero, codexDir string) []codexSkillDir {
	var dirs []codexSkillDir

	skillsDir := filepath.Join(codexDir, "skills")
	if subdirs, err := listSubdirsAfero(afs, skillsDir); err == nil {
		for _, d := range subdirs {
			if strings.HasPrefix(d.name, ".") {
				continue
			}
			dirs = append(dirs, codexSkillDir{name: d.name, path: d.path})
		}
	}

	if subdirs, err := listSubdirsAfero(afs, filepath.Join(skillsDir, ".system")); err == nil {
		for _, d := range subdirs {
			dirs = append(dirs, codexSkillDir{name: d.name, path: d.path, plugin: "system"})
		}
	}

	for _, pluginDir := range codexEnabledPlugins(afs, codexDir) {
		skillDirs, err := listSubdirsAfero(afs, filepath.Join(pluginDir.path, "skills"))
		if err != nil {
			continue
		}
		for _, d := range skillDirs {
			dirs = append(dirs, codexSkillDir{name: d.name, path: d.path, plugin: pluginDir.name})
		}
	}

	return dirs
}

// codexDirs returns the codex config dirs to scan: every user's ~/.codex, or
// the explicit configPath override when it is not a per-user default.
func (r *mqlOpenaiCodex) codexDirs() ([]string, error) {
	return resolvePerUserDirs(r.MqlRuntime, r.codexDir(), defaultCodexConfigDir, defaultCodexConfigDir, r.codexDir())
}

// readCodexSkill reads a single SKILL.md, deduping by source path. Returns nil
// when the file is unreadable or already seen.
func (r *mqlOpenaiCodex) readCodexSkill(afs *afero.Afero, name, dirPath, plugin string, seen map[string]struct{}) (*mqlOpenaiCodexSkill, error) {
	skillPath := filepath.Join(dirPath, "SKILL.md")
	if _, ok := seen[skillPath]; ok {
		return nil, nil
	}
	// Mark seen before reading so an unreadable file isn't retried when the same
	// path appears under more than one codex dir (matches collectSkillFiles).
	seen[skillPath] = struct{}{}
	data, err := afs.ReadFile(skillPath)
	if err != nil {
		return nil, nil
	}
	return newCodexSkillResource(r.MqlRuntime, parseSkillMd(name, skillPath, string(data)), plugin)
}

func (r *mqlOpenaiCodex) mcpServers() ([]any, error) {
	var result []any

	// Servers the user configured in config.toml. No plugin declared them, so
	// `plugin` is empty.
	cfg, err := r.loadConfig()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(cfg.McpServers))
	for name := range cfg.McpServers {
		names = append(names, name)
	}
	sort.Strings(names)
	configFile := filepath.Join(r.codexDir(), "config.toml")
	for _, name := range names {
		srv := cfg.McpServers[name]
		fields := map[string]*llx.RawData{
			"__id":    llx.StringData(aiChildID("openai.codex.mcpServer", r.codexDir(), "", name)),
			"name":    llx.StringData(name),
			"type":    llx.StringData(deriveMcpTransport("", srv.Command, srv.URL)),
			"command": llx.StringData(srv.Command),
			"args":    mcpArgsData(srv.Args),
			"url":     llx.StringData(redactURL(srv.URL)),
			"hasEnv":  llx.BoolData(srv.hasEnv()),
			"note":    llx.StringData(""),
			"plugin":  llx.StringData(""),

			"hasHeaders":  llx.BoolData(srv.hasHeaders()),
			"headerNames": mcpHeaderNamesData(srv.headerNames()),
			"enabled":     llx.BoolData(srv.enabled()),
			"source":      llx.StringData(configFile),
		}
		setMcpServerShape(fields, srv.Command, srv.Args, srv.URL, srv.envNames())
		res, err := NewResource(r.MqlRuntime, "openai.codex.mcpServer", fields)
		if err != nil {
			return nil, err
		}
		result = append(result, res)
	}

	// Servers declared by installed plugins.
	afs := r.afs()
	enabled, err := r.loadEnabledPlugins()
	if err != nil {
		return nil, err
	}
	for _, dir := range enabled {
		mcpPath := filepath.Join(dir.path, ".mcp.json")

		var mcpConfig struct {
			McpServers map[string]codexMcpServerEntry `json:"mcpServers"`
		}
		data, err := afs.ReadFile(mcpPath)
		if err != nil {
			continue
		}
		if err := unmarshalJSONConfig(data, &mcpConfig); err != nil {
			continue
		}

		for name, srv := range mcpConfig.McpServers {
			fields := map[string]*llx.RawData{
				"__id":    llx.StringData(aiChildID("openai.codex.mcpServer", r.codexDir(), dir.name, name)),
				"name":    llx.StringData(name),
				"type":    llx.StringData(deriveMcpTransport(srv.Type, srv.Command, srv.URL)),
				"command": llx.StringData(srv.Command),
				"args":    mcpArgsData(srv.Args),
				"url":     llx.StringData(redactURL(srv.URL)),
				"hasEnv":  llx.BoolData(len(srv.Env) > 0),
				"note":    llx.StringData(srv.Note),
				"plugin":  llx.StringData(dir.name),

				"hasHeaders":  llx.BoolData(len(srv.Headers) > 0),
				"headerNames": mcpHeaderNamesData(mapKeys(srv.Headers)),
				"enabled":     llx.BoolData(srv.Enabled == nil || *srv.Enabled),
				"source":      llx.StringData(mcpPath),
			}
			setMcpServerShape(fields, srv.Command, srv.Args, srv.URL, mapKeys(srv.Env))
			res, err := NewResource(r.MqlRuntime, "openai.codex.mcpServer", fields)
			if err != nil {
				return nil, err
			}
			result = append(result, res)
		}
	}
	return result, nil
}

func (r *mqlOpenaiCodex) connectors() ([]any, error) {
	afs := r.afs()
	var result []any
	enabled, err := r.loadEnabledPlugins()
	if err != nil {
		return nil, err
	}
	for _, dir := range enabled {
		var appConfig struct {
			Apps map[string]struct {
				ID string `json:"id"`
			} `json:"apps"`
		}
		if err := readJSONFileAfero(afs, dir.path, ".app.json", &appConfig); err != nil {
			continue
		}

		for connName, app := range appConfig.Apps {
			res, err := NewResource(r.MqlRuntime, "openai.codex.connector", map[string]*llx.RawData{
				"__id":   llx.StringData(aiChildID("openai.codex.connector", r.codexDir(), dir.name, connName)),
				"name":   llx.StringData(connName),
				"id":     llx.StringData(app.ID),
				"plugin": llx.StringData(dir.name),
			})
			if err != nil {
				return nil, err
			}
			result = append(result, res)
		}
	}
	return result, nil
}

// Helper types

type codexAuthJSON struct {
	AuthMode    string           `json:"auth_mode"`
	Tokens      *codexTokensJSON `json:"tokens"`
	LastRefresh string           `json:"last_refresh"`
}

type codexTokensJSON struct {
	AccountID string       `json:"account_id"`
	IDToken   codexIDToken `json:"id_token"`
}

type codexPluginJSON struct {
	Version     string              `json:"version"`
	Hooks       json.RawMessage     `json:"hooks"`
	Description string              `json:"description"`
	Author      *codexAuthorJSON    `json:"author"`
	Interface   *codexInterfaceJSON `json:"interface"`
}

// codexPluginHasHooks reports whether a plugin declares hooks. Codex reads
// them from the manifest's `hooks` entry (a path, a list of paths, an inline
// hooks object, or a list of them) when present, otherwise from the plugin's
// hooks/hooks.json (codex-rs/core-plugins/src/loader.rs).
func codexPluginHasHooks(afs *afero.Afero, pluginDir string, manifestHooks json.RawMessage) bool {
	switch v := bytes.TrimSpace(manifestHooks); {
	case len(v) == 0 || bytes.Equal(v, []byte("null")):
		exists, _ := afs.Exists(filepath.Join(pluginDir, "hooks", "hooks.json"))
		return exists
	case bytes.Equal(v, []byte(`""`)), bytes.Equal(v, []byte("[]")), bytes.Equal(v, []byte("{}")):
		return false
	default:
		return true
	}
}

type codexAuthorJSON struct {
	Name string `json:"name"`
}

type codexInterfaceJSON struct {
	Category     string   `json:"category"`
	Capabilities []string `json:"capabilities"`
}

type codexMcpServerEntry struct {
	Type    string            `json:"type"`
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	URL     string            `json:"url"`
	Env     map[string]string `json:"env"`
	Note    string            `json:"note"`
	Headers map[string]string `json:"headers"`
	Enabled *bool             `json:"enabled"`
}

type codexPluginInfo struct {
	name         string
	version      string
	description  string
	author       string
	category     string
	capabilities []string
	skillNames   []string
	hasMcp       bool
	hasHooks     bool
}

func (r *mqlOpenaiCodex) loadAuth() (*codexAuthJSON, error) {
	var auth codexAuthJSON
	err := readJSONFileAfero(r.afs(), r.codexDir(), "auth.json", &auth)
	if err != nil {
		if os.IsNotExist(err) {
			return &codexAuthJSON{}, nil
		}
		return nil, err
	}
	return &auth, nil
}

func newCodexSkillResource(runtime *plugin.Runtime, skill skillInfo, pluginName string) (*mqlOpenaiCodexSkill, error) {
	res, err := NewResource(runtime, "openai.codex.skill", map[string]*llx.RawData{
		"__id":        llx.StringData("openai.codex.skill/" + skill.source),
		"name":        llx.StringData(skill.name),
		"description": llx.StringData(skill.description),
		"source":      llx.StringData(skill.source),
		"plugin":      llx.StringData(pluginName),
		"content":     llx.StringData(skill.content),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlOpenaiCodexSkill), nil
}

// Stub ID methods for child resources

func (r *mqlOpenaiCodexPlugin) id() (string, error) {
	return "openai.codex.plugin/" + r.Name.Data, nil
}

func (r *mqlOpenaiCodexSkill) id() (string, error) {
	return "openai.codex.skill/" + r.Source.Data, nil
}

func (r *mqlOpenaiCodexSkill) sha256() (string, error) {
	return contentSHA256(r.Content.Data), nil
}

func (r *mqlOpenaiCodexSkill) purl() (string, error) {
	return skillPURL(connectionAfs(r.MqlRuntime), r.Source.Data), nil
}

func (r *mqlOpenaiCodexMcpServer) running() (*llx.AssetValue, error) {
	return mcpServerAsset(r), nil
}

// MqlAsset implements plugin.AssetSource: the asset the `running` anchor stands
// for, with the connection needed to reach it. See mcpServerAssetFor.
func (r *mqlOpenaiCodexMcpServer) MqlAsset() (*inventory.Asset, error) {
	return mcpServerAssetFor(r.MqlRuntime, r)
}

func (r *mqlOpenaiCodexMcpServer) id() (string, error) {
	return "openai.codex.mcpServer/" + r.Plugin.Data + "/" + r.Name.Data, nil
}

func (r *mqlOpenaiCodexConnector) id() (string, error) {
	return "openai.codex.connector/" + r.Plugin.Data + "/" + r.Name.Data, nil
}

func (r *mqlOpenaiCodexRepo) id() (string, error) {
	return "openai.codex.repo/" + r.Path.Data, nil
}

func (r *mqlOpenaiCodex) repos() ([]any, error) {
	return gitReposFromPaths(r.MqlRuntime, "openai.codex.repo", r.sessionWorkingDirs())
}

// sessionWorkingDirs collects the deduplicated working directories recorded in
// Codex session rollout files under <configDir>/sessions. Each rollout-*.jsonl
// begins with a session_meta record carrying the cwd; only that first line is
// read (the remainder of the file is the full conversation). A missing or
// unreadable sessions tree yields no directories.
func (r *mqlOpenaiCodex) sessionWorkingDirs() []string {
	afs := r.afs()
	sessionsDir := filepath.Join(r.codexDir(), "sessions")

	seen := map[string]struct{}{}
	var dirs []string
	_ = afs.Walk(sessionsDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		name := info.Name()
		if !strings.HasPrefix(name, "rollout-") || !strings.HasSuffix(name, ".jsonl") {
			return nil
		}
		cwd := codexSessionCwd(afs, path)
		if cwd == "" {
			return nil
		}
		if _, ok := seen[cwd]; ok {
			return nil
		}
		seen[cwd] = struct{}{}
		dirs = append(dirs, cwd)
		return nil
	})
	return dirs
}

// codexSessionCwd returns the working directory recorded by a rollout file.
func codexSessionCwd(afs *afero.Afero, path string) string {
	return readCodexSessionMeta(afs, path).Cwd
}

// codexSessionMeta is the part of a rollout file's session_meta record read here.
type codexSessionMeta struct {
	Cwd        string `json:"cwd"`
	CliVersion string `json:"cli_version"`
}

// readCodexSessionMeta reads only the first line of a rollout file and returns
// the payload of its session_meta record. It is zero on any read or parse
// failure, or when the first record is not a session_meta.
func readCodexSessionMeta(afs *afero.Afero, path string) codexSessionMeta {
	f, err := afs.Open(path)
	if err != nil {
		return codexSessionMeta{}
	}
	defer f.Close()

	line, err := bufio.NewReader(f).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return codexSessionMeta{}
	}

	var meta struct {
		Type    string           `json:"type"`
		Payload codexSessionMeta `json:"payload"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(line), &meta); err != nil || meta.Type != "session_meta" {
		return codexSessionMeta{}
	}
	return meta.Payload
}

// codexSessionVersionReads bounds the rollout files codexSessionVersion opens.
const codexSessionVersionReads = 5

// codexSessionVersion returns the cli_version of the newest session under
// <configDir>/sessions that records one. Sessions are filed as
// YYYY/MM/DD/rollout-<start time>-<id>.jsonl, so it walks names in descending
// order and stops early instead of reading the whole history. Empty when there
// is none.
func codexSessionVersion(afs *afero.Afero, configDir string) string {
	reads := codexSessionVersionReads
	var newest func(dir string) string
	newest = func(dir string) string {
		entries, err := afs.ReadDir(dir)
		if err != nil {
			return ""
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() > entries[j].Name() })
		for _, e := range entries {
			if reads == 0 {
				break
			}
			name := e.Name()
			path := filepath.Join(dir, name)
			if e.IsDir() {
				if v := newest(path); v != "" {
					return v
				}
				continue
			}
			if !strings.HasPrefix(name, "rollout-") || !strings.HasSuffix(name, ".jsonl") {
				continue
			}
			reads--
			if v := readCodexSessionMeta(afs, path).CliVersion; v != "" && isSemverVersion(v) {
				return v
			}
		}
		return ""
	}
	return newest(filepath.Join(configDir, "sessions"))
}
