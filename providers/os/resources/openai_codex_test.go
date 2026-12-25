// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/BurntSushi/toml"
	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// createTestCodexConfig creates a temporary directory tree mimicking an OpenAI Codex
// config directory and returns its path.
func createTestCodexConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()

	// auth.json
	writeTestFile(t, dir, "auth.json", `{
		"auth_mode": "chatgpt",
		"tokens": {
			"account_id": "test-account-uuid"
		},
		"last_refresh": "2026-04-01T12:00:00Z"
	}`)

	// Installed plugins live under plugins/cache/<marketplace>/<plugin>/<version>
	// and load only when config.toml enables them.
	writeTestFile(t, dir, "config.toml", `
[plugins."github@openai-curated"]
enabled = true

[plugins."cloudflare@openai-curated"]
enabled = true

[plugins."slack@openai-curated"]
enabled = true
`)

	// Plugin: github (with .codex-plugin/plugin.json, .app.json, skills)
	githubPluginDir := filepath.Join("plugins", "cache", "openai-curated", "github", "0.1.0")
	mkdirAllTest(t, dir, filepath.Join(githubPluginDir, ".codex-plugin"))
	mkdirAllTest(t, dir, filepath.Join(githubPluginDir, "skills", "gh-fix-ci"))
	mkdirAllTest(t, dir, filepath.Join(githubPluginDir, "skills", "github"))

	writeTestFile(t, dir, filepath.Join(githubPluginDir, ".codex-plugin", "plugin.json"), `{
		"name": "github",
		"version": "0.1.0",
		"description": "Inspect repositories, triage pull requests and issues.",
		"author": {"name": "OpenAI"},
		"interface": {
			"category": "Coding",
			"capabilities": ["Interactive", "Write"]
		}
	}`)
	writeTestFile(t, dir, filepath.Join(githubPluginDir, ".app.json"), `{
		"apps": {
			"github": {"id": "connector_abc123"}
		}
	}`)
	writeTestFile(t, dir, filepath.Join(githubPluginDir, "skills", "github", "SKILL.md"), `---
name: github
description: General GitHub triage and orientation.
---

# GitHub
`)
	writeTestFile(t, dir, filepath.Join(githubPluginDir, "skills", "gh-fix-ci", "SKILL.md"), `---
name: gh-fix-ci
description: Debug and fix failing CI checks.
---

# Fix CI
`)

	// Plugin: cloudflare (with .mcp.json, hooks/hooks.json)
	cfPluginDir := filepath.Join("plugins", "cache", "openai-curated", "cloudflare", "0.2.0")
	mkdirAllTest(t, dir, filepath.Join(cfPluginDir, ".codex-plugin"))
	mkdirAllTest(t, dir, filepath.Join(cfPluginDir, "hooks"))

	writeTestFile(t, dir, filepath.Join(cfPluginDir, ".codex-plugin", "plugin.json"), `{
		"name": "cloudflare",
		"version": "0.2.0",
		"description": "Edge computing platform.",
		"author": {"name": "OpenAI"},
		"interface": {
			"category": "Coding",
			"capabilities": ["Read"]
		}
	}`)
	writeTestFile(t, dir, filepath.Join(cfPluginDir, ".mcp.json"), `{
		"mcpServers": {
			"cloudflare-api": {
				"type": "http",
				"url": "https://mcp.cloudflare.com/mcp",
				"note": "Official Cloudflare API MCP server."
			},
			"local-fs": {
				"command": "npx",
				"args": ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
				"env": {"FS_TOKEN": "secret"}
			}
		}
	}`)
	writeTestFile(t, dir, filepath.Join(cfPluginDir, "hooks", "hooks.json"), `{
		"hooks": {"PostToolUse": []}
	}`)

	// Plugin: slack (minimal, with .app.json only)
	slackPluginDir := filepath.Join("plugins", "cache", "openai-curated", "slack", "local")
	mkdirAllTest(t, dir, slackPluginDir)
	writeTestFile(t, dir, filepath.Join(slackPluginDir, ".app.json"), `{
		"apps": {
			"slack": {"id": "asdk_app_slack123"}
		}
	}`)

	// System skill
	mkdirAllTest(t, dir, filepath.Join("skills", ".system", "imagegen"))
	writeTestFile(t, dir, filepath.Join("skills", ".system", "imagegen", "SKILL.md"), `---
name: imagegen
description: Generate or edit raster images.
---

# Image Generation
`)

	return dir
}

func TestCodexAuthParsing(t *testing.T) {
	afs := testAfero()
	dir := createTestCodexConfig(t)

	var auth codexAuthJSON
	err := readJSONFileAfero(afs, dir, "auth.json", &auth)
	require.NoError(t, err)
	assert.Equal(t, "chatgpt", auth.AuthMode)
	assert.Equal(t, "2026-04-01T12:00:00Z", auth.LastRefresh)
	require.NotNil(t, auth.Tokens)
	assert.Equal(t, "test-account-uuid", auth.Tokens.AccountID)
}

func TestCodexPluginParsing(t *testing.T) {
	afs := testAfero()
	dir := createTestCodexConfig(t)
	pluginDir := filepath.Join(dir, "plugins", "cache", "openai-curated", "github", "0.1.0")

	var pj codexPluginJSON
	err := readJSONFileAfero(afs, pluginDir, ".codex-plugin/plugin.json", &pj)
	require.NoError(t, err)
	assert.Equal(t, "0.1.0", pj.Version)
	assert.Equal(t, "Inspect repositories, triage pull requests and issues.", pj.Description)
	require.NotNil(t, pj.Author)
	assert.Equal(t, "OpenAI", pj.Author.Name)
	require.NotNil(t, pj.Interface)
	assert.Equal(t, "Coding", pj.Interface.Category)
	assert.Equal(t, []string{"Interactive", "Write"}, pj.Interface.Capabilities)
}

// Synthetic: plugin layouts built from codex-rs/core-plugins/src/loader.rs
// (default hooks/hooks.json, manifest `hooks` entry); no installed plugin
// showed these.
func TestCodexPluginHasHooks(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.WriteFile("/p/default/hooks/hooks.json", []byte(`{"hooks":{}}`), 0o644))
	require.NoError(t, afs.WriteFile("/p/rootfile/hooks.json", []byte(`{"hooks":{}}`), 0o644))
	require.NoError(t, afs.MkdirAll("/p/none", 0o755))

	assert.True(t, codexPluginHasHooks(afs, "/p/default", nil), "default hooks/hooks.json")
	assert.False(t, codexPluginHasHooks(afs, "/p/rootfile", nil), "a hooks.json at the plugin root is not read by Codex")
	assert.False(t, codexPluginHasHooks(afs, "/p/none", nil))
	assert.False(t, codexPluginHasHooks(afs, "/p/none", json.RawMessage(`null`)))
	assert.True(t, codexPluginHasHooks(afs, "/p/none", json.RawMessage(`"./config/hooks.json"`)), "manifest path")
	assert.True(t, codexPluginHasHooks(afs, "/p/none", json.RawMessage(`["./a.json", "./b.json"]`)), "manifest paths")
	assert.True(t, codexPluginHasHooks(afs, "/p/none", json.RawMessage(`{"PreToolUse": []}`)), "inline hooks")
	assert.False(t, codexPluginHasHooks(afs, "/p/default", json.RawMessage(`[]`)), "an empty manifest entry replaces the default file")
}

func TestCodexMcpServerParsing(t *testing.T) {
	afs := testAfero()
	dir := createTestCodexConfig(t)
	cfDir := filepath.Join(dir, "plugins", "cache", "openai-curated", "cloudflare", "0.2.0")

	data, err := afs.ReadFile(filepath.Join(cfDir, ".mcp.json"))
	require.NoError(t, err)

	var mcpConfig struct {
		McpServers map[string]codexMcpServerEntry `json:"mcpServers"`
	}
	require.NoError(t, json.Unmarshal(data, &mcpConfig))
	require.Contains(t, mcpConfig.McpServers, "cloudflare-api")

	srv := mcpConfig.McpServers["cloudflare-api"]
	assert.Equal(t, "http", srv.Type)
	assert.Equal(t, "https://mcp.cloudflare.com/mcp", srv.URL)
	assert.Equal(t, "Official Cloudflare API MCP server.", srv.Note)

	// stdio server: command/args/env are now captured too
	local := mcpConfig.McpServers["local-fs"]
	assert.Equal(t, "npx", local.Command)
	assert.Equal(t, []string{"-y", "@modelcontextprotocol/server-filesystem", "/tmp"}, local.Args)
	assert.NotEmpty(t, local.Env)
	assert.Equal(t, mcpTransportStdio, deriveMcpTransport(local.Type, local.Command, local.URL))
}

func TestCodexConnectorParsing(t *testing.T) {
	afs := testAfero()
	dir := createTestCodexConfig(t)
	githubDir := filepath.Join(dir, "plugins", "cache", "openai-curated", "github", "0.1.0")

	var appConfig struct {
		Apps map[string]struct {
			ID string `json:"id"`
		} `json:"apps"`
	}
	err := readJSONFileAfero(afs, githubDir, ".app.json", &appConfig)
	require.NoError(t, err)
	require.Contains(t, appConfig.Apps, "github")
	assert.Equal(t, "connector_abc123", appConfig.Apps["github"].ID)
}

func TestCodexSkillDirs(t *testing.T) {
	mem := afero.NewMemMapFs()
	for _, d := range []string{
		"/home/u/.codex/skills/my-skill",           // user-installed
		"/home/u/.codex/skills/other-skill",        // user-installed
		"/home/u/.codex/skills/.system/imagegen",   // bundled with Codex
		"/home/u/.codex/skills/.cache/not-a-skill", // hidden, not a skill dir
		"/home/u/.codex/plugins/cache/openai-curated/github/0.1.0/skills/gh-fix-ci",
		"/home/u/.codex/plugins/cache/openai-curated/empty/0.1.0",              // plugin without skills
		"/home/u/.codex/plugins/cache/openai-curated/figma/1.0.0/skills/figma", // installed, disabled
		"/home/u/.codex/.tmp/plugins/plugins/vercel/skills/deploy",             // catalog, not installed
	} {
		require.NoError(t, mem.MkdirAll(d, 0o755))
	}
	require.NoError(t, afero.WriteFile(mem, "/home/u/.codex/config.toml", []byte(`
[plugins."github@openai-curated"]
enabled = true
[plugins."empty@openai-curated"]
enabled = true
[plugins."figma@openai-curated"]
enabled = false
`), 0o644))
	// A file directly under skills/ is not a skill directory.
	require.NoError(t, afero.WriteFile(mem, "/home/u/.codex/skills/README.md", []byte("x"), 0o644))

	got := codexSkillDirs(&afero.Afero{Fs: mem}, "/home/u/.codex")
	assert.Equal(t, []codexSkillDir{
		{name: "my-skill", path: "/home/u/.codex/skills/my-skill"},
		{name: "other-skill", path: "/home/u/.codex/skills/other-skill"},
		{name: "imagegen", path: "/home/u/.codex/skills/.system/imagegen", plugin: "system"},
		{name: "gh-fix-ci", path: "/home/u/.codex/plugins/cache/openai-curated/github/0.1.0/skills/gh-fix-ci", plugin: "github"},
	}, got)
}

func TestCodexSkillDirsMissingConfigDir(t *testing.T) {
	assert.Empty(t, codexSkillDirs(&afero.Afero{Fs: afero.NewMemMapFs()}, "/home/u/.codex"))
}

func TestCodexSkillParsing(t *testing.T) {
	afs := testAfero()
	dir := createTestCodexConfig(t)

	skillPath := filepath.Join(dir, "plugins", "cache", "openai-curated", "github", "0.1.0", "skills", "github", "SKILL.md")
	data, err := afs.ReadFile(skillPath)
	require.NoError(t, err)

	skill := parseSkillMd("github", skillPath, string(data))
	assert.Equal(t, "github", skill.name)
	assert.Equal(t, "General GitHub triage and orientation.", skill.description)
	assert.Equal(t, skillPath, skill.source)
}

func TestCodexConfigIntegration(t *testing.T) {
	afs := testAfero()
	dir := createTestCodexConfig(t)

	// Auth
	var auth codexAuthJSON
	require.NoError(t, readJSONFileAfero(afs, dir, "auth.json", &auth))
	assert.Equal(t, "chatgpt", auth.AuthMode)
	assert.Equal(t, "test-account-uuid", auth.Tokens.AccountID)

	// Plugins with metadata
	plugins := codexEnabledPlugins(afs, dir)
	require.Len(t, plugins, 3)
	pluginDir := map[string]string{}
	for _, p := range plugins {
		pluginDir[p.name] = p.path
	}

	// github plugin
	var ghPlugin codexPluginJSON
	require.NoError(t, readJSONFileAfero(afs, pluginDir["github"], ".codex-plugin/plugin.json", &ghPlugin))
	assert.Equal(t, "0.1.0", ghPlugin.Version)

	// cloudflare plugin has MCP
	var mcpConfig struct {
		McpServers map[string]codexMcpServerEntry `json:"mcpServers"`
	}
	mcpData, err := afs.ReadFile(filepath.Join(pluginDir["cloudflare"], ".mcp.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(mcpData, &mcpConfig))
	assert.Len(t, mcpConfig.McpServers, 2)

	// Connectors from github and slack
	var ghApp struct {
		Apps map[string]struct {
			ID string `json:"id"`
		} `json:"apps"`
	}
	require.NoError(t, readJSONFileAfero(afs, pluginDir["github"], ".app.json", &ghApp))
	assert.Equal(t, "connector_abc123", ghApp.Apps["github"].ID)

	var slackApp struct {
		Apps map[string]struct {
			ID string `json:"id"`
		} `json:"apps"`
	}
	require.NoError(t, readJSONFileAfero(afs, pluginDir["slack"], ".app.json", &slackApp))
	assert.Equal(t, "asdk_app_slack123", slackApp.Apps["slack"].ID)

	// System skill
	skillData, err := afs.ReadFile(filepath.Join(dir, "skills", ".system", "imagegen", "SKILL.md"))
	require.NoError(t, err)
	skill := parseSkillMd("imagegen", "imagegen/SKILL.md", string(skillData))
	assert.Equal(t, "imagegen", skill.name)
	assert.Equal(t, "Generate or edit raster images.", skill.description)
}

func TestCodexSessionCwd(t *testing.T) {
	afs := testAfero()
	dir := t.TempDir()

	// valid session_meta first line, followed by other records
	writeTestFile(t, dir, "rollout-valid.jsonl",
		`{"timestamp":"2026-05-05T09:13:01Z","type":"session_meta","payload":{"id":"abc","cwd":"/pub/go/src/go.mondoo.com/mql","cli_version":"0.128.0"}}`+"\n"+
			`{"type":"message","payload":{"role":"user"}}`+"\n")
	assert.Equal(t, "/pub/go/src/go.mondoo.com/mql", codexSessionCwd(afs, filepath.Join(dir, "rollout-valid.jsonl")))

	// first record is not session_meta -> empty
	writeTestFile(t, dir, "rollout-nometa.jsonl", `{"type":"message","payload":{"cwd":"/should/not/read"}}`+"\n")
	assert.Equal(t, "", codexSessionCwd(afs, filepath.Join(dir, "rollout-nometa.jsonl")))

	// missing file -> empty
	assert.Equal(t, "", codexSessionCwd(afs, filepath.Join(dir, "missing.jsonl")))
}

// Codex configures MCP servers as `[mcp_servers.<name>]` tables in config.toml.
// Layout as Codex writes it on Windows, including a literal-string project key.
func TestCodexConfigMcpServers(t *testing.T) {
	var cfg codexConfig
	_, err := toml.Decode(`model = "gpt-5-codex"
model_provider = "openai"
[projects.'C:\Users\alice\src\api-backend']
trust_level = "trusted"
[mcp_servers.memory]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-memory"]
[mcp_servers.sequential-thinking]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-sequential-thinking"]
env = { DEBUG = "1" }
[mcp_servers.docs]
url = "https://mcp.example.com/mcp"
`, &cfg)
	require.NoError(t, err)

	assert.Equal(t, "gpt-5-codex", cfg.Model)
	require.Len(t, cfg.McpServers, 3)
	assert.Equal(t, "npx", cfg.McpServers["memory"].Command)
	assert.Equal(t, []string{"-y", "@modelcontextprotocol/server-memory"}, cfg.McpServers["memory"].Args)
	assert.Empty(t, cfg.McpServers["memory"].Env)
	assert.Equal(t, map[string]string{"DEBUG": "1"}, cfg.McpServers["sequential-thinking"].Env)
	assert.Equal(t, "https://mcp.example.com/mcp", cfg.McpServers["docs"].URL)
	assert.Equal(t, mcpTransportHTTP, deriveMcpTransport("", cfg.McpServers["docs"].Command, cfg.McpServers["docs"].URL))
}

// Synthetic: a config.toml written from the Codex config reference; no target
// showed this. Header and environment variable names are read from every key
// that carries them, and values never reach the result.
func TestCodexTomlMcpServerNamesAndState(t *testing.T) {
	var cfg codexConfig
	_, err := toml.Decode(`
[mcp_servers.remote]
url = "https://mcp.example.com/mcp"
http_headers = { "X-Team" = "platform" }
env_http_headers = { "Authorization" = "MCP_TOKEN" }
enabled = false

[mcp_servers.local]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github@1.2.3"]
env = { "ZED" = "secret-z", "GITHUB_TOKEN" = "secret-g" }
env_vars = ["HOME_DIR", { name = "AWS_PROFILE", source = "local" }]

[mcp_servers.bearer]
url = "https://mcp.example.com/mcp"
bearer_token_env_var = "MCP_BEARER"
`, &cfg)
	require.NoError(t, err)

	remote := cfg.McpServers["remote"]
	assert.Equal(t, []string{"Authorization", "X-Team"}, remote.headerNames())
	assert.True(t, remote.hasHeaders())
	assert.False(t, remote.enabled())

	local := cfg.McpServers["local"]
	assert.Equal(t, []string{"AWS_PROFILE", "GITHUB_TOKEN", "HOME_DIR", "ZED"}, local.envNames())
	assert.Empty(t, local.headerNames())
	assert.False(t, local.hasHeaders())
	assert.True(t, local.enabled(), "a server without enabled is on")

	bearer := cfg.McpServers["bearer"]
	assert.True(t, bearer.hasHeaders(), "a bearer token is sent as a header")
	assert.Empty(t, bearer.headerNames())
}

// Measured: Ubuntu 27.04 daily with codex-cli 0.176.0, 2026-12-10, the
// ubuntu user's ~/.codex/config.toml (names replaced, proxy arguments left
// out). Fails if hasEnv counts only env: env_vars passes FETCH_USER_AGENT to
// the server, envNames
// listed it, and openai.codex.mcpServers.none(hasEnv) passed. The table form
// of env_vars, env alone, and neither are synthetic.
func TestOpenaiCodexMcpServerHasEnv(t *testing.T) {
	rt := newAIToolsTestRuntime(t, map[string]string{
		"/home/ubuntu/.codex/config.toml": `
[mcp_servers.fetch]
command = "uvx"
args = ["mcp-server-fetch", "--user-agent", "example/1.0"]
env_vars = ["FETCH_USER_AGENT"]

[mcp_servers.table]
command = "npx"
env_vars = [{ name = "AWS_PROFILE", source = "local" }]

[mcp_servers.env]
command = "npx"
env = { "GITHUB_TOKEN" = "secret-g" }

[mcp_servers.none]
command = "npx"
`,
	})
	codex, err := NewResource(rt, "openai.codex", map[string]*llx.RawData{
		"configPath": llx.StringData("/home/ubuntu/.codex"),
	})
	require.NoError(t, err)
	servers := codex.(*mqlOpenaiCodex).GetMcpServers()
	require.NoError(t, servers.Error)

	got := map[string]bool{}
	names := map[string][]any{}
	for _, s := range servers.Data {
		srv := s.(*mqlOpenaiCodexMcpServer)
		got[srv.Name.Data] = srv.HasEnv.Data
		names[srv.Name.Data] = srv.EnvNames.Data
	}
	assert.Equal(t, map[string]bool{
		"fetch": true,
		"table": true,
		"env":   true,
		"none":  false,
	}, got)
	assert.Equal(t, []any{"FETCH_USER_AGENT"}, names["fetch"])
}

// Codex loads the "local" version of a plugin when present, otherwise the highest.
func TestCodexActiveVersion(t *testing.T) {
	v := func(names ...string) []subdirEntry {
		out := make([]subdirEntry, len(names))
		for i, n := range names {
			out[i] = subdirEntry{name: n, path: "/p/" + n}
		}
		return out
	}
	assert.Equal(t, "1.10.0", codexActiveVersion(v("1.2.0", "1.10.0", "1.9.1")).name)
	assert.Equal(t, "local", codexActiveVersion(v("2.0.0", "local")).name)
	assert.Equal(t, "0.1.0", codexActiveVersion(v("0.1.0")).name)
}

// A plugin key that would leave plugins/cache is ignored.
func TestCodexEnabledPluginsRejectsTraversal(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, mem.MkdirAll("/home/u/.codex/plugins/cache/m/ok/1.0.0", 0o755))
	require.NoError(t, afero.WriteFile(mem, "/home/u/.codex/config.toml", []byte(`
[plugins."ok@m"]
enabled = true
[plugins."..@m"]
enabled = true
[plugins."x@../../.."]
enabled = true
`), 0o644))
	got := codexEnabledPlugins(&afero.Afero{Fs: mem}, "/home/u/.codex")
	assert.Equal(t, []subdirEntry{{name: "ok", path: "/home/u/.codex/plugins/cache/m/ok/1.0.0"}}, got)
}

func TestOpenaiCodexChildrenPerUser(t *testing.T) {
	files := perUserFiles(map[string]string{
		"/home/{u}/.codex/config.toml":                                         "[mcp_servers.fs]\ncommand = \"{u}-cmd\"\n\n[plugins.\"github@openai-curated\"]\nenabled = true\n",
		"/home/{u}/.codex/plugins/cache/openai-curated/github/1.0.0/.mcp.json": `{"mcpServers":{"gh":{"command":"{u}-plugin-cmd"}}}`,
		"/home/{u}/.codex/plugins/cache/openai-curated/github/1.0.0/.app.json": `{"apps":{"github":{"id":"{u}-connector"}}}`,
	})
	// Only alice's plugin ships hooks.
	files["/home/alice/.codex/plugins/cache/openai-curated/github/1.0.0/hooks/hooks.json"] = "{}"
	rt := newAIToolsTestRuntime(t, files)

	assertPerUser(t, childValues(t, rt, "openai.codex", ".codex", func(p plugin.Resource) (string, string, error) {
		l := p.(*mqlOpenaiCodex).GetMcpServers()
		if l.Error != nil {
			return "", "", l.Error
		}
		for _, raw := range l.Data {
			s := raw.(*mqlOpenaiCodexMcpServer)
			if s.Name.Data == "fs" {
				return s.MqlID(), s.Command.Data, nil
			}
		}
		return "", "", fmt.Errorf("fs server missing")
	}), "%s-cmd")
	assertPerUser(t, childValues(t, rt, "openai.codex", ".codex", func(p plugin.Resource) (string, string, error) {
		l := p.(*mqlOpenaiCodex).GetMcpServers()
		if l.Error != nil {
			return "", "", l.Error
		}
		for _, raw := range l.Data {
			s := raw.(*mqlOpenaiCodexMcpServer)
			if s.Name.Data == "gh" {
				return s.MqlID(), s.Command.Data, nil
			}
		}
		return "", "", fmt.Errorf("gh server missing")
	}), "%s-plugin-cmd")
	assertPerUser(t, childValues(t, rt, "openai.codex", ".codex", func(p plugin.Resource) (string, string, error) {
		l := p.(*mqlOpenaiCodex).GetConnectors()
		s, err := only[*mqlOpenaiCodexConnector](t, l.Data, l.Error)
		if err != nil {
			return "", "", err
		}
		return s.MqlID(), s.Id.Data, nil
	}), "%s-connector")

	hooks := childValues(t, rt, "openai.codex", ".codex", func(p plugin.Resource) (string, string, error) {
		l := p.(*mqlOpenaiCodex).GetPlugins()
		s, err := only[*mqlOpenaiCodexPlugin](t, l.Data, l.Error)
		if err != nil {
			return "", "", err
		}
		return s.MqlID(), fmt.Sprint(s.HasHooks.Data), nil
	})
	assert.Equal(t, map[string]string{"ubuntu": "false", "alice": "true"}, hooks)
}

// Synthetic: the account fields for a ChatGPT login, an API key login and no
// login, and a token that cannot be decoded.
func TestOpenaiCodexAccountFields(t *testing.T) {
	fs := afero.NewMemMapFs()
	write := func(user, content string) {
		writeMemFSFile(t, fs, "/home/"+user+"/.codex/auth.json", []byte(content))
	}
	write("chatgpt", `{"auth_mode":"chatgpt","tokens":{"account_id":"ws","id_token":"`+
		testJWT(`{"email":"a@example.com","https://api.openai.com/auth":{"chatgpt_plan_type":"plus","chatgpt_user_id":"u1"}}`)+`"}}`)
	write("apikey", `{"auth_mode":"apikey","tokens":null}`)
	write("broken", `{"auth_mode":"chatgpt","tokens":{"id_token":"x"}}`)
	rt := memFSRuntime(t, fs)
	codex := func(user string) *mqlOpenaiCodex {
		res, err := CreateResource(rt, "openai.codex", map[string]*llx.RawData{"configPath": llx.StringData("/home/" + user + "/.codex")})
		require.NoError(t, err)
		return res.(*mqlOpenaiCodex)
	}

	c := codex("chatgpt")
	assert.Equal(t, "a@example.com", c.GetEmail().Data)
	assert.Equal(t, "plus", c.GetPlan().Data)
	assert.Equal(t, "u1", c.GetUserId().Data)

	for _, user := range []string{"apikey", "absent"} {
		c = codex(user)
		require.NoError(t, c.GetEmail().Error)
		assert.True(t, c.GetEmail().IsNull(), user)
		assert.True(t, c.GetPlan().IsNull(), user)
		assert.True(t, c.GetUserId().IsNull(), user)
	}

	c = codex("broken")
	assert.ErrorIs(t, c.GetEmail().Error, llx.ErrMalformedData)
	assert.Equal(t, "chatgpt", c.GetAuthMode().Data)
}

// openai.codex.package.version on a Linux host where Codex sits in the user's
// own directory, so no binary is run and the version comes from files.
func TestCodexPackageVersionFromUserFiles(t *testing.T) {
	session := func(version string) string {
		return `{"type":"session_meta","payload":{"cwd":"/home/dev/src","cli_version":"` + version + `"}}` + "\n"
	}
	sessions := map[string]string{
		"/home/dev/.codex/sessions/2026/09/30/rollout-2026-09-30T23-00-00-a.jsonl": session("0.150.0"),
		"/home/dev/.codex/sessions/2026/10/02/rollout-2026-10-02T08-00-00-b.jsonl": session("0.160.0"),
		"/home/dev/.codex/sessions/2026/10/02/rollout-2026-10-02T09-00-00-c.jsonl": session("0.161.0"),
		// newest file without a version: the one before it answers
		"/home/dev/.codex/sessions/2026/10/03/rollout-2026-10-03T09-00-00-d.jsonl": `{"type":"session_meta","payload":{"cwd":"/x"}}` + "\n",
	}
	npmAt := func(path string) map[string]string {
		return map[string]string{path + "/package.json": `{"name":"@openai/codex","version":"0.170.0"}`}
	}

	tests := []struct {
		name    string
		install map[string]string
		want    string
	}{
		{"newest session", nil, "0.161.0"},
		{"standalone install wins over the session", map[string]string{
			"/home/dev/.codex/packages/standalone/current/codex-package.json": `{"version":"0.170.0"}`,
		}, "0.170.0"},
		{"user npm prefix", npmAt("/home/dev/.npm-packages/lib/node_modules/@openai/codex"), "0.170.0"},
		{"root local prefix", npmAt("/root/.local/lib/node_modules/@openai/codex"), "0.170.0"},
		{"volta", npmAt("/home/dev/.volta/tools/image/packages/@openai/codex/lib/node_modules/@openai/codex"), "0.170.0"},
		{"fnm", npmAt("/home/dev/.local/share/fnm/node-versions/v22.1.0/installation/lib/node_modules/@openai/codex"), "0.170.0"},
		{"mise", npmAt("/home/dev/.local/share/mise/installs/node/22.1.0/lib/node_modules/@openai/codex"), "0.170.0"},
		{"asdf", npmAt("/home/dev/.asdf/installs/nodejs/22.1.0/lib/node_modules/@openai/codex"), "0.170.0"},
		{"pnpm", npmAt("/home/dev/.local/share/pnpm/global/5/node_modules/@openai/codex"), "0.170.0"},
		{"bun", npmAt("/home/dev/.bun/install/global/node_modules/@openai/codex"), "0.170.0"},
		{"homebrew on linux", npmAt("/home/linuxbrew/.linuxbrew/lib/node_modules/@openai/codex"), "0.170.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// the by-name package lookup needs a package database
			files := map[string]string{"/var/lib/dpkg/status": ""}
			for p, c := range sessions {
				files[p] = c
			}
			for p, c := range tt.install {
				files[p] = c
			}
			res, err := NewResource(newAIToolsTestRuntime(t, files), "openai.codex", map[string]*llx.RawData{
				"configPath": llx.StringData("/home/dev/.codex"),
			})
			require.NoError(t, err)
			pkg, err := res.(*mqlOpenaiCodex).compute_package()
			require.NoError(t, err)
			assert.Equal(t, tt.want, pkg.Version.Data)
		})
	}
}
