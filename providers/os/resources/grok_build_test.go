// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"io/fs"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseGrokBuildConfig(t *testing.T) {
	// The shapes `grok mcp add` and the installers write, and the
	// [permission] and [sandbox] tables of the settings reference.
	cfg, err := parseGrokBuildConfig([]byte(`
disabled_mcp_servers = ["linear"]

[cli]
installer = "npm"
channel = "stable"

[ui]
permission_mode = "always-approve"

[sandbox]
profile = "workspace"
auto_allow_bash = true

[[permission.rules]]
action = "allow"
tool = "bash"
pattern = "git status *"

[[permission.rules]]
action = "ask"
tool = "webfetch"
pattern = "docs.x.ai"
pattern_mode = "domain"

[[permission.rules]]
tool = "mcp"

[mcp_servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github@1.2.3"]
env = { GITHUB_TOKEN = "x" }
cwd = "/tmp"

[mcp_servers.linear]
url = "https://mcp.linear.app/sse"
bearer_token_env_var = "LINEAR_TOKEN"

[mcp_servers.docs]
url = "https://mcp.example.com/mcp"
type = "http"
headers = { Authorization = "Bearer x", "X-Team" = "y" }
enabled = false
`), "/home/alice/.grok/config.toml")
	require.NoError(t, err)

	assert.Equal(t, "npm", cfg.installer)
	assert.Equal(t, "always-approve", cfg.permissionMode)
	assert.Equal(t, "workspace", cfg.sandboxProfile)
	assert.True(t, cfg.sandboxAutoAllow)
	assert.Equal(t, []string{"bash(git status *)"}, cfg.allow)
	assert.Equal(t, []string{"webfetch(domain:docs.x.ai)"}, cfg.ask)
	assert.Equal(t, []string{"mcp"}, cfg.deny, "a rule without an action denies")
	assert.Equal(t, map[string]bool{"linear": true}, cfg.disabledMcpServers)

	require.Len(t, cfg.mcpServers, 3)
	docs, github, linear := cfg.mcpServers[0], cfg.mcpServers[1], cfg.mcpServers[2]

	assert.Equal(t, "docs", docs.name)
	assert.Equal(t, mcpTransportHTTP, docs.transport)
	assert.False(t, docs.enabled)
	assert.True(t, docs.hasHeaders)
	assert.Equal(t, []string{"Authorization", "X-Team"}, docs.headerNames)

	assert.Equal(t, "github", github.name)
	assert.Equal(t, mcpTransportStdio, github.transport)
	assert.Equal(t, "npx", github.command)
	assert.Equal(t, []string{"-y", "@modelcontextprotocol/server-github@1.2.3"}, github.args)
	assert.True(t, github.hasEnv)
	assert.Equal(t, []string{"GITHUB_TOKEN"}, github.envNames)
	assert.True(t, github.enabled)
	assert.Equal(t, "/home/alice/.grok/config.toml", github.source)

	assert.Equal(t, "linear", linear.name)
	assert.Equal(t, mcpTransportHTTP, linear.transport)
	assert.True(t, linear.hasHeaders, "a bearer token counts as a header")
	assert.Empty(t, linear.headerNames)
	assert.True(t, linear.enabled, "the disabled list is applied by the caller")
	assert.False(t, grokBuildApplyDisabled(cfg.mcpServers, cfg.disabledMcpServers)[2].enabled)
}

func TestParseGrokBuildConfigTolerant(t *testing.T) {
	// A setting of an unexpected type drops that setting, not the file.
	cfg, err := parseGrokBuildConfig([]byte(`
[cli]
installer = 3

[sandbox]
profile = true

[mcp_servers]
broken = "not a table"

[mcp_servers.ok]
command = "uvx"
args = ["mcp-server-time", 4]
`), "config.toml")
	require.NoError(t, err)
	assert.Empty(t, cfg.installer)
	assert.Empty(t, cfg.sandboxProfile)
	require.Len(t, cfg.mcpServers, 1)
	assert.Equal(t, []string{"mcp-server-time"}, cfg.mcpServers[0].args)

	cfg, err = parseGrokBuildConfig(nil, "empty")
	require.NoError(t, err)
	assert.Empty(t, cfg.permissionMode, "no [ui] keys: unset")
	assert.Empty(t, cfg.mcpServers)

	_, err = parseGrokBuildConfig([]byte("not = = toml"), "bad")
	assert.Error(t, err)
}

func TestGrokBuildPermissionMode(t *testing.T) {
	tests := []struct {
		ui   map[string]any
		want string
	}{
		{map[string]any{}, ""},
		{map[string]any{"permission_mode": "auto"}, "auto"},
		{map[string]any{"permission_mode": "default"}, "ask"},
		{map[string]any{"permission_mode": "garbage"}, "ask"},
		{map[string]any{"approval_mode": "always-approve"}, "always-approve"},
		{map[string]any{"yolo": true}, "always-approve"},
		{map[string]any{"yolo": false}, "ask"},
		// permission_mode wins over the older keys.
		{map[string]any{"permission_mode": "ask", "yolo": true}, "ask"},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, grokBuildPermissionMode(tt.ui), "%v", tt.ui)
	}
}

func TestParseGrokBuildSandboxProfiles(t *testing.T) {
	profiles, err := parseGrokBuildSandboxProfiles([]byte(`
[profiles.ci]
extends = "strict"
read_write = ["/work"]

[profiles.build]
restrict_network = false
read_only = ["/usr"]
deny = ["~/.ssh"]
`))
	require.NoError(t, err)
	require.Len(t, profiles, 2)
	assert.Equal(t, map[string]any{
		"name": "build", "extends": "", "restrictNetwork": false,
		"readOnly": []any{"/usr"}, "readWrite": []any{}, "deny": []any{"~/.ssh"},
	}, profiles[0])
	assert.Equal(t, "strict", profiles[1].(map[string]any)["extends"])
	assert.Nil(t, profiles[1].(map[string]any)["restrictNetwork"], "unset stays null")
}

func TestGrokBuildVersionFromLink(t *testing.T) {
	// install.sh: ln -sf ../downloads/grok-<platform> ~/.grok/bin/grok; the
	// self-updater and npm write grok-<version>-<platform>.
	assert.Equal(t, "1.0.70", grokBuildVersionFromLink("../downloads/grok-1.0.70-darwin-arm64"))
	assert.Equal(t, "1.0.70", grokBuildVersionFromLink("/home/alice/.grok/downloads/grok-1.0.70-linux-x64"))
	assert.Equal(t, "1.0.70", grokBuildVersionFromLink("grok-1.0.70"))
	assert.Equal(t, "", grokBuildVersionFromLink("../downloads/grok-darwin-arm64"))
	assert.Equal(t, "", grokBuildVersionFromLink("/usr/local/bin/grok"))
	assert.Equal(t, "", grokBuildVersionFromLink(""))
}

func TestGrokBuildSessionCwd(t *testing.T) {
	files := map[string]string{
		"/h/.grok/sessions/repo-0123456789abcdef/.cwd": "/Users/alice/very/long/path\n",
		"/h/.grok/sessions/junk/.cwd":                  "relative/path",
	}
	readFile := func(p string) ([]byte, error) {
		if s, ok := files[p]; ok {
			return []byte(s), nil
		}
		return nil, fs.ErrNotExist
	}
	assert.Equal(t, "/Users/alice/src/app",
		grokBuildSessionCwd(readFile, "/h/.grok/sessions/%2FUsers%2Falice%2Fsrc%2Fapp", "%2FUsers%2Falice%2Fsrc%2Fapp"))
	assert.Equal(t, `C:\src\app`,
		grokBuildSessionCwd(readFile, "/h/.grok/sessions/x", "C%3A%5Csrc%5Capp"))
	assert.Equal(t, "/Users/alice/very/long/path",
		grokBuildSessionCwd(readFile, "/h/.grok/sessions/repo-0123456789abcdef", "repo-0123456789abcdef"))
	assert.Equal(t, "", grokBuildSessionCwd(readFile, "/h/.grok/sessions/junk", "junk"))
	assert.Equal(t, "", grokBuildSessionCwd(func(string) ([]byte, error) { return nil, errors.New("eio") },
		"/h/.grok/sessions/x", "x"))
}

func TestGrokBuildToolPackageSpec(t *testing.T) {
	spec := toolPackageSpecs["grok.build"]
	assert.True(t, spec.configShared, "other tools named grok write ~/.grok")
	assert.Empty(t, spec.binaryNames, "bare grok is a regex tool")
	assert.NotContains(t, spec.managerCandidates, "grok")
	assert.NotContains(t, spec.homeBinaries, ".grok/bin/agent", "bare agent is the Cursor CLI's too")
	assert.Contains(t, mcpClientResources, "grok.build")
}

func TestGrokBuildProjectsSkillsAndMcpServers(t *testing.T) {
	// Synthetic layout, measured against the Grok Build source: sessions/
	// entries name the URL-encoded working directory, or a slug-hash with a
	// .cwd file; a project keeps its own .grok/config.toml and .grok/skills.
	runtime, mem := skillsTestRuntime(t, "linux", "/home/alice")
	home := "/home/alice/.grok"
	writeMemFSFile(t, mem, home+"/config.toml", []byte(`
disabled_mcp_servers = ["memory"]

[mcp_servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]
`))
	writeMemFSFile(t, mem, "/home/alice/src/app/.grok/config.toml", []byte(`
[mcp_servers.memory]
command = "uvx"
args = ["mcp-server-memory"]

[mcp_servers.docs]
url = "https://mcp.example.com/mcp"
`))
	writeMemFSFile(t, mem, home+"/sessions/%2Fhome%2Falice%2Fsrc%2Fapp/s1.jsonl", []byte("{}"))
	writeMemFSFile(t, mem, home+"/sessions/deep-0123456789abcdef/.cwd", []byte("/home/alice/src/deep\n"))
	// A session in the home directory itself: its .grok is the Grok home.
	writeMemFSFile(t, mem, home+"/sessions/%2Fhome%2Falice/s2.jsonl", []byte("{}"))
	want := writeSkills(t, mem, home+"/skills/own", "/home/alice/src/deep/.grok/skills/project")

	r := &mqlGrokBuild{MqlRuntime: runtime, ConfigPath: configPathValue(home)}

	projects, err := r.projectDirs()
	require.NoError(t, err)
	assert.Equal(t, []string{"/home/alice/src/app", "/home/alice/src/deep"}, projects)

	res, err := r.skills()
	require.NoError(t, err)
	assert.ElementsMatch(t, want, skillSources(t, res))

	servers, err := r.mcpServers()
	require.NoError(t, err)
	require.Len(t, servers, 3)
	got := map[string]*mqlGrokBuildMcpServer{}
	for _, s := range servers {
		srv := s.(*mqlGrokBuildMcpServer)
		got[srv.Name.Data] = srv
	}
	assert.Equal(t, home+"/config.toml", got["github"].Source.Data)
	assert.True(t, got["github"].Enabled.Data)
	assert.Equal(t, "/home/alice/src/app/.grok/config.toml", got["docs"].Source.Data)
	assert.Equal(t, mcpTransportHTTP, got["docs"].Type.Data)
	assert.False(t, got["memory"].Enabled.Data, "the user's disabled_mcp_servers applies to projects")
}

func TestGrokBuildCredentialFiles(t *testing.T) {
	runtime, mem := skillsTestRuntime(t, "linux", "/home/alice")
	writeMemFSFile(t, mem, "/home/alice/.grok/auth.json", []byte("{}"))
	r := &mqlGrokBuild{MqlRuntime: runtime, ConfigPath: configPathValue("/home/alice/.grok")}

	has, err := r.hasAuthFile()
	require.NoError(t, err)
	assert.True(t, has)
	has, err = r.hasMcpCredentialsFile()
	require.NoError(t, err)
	assert.False(t, has)
}

func TestGrokBuildMalformedProjectConfigIsSkipped(t *testing.T) {
	runtime, mem := skillsTestRuntime(t, "linux", "/home/alice")
	home := "/home/alice/.grok"
	writeMemFSFile(t, mem, home+"/config.toml", []byte("[mcp_servers.github]\ncommand = \"npx\"\n"))
	writeMemFSFile(t, mem, "/home/alice/src/bad/.grok/config.toml", []byte("not = = toml"))
	writeMemFSFile(t, mem, "/home/alice/src/good/.grok/config.toml", []byte("[mcp_servers.docs]\nurl = \"https://mcp.example.com/mcp\"\n"))
	writeMemFSFile(t, mem, home+"/sessions/%2Fhome%2Falice%2Fsrc%2Fbad/s.jsonl", []byte("{}"))
	writeMemFSFile(t, mem, home+"/sessions/%2Fhome%2Falice%2Fsrc%2Fgood/s.jsonl", []byte("{}"))

	r := &mqlGrokBuild{MqlRuntime: runtime, ConfigPath: configPathValue(home)}
	servers, err := r.mcpServers()
	require.NoError(t, err)
	var names []string
	for _, s := range servers {
		names = append(names, s.(*mqlGrokBuildMcpServer).Name.Data)
	}
	assert.ElementsMatch(t, []string{"github", "docs"}, names)
}

func TestGrokBuildProjectBounds(t *testing.T) {
	runtime, mem := skillsTestRuntime(t, "linux", "/home/alice", "/home/bob")
	home := "/home/alice/.grok"
	sessions := home + "/sessions/"
	// A session naming a directory in another user's home is not followed.
	writeMemFSFile(t, mem, sessions+"%2Fhome%2Fbob%2Fsrc/s.jsonl", []byte("{}"))
	writeMemFSFile(t, mem, sessions+"%2Fhome%2Falice%2F..%2Fbob/s.jsonl", []byte("{}"))
	// An oversized .cwd and a .cwd that is not a regular file are ignored.
	writeMemFSFile(t, mem, sessions+"big-0123456789abcdef/.cwd", []byte("/home/alice/"+strings.Repeat("a", 5000)))
	require.NoError(t, mem.MkdirAll(sessions+"odd-0123456789abcdef/.cwd", 0o755))
	writeMemFSFile(t, mem, sessions+"ok-0123456789abcdef/.cwd", []byte("/home/alice/src/ok"))

	r := &mqlGrokBuild{MqlRuntime: runtime, ConfigPath: configPathValue(home)}
	projects, err := r.projectDirs()
	require.NoError(t, err)
	assert.Equal(t, []string{"/home/alice/src/ok"}, projects)

	assert.True(t, isWithinDir("/home/alice/src", "/home/alice"))
	assert.False(t, isWithinDir("/home/alicex", "/home/alice"))
	assert.False(t, isWithinDir("/home/alice/../bob", "/home/alice"))
	assert.True(t, isWithinDir(`C:\Users\alice\src`, `C:\Users\alice`))
}
