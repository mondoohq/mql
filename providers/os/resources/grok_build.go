// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
	"github.com/rs/zerolog/log"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// Grok Build keeps everything under $GROK_HOME, by default ~/.grok on every
// OS: config.toml, sandbox.toml, auth.json, mcp_credentials.json, skills/,
// sessions/, and bin/grok, which the installers point at a release under
// downloads/.
const defaultGrokBuildConfigDir = ".grok"

// grokBuildMaxProjects bounds how many session directories of one home are
// followed to project configuration, so a long-lived home cannot make a scan
// read thousands of files.
const grokBuildMaxProjects = 500

// grokBuildMaxCwdFile bounds the .cwd file of a session directory, which
// holds one path.
const grokBuildMaxCwdFile = 4096

type mqlGrokBuildInternal struct {
	configOnce sync.Once
	config     *grokBuildConfig
	configErr  error

	projectsOnce sync.Once
	projects     []string
	projectsErr  error
}

func initGrokBuild(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initConfigPath(runtime, args, "grok.build", defaultGrokBuildConfigDir)
}

func (r *mqlGrokBuild) id() (string, error) {
	return "grok.build/" + r.ConfigPath.Data, nil
}

// grokBuildConfig holds the settings of a config.toml this resource reports.
// It is read as a generic table so that a value of an unexpected type drops
// that one setting, as Grok Build itself does, instead of failing the file.
type grokBuildConfig struct {
	installer          string
	permissionMode     string
	allow, ask, deny   []string
	sandboxProfile     string
	sandboxAutoAllow   bool
	mcpServers         []mcpServerSpec
	disabledMcpServers map[string]bool
}

// parseGrokBuildConfig reads a Grok Build config.toml. source is the path
// recorded on the MCP servers it declares.
func parseGrokBuildConfig(data []byte, source string) (*grokBuildConfig, error) {
	var raw map[string]any
	if err := toml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	cfg := &grokBuildConfig{disabledMcpServers: map[string]bool{}}

	if cli, ok := raw["cli"].(map[string]any); ok {
		cfg.installer, _ = cli["installer"].(string)
	}
	if ui, ok := raw["ui"].(map[string]any); ok {
		cfg.permissionMode = grokBuildPermissionMode(ui)
	}
	if sandbox, ok := raw["sandbox"].(map[string]any); ok {
		cfg.sandboxProfile, _ = sandbox["profile"].(string)
		cfg.sandboxAutoAllow, _ = sandbox["auto_allow_bash"].(bool)
	}
	if perm, ok := raw["permission"].(map[string]any); ok {
		cfg.allow, cfg.ask, cfg.deny = grokBuildPermissionRules(perm["rules"])
	}
	for _, name := range tomlStrings(raw["disabled_mcp_servers"]) {
		cfg.disabledMcpServers[name] = true
	}
	if servers, ok := raw["mcp_servers"].(map[string]any); ok {
		names := mapKeys(servers)
		sort.Strings(names)
		for _, name := range names {
			srv, ok := servers[name].(map[string]any)
			if !ok {
				continue
			}
			cfg.mcpServers = append(cfg.mcpServers, grokBuildMcpServer(name, srv, source))
		}
	}
	return cfg, nil
}

// grokBuildPermissionMode resolves the permission mode of a `[ui]` table:
// permission_mode, else the older approval_mode, else yolo. Any of the keys
// present but unrecognized means "ask", the mode Grok Build falls back to.
func grokBuildPermissionMode(ui map[string]any) string {
	_, hasMode := ui["permission_mode"]
	_, hasApproval := ui["approval_mode"]
	_, hasYolo := ui["yolo"]
	if !hasMode && !hasApproval && !hasYolo {
		return ""
	}
	if mode, ok := ui["permission_mode"].(string); ok {
		switch mode {
		case "always-approve", "auto":
			return mode
		}
		return "ask"
	}
	if mode, ok := ui["approval_mode"].(string); ok {
		if mode == "always-approve" {
			return mode
		}
		return "ask"
	}
	if yolo, ok := ui["yolo"].(bool); ok && yolo {
		return "always-approve"
	}
	return "ask"
}

// grokBuildPermissionRules splits `[[permission.rules]]` by action. A rule
// without an action is a deny rule.
func grokBuildPermissionRules(rules any) (allow, ask, deny []string) {
	list, _ := rules.([]map[string]any)
	if list == nil {
		if items, ok := rules.([]any); ok {
			for _, item := range items {
				if m, ok := item.(map[string]any); ok {
					list = append(list, m)
				}
			}
		}
	}
	for _, rule := range list {
		spelled := grokBuildRuleString(rule)
		action, _ := rule["action"].(string)
		switch action {
		case "allow":
			allow = append(allow, spelled)
		case "ask":
			ask = append(ask, spelled)
		default:
			deny = append(deny, spelled)
		}
	}
	return allow, ask, deny
}

// grokBuildRuleString spells a rule as its tool followed by its pattern in
// parentheses: "bash(git status *)", "webfetch(domain:docs.x.ai)", "mcp".
func grokBuildRuleString(rule map[string]any) string {
	tool, _ := rule["tool"].(string)
	if tool == "" {
		tool = "any"
	}
	pattern, _ := rule["pattern"].(string)
	if pattern == "" {
		return tool
	}
	if mode, _ := rule["pattern_mode"].(string); mode == "domain" {
		pattern = "domain:" + pattern
	}
	return tool + "(" + pattern + ")"
}

// grokBuildMcpServer reads one `[mcp_servers.<name>]` table. A stdio server
// sets command; a remote one sets url (or url_template), and may send a bearer
// token from an environment variable or a file.
func grokBuildMcpServer(name string, srv map[string]any, source string) mcpServerSpec {
	command, _ := srv["command"].(string)
	serverURL, _ := srv["url"].(string)
	for _, key := range []string{"url_template", "urlTemplate"} {
		if serverURL == "" {
			serverURL, _ = srv[key].(string)
		}
	}
	transport, _ := srv["type"].(string)
	env, _ := srv["env"].(map[string]any)
	headers, _ := srv["headers"].(map[string]any)
	bearerEnv, _ := srv["bearer_token_env_var"].(string)
	bearerFile, _ := srv["bearer_token_file"].(string)
	enabled := true
	if v, ok := srv["enabled"].(bool); ok {
		enabled = v
	}
	return mcpServerSpec{
		name:       name,
		transport:  deriveMcpTransport(transport, command, serverURL),
		command:    command,
		args:       tomlStrings(srv["args"]),
		url:        serverURL,
		hasEnv:     len(env) > 0,
		hasHeaders: len(headers) > 0 || bearerEnv != "" || bearerFile != "",
		enabled:    enabled,
		source:     source,

		envNames:    mcpNames(mapKeys(env)),
		headerNames: mcpNames(mapKeys(headers)),
	}
}

// tomlStrings returns the string entries of a TOML array, skipping others.
func tomlStrings(v any) []string {
	switch list := v.(type) {
	case []string:
		return list
	case []any:
		out := make([]string, 0, len(list))
		for _, item := range list {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// readGrokBuildConfig reads and parses the config.toml at p. A missing file
// is an empty configuration.
func readGrokBuildConfig(runtime *plugin.Runtime, p string) (*grokBuildConfig, error) {
	data, err := readBoundedRegularFile(connectionAfs(runtime), p, maxConfigFileSize)
	if err != nil {
		if os.IsNotExist(err) {
			return &grokBuildConfig{disabledMcpServers: map[string]bool{}}, nil
		}
		return nil, err
	}
	cfg, err := parseGrokBuildConfig(data, p)
	if err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", p, err)
	}
	return cfg, nil
}

func (r *mqlGrokBuild) loadConfig() (*grokBuildConfig, error) {
	r.configOnce.Do(func() {
		r.config, r.configErr = readGrokBuildConfig(r.MqlRuntime, filepath.Join(r.ConfigPath.Data, "config.toml"))
	})
	return r.config, r.configErr
}

func (r *mqlGrokBuild) installer() (string, error) {
	cfg, err := r.loadConfig()
	if err != nil {
		return "", err
	}
	return cfg.installer, nil
}

func (r *mqlGrokBuild) permissionMode() (string, error) {
	cfg, err := r.loadConfig()
	if err != nil {
		return "", err
	}
	return cfg.permissionMode, nil
}

func (r *mqlGrokBuild) allowedPermissions() ([]any, error) {
	cfg, err := r.loadConfig()
	if err != nil {
		return nil, err
	}
	return strSliceToAny(cfg.allow), nil
}

func (r *mqlGrokBuild) askPermissions() ([]any, error) {
	cfg, err := r.loadConfig()
	if err != nil {
		return nil, err
	}
	return strSliceToAny(cfg.ask), nil
}

func (r *mqlGrokBuild) deniedPermissions() ([]any, error) {
	cfg, err := r.loadConfig()
	if err != nil {
		return nil, err
	}
	return strSliceToAny(cfg.deny), nil
}

func (r *mqlGrokBuild) sandboxProfile() (string, error) {
	cfg, err := r.loadConfig()
	if err != nil {
		return "", err
	}
	return cfg.sandboxProfile, nil
}

func (r *mqlGrokBuild) sandboxAutoAllowBash() (bool, error) {
	cfg, err := r.loadConfig()
	if err != nil {
		return false, err
	}
	return cfg.sandboxAutoAllow, nil
}

// parseGrokBuildSandboxProfiles reads the `[profiles.<name>]` tables of a
// sandbox.toml, sorted by name.
func parseGrokBuildSandboxProfiles(data []byte) ([]any, error) {
	var raw struct {
		Profiles map[string]map[string]any `toml:"profiles"`
	}
	if err := toml.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	names := mapKeys(raw.Profiles)
	sort.Strings(names)
	out := make([]any, 0, len(names))
	for _, name := range names {
		p := raw.Profiles[name]
		extends, _ := p["extends"].(string)
		var restrict any
		if v, ok := p["restrict_network"].(bool); ok {
			restrict = v
		}
		out = append(out, map[string]any{
			"name":            name,
			"extends":         extends,
			"restrictNetwork": restrict,
			"readOnly":        strSliceToAny(tomlStrings(p["read_only"])),
			"readWrite":       strSliceToAny(tomlStrings(p["read_write"])),
			"deny":            strSliceToAny(tomlStrings(p["deny"])),
		})
	}
	return out, nil
}

func (r *mqlGrokBuild) sandboxProfiles() ([]any, error) {
	p := filepath.Join(r.ConfigPath.Data, "sandbox.toml")
	data, err := readBoundedRegularFile(connectionAfs(r.MqlRuntime), p, maxConfigFileSize)
	if err != nil {
		if os.IsNotExist(err) {
			return []any{}, nil
		}
		return nil, err
	}
	profiles, err := parseGrokBuildSandboxProfiles(data)
	if err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", p, err)
	}
	return profiles, nil
}

// fileExists reports whether a regular file named name is in the home
// directory, without reading it.
func (r *mqlGrokBuild) fileExists(name string) (bool, error) {
	info, err := connectionAfs(r.MqlRuntime).Stat(filepath.Join(r.ConfigPath.Data, name))
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	return info.Mode().IsRegular(), nil
}

func (r *mqlGrokBuild) hasAuthFile() (bool, error) {
	return r.fileExists("auth.json")
}

func (r *mqlGrokBuild) hasMcpCredentialsFile() (bool, error) {
	return r.fileExists("mcp_credentials.json")
}

// grokHomes are the Grok Build home directories this resource covers: .grok
// under every user's home for the default configPath, else configPath alone.
func (r *mqlGrokBuild) grokHomes() ([]string, error) {
	return resolvePerUserDirList(r.MqlRuntime, r.ConfigPath.Data, defaultGrokBuildConfigDir,
		[]string{defaultGrokBuildConfigDir}, []string{r.ConfigPath.Data})
}

// projectDirs are the directories Grok Build has run in, recovered from the
// sessions/ directory of each home. A session only leads to a directory
// inside the user home that holds that Grok home, so one user's sessions/
// cannot point the scan into another user's tree, and the home's own parent
// (whose .grok is the Grok home itself) is skipped. A Grok home outside every
// user home (a custom configPath) follows no projects.
func (r *mqlGrokBuild) projectDirs() ([]string, error) {
	r.projectsOnce.Do(func() {
		homes, err := r.grokHomes()
		if err != nil {
			r.projectsErr = err
			return
		}
		users, err := targetUserHomes(r.MqlRuntime)
		if err != nil {
			r.projectsErr = err
			return
		}
		userHomes := make([]string, 0, len(users))
		for _, u := range users {
			userHomes = append(userHomes, u.home)
		}
		afs := connectionAfs(r.MqlRuntime)
		readCwd := func(p string) ([]byte, error) { return readBoundedRegularFile(afs, p, grokBuildMaxCwdFile) }
		seen := map[string]bool{}
		for _, h := range homes {
			owner := grokBuildOwningHome(h, userHomes)
			if owner == "" {
				continue
			}
			sessions := filepath.Join(h, "sessions")
			entries, err := afs.ReadDir(sessions)
			if err != nil {
				continue
			}
			followed := 0
			for _, e := range entries {
				if followed >= grokBuildMaxProjects {
					break
				}
				if !e.IsDir() {
					continue
				}
				dir := grokBuildSessionCwd(readCwd, filepath.Join(sessions, e.Name()), e.Name())
				if dir == "" || !isWithinDir(dir, owner) || slashPath(dir)+"/.grok" == slashPath(h) {
					continue
				}
				followed++
				if seen[dir] {
					continue
				}
				seen[dir] = true
				r.projects = append(r.projects, dir)
			}
		}
		sort.Strings(r.projects)
	})
	return r.projects, r.projectsErr
}

// grokBuildOwningHome returns the user home that contains grokHome, or "".
func grokBuildOwningHome(grokHome string, userHomes []string) string {
	for _, home := range userHomes {
		if isWithinDir(grokHome, home) {
			return home
		}
	}
	return ""
}

// isWithinDir reports whether p is dir or below it, compared with forward
// slashes and with `..` resolved, so "/home/alice/../bob" is not in
// "/home/alice".
func isWithinDir(p, dir string) bool {
	p = path.Clean(slashPath(p))
	dir = path.Clean(slashPath(dir))
	if dir == "" || dir == "." {
		return false
	}
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// grokBuildSessionCwd recovers the working directory a sessions/ entry stands
// for. Grok Build names the entry after the URL-encoded path, or, for a path
// too long for one file name, after a slug and hash, writing the path into a
// .cwd file inside it. readFile must refuse anything but a small regular
// file. Empty when neither yields an absolute path.
func grokBuildSessionCwd(readFile func(string) ([]byte, error), dir, name string) string {
	if decoded, err := url.PathUnescape(name); err == nil && isAbsoluteAnyOS(decoded) {
		return decoded
	}
	data, err := readFile(filepath.Join(dir, ".cwd"))
	if err != nil {
		return ""
	}
	if cwd := strings.TrimSpace(string(data)); isAbsoluteAnyOS(cwd) {
		return cwd
	}
	return ""
}

// isAbsoluteAnyOS reports whether p is an absolute Unix path or a Windows
// path with a drive letter.
func isAbsoluteAnyOS(p string) bool {
	if strings.HasPrefix(p, "/") {
		return true
	}
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') &&
		((p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z'))
}

func (r *mqlGrokBuild) skills() ([]any, error) {
	dirs, err := resolvePerUserDirList(r.MqlRuntime, r.ConfigPath.Data, defaultGrokBuildConfigDir,
		[]string{filepath.Join(defaultGrokBuildConfigDir, "skills")}, []string{filepath.Join(r.ConfigPath.Data, "skills")})
	if err != nil {
		return nil, err
	}
	projects, err := r.projectDirs()
	if err != nil {
		return nil, err
	}
	for _, p := range projects {
		dirs = append(dirs, filepath.Join(p, ".grok", "skills"))
	}
	return readSkillsFromDirs(r.MqlRuntime, dirs, "grok.build.skill")
}

// mcpServers reads config.toml in every home, then .grok/config.toml in every
// project. A server is off when its table says enabled = false, or when its
// name is in disabled_mcp_servers of the file declaring it or of the user's
// config.toml, where `grok mcp disable` writes it. A file that cannot be read
// or parsed is logged and skipped, so one broken file does not hide the
// servers of every other.
func (r *mqlGrokBuild) mcpServers() ([]any, error) {
	homes, err := r.grokHomes()
	if err != nil {
		return nil, err
	}
	var specs []mcpServerSpec
	userDisabled := map[string]bool{}
	for _, h := range homes {
		cfg := r.readConfigOrSkip(filepath.Join(h, "config.toml"))
		for name := range cfg.disabledMcpServers {
			userDisabled[name] = true
		}
		specs = append(specs, grokBuildApplyDisabled(cfg.mcpServers, cfg.disabledMcpServers)...)
	}

	projects, err := r.projectDirs()
	if err != nil {
		return nil, err
	}
	for _, p := range projects {
		cfg := r.readConfigOrSkip(filepath.Join(p, ".grok", "config.toml"))
		servers := grokBuildApplyDisabled(cfg.mcpServers, cfg.disabledMcpServers)
		specs = append(specs, grokBuildApplyDisabled(servers, userDisabled)...)
	}
	return newMcpServerResources(r.MqlRuntime, "grok.build.mcpServer", specs)
}

// readConfigOrSkip is readGrokBuildConfig that logs a failure and returns an
// empty configuration instead.
func (r *mqlGrokBuild) readConfigOrSkip(p string) *grokBuildConfig {
	cfg, err := readGrokBuildConfig(r.MqlRuntime, p)
	if err != nil {
		log.Debug().Err(err).Str("path", p).Msg("grok.build> skipping unreadable config.toml")
		return &grokBuildConfig{disabledMcpServers: map[string]bool{}}
	}
	return cfg
}

// grokBuildApplyDisabled switches off the servers named in disabled.
func grokBuildApplyDisabled(specs []mcpServerSpec, disabled map[string]bool) []mcpServerSpec {
	for i := range specs {
		if disabled[specs[i].name] {
			specs[i].enabled = false
		}
	}
	return specs
}

func (r *mqlGrokBuildMcpServer) id() (string, error) {
	return mcpServerResourceID("grok.build.mcpServer", r.Source.Data, r.Name.Data), nil
}

func (r *mqlGrokBuildMcpServer) running() (*llx.AssetValue, error) { return mcpServerAsset(r), nil }

// MqlAsset implements plugin.AssetSource. See mcpServerAssetFor.
func (r *mqlGrokBuildMcpServer) MqlAsset() (*inventory.Asset, error) {
	return mcpServerAssetFor(r.MqlRuntime, r)
}

func (r *mqlGrokBuildSkill) id() (string, error)     { return "grok.build.skill/" + r.Source.Data, nil }
func (r *mqlGrokBuildSkill) sha256() (string, error) { return contentSHA256(r.Content.Data), nil }
func (r *mqlGrokBuildSkill) purl() (string, error) {
	return skillPURL(connectionAfs(r.MqlRuntime), r.Source.Data), nil
}

// grokBuildBinLink is the link the installers put in the home directory. The
// install script points it at downloads/grok-<os>-<arch>; npm and self-updates
// point it at downloads/grok-<version>-<os>-<arch>.
var grokBuildBinLink = path.Join(defaultGrokBuildConfigDir, "bin", "grok")

// inferGrokBuildVersion reads the release bin/grok links to, in configPath
// first and then in every user's home. Nothing is executed. A fresh
// install-script install links an unversioned file, so the version stays
// unknown until the first self-update.
func inferGrokBuildVersion(runtime *plugin.Runtime, configPath string) (string, error) {
	if conn, ok := runtime.Connection.(shared.Connection); ok && configPath != "" {
		p := filepath.Join(configPath, "bin", "grok")
		if targets, err := readSymlinkTargets(conn, []string{p}); err == nil {
			if v := grokBuildVersionFromLink(targets[p]); v != "" {
				return v, nil
			}
		}
	}
	target, err := homeLinkTarget(runtime, grokBuildBinLink)
	if err != nil {
		return "", err
	}
	return grokBuildVersionFromLink(target), nil
}

// grokBuildVersionFromLink returns the release a bin/grok link target names
// ("../downloads/grok-1.0.70-darwin-arm64" is "1.0.70"), or "" when the target
// carries no version.
func grokBuildVersionFromLink(target string) string {
	base := path.Base(filepath.ToSlash(target))
	rest, ok := strings.CutPrefix(base, "grok-")
	if !ok {
		return ""
	}
	v, _, _ := strings.Cut(rest, "-")
	if !isSemverVersion(v) || !strings.Contains(v, ".") {
		return ""
	}
	return v
}
