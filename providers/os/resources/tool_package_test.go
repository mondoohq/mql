// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/packages"
)

func TestParseOllamaVersion(t *testing.T) {
	// What `ollama --version` prints when no server is reachable, captured from
	// ollama 0.32.14. Both lines go to stdout and the exit status is 0, so the
	// warning is not a failure signal.
	assert.Equal(t, "0.32.14", parseOllamaVersion(
		"Warning: could not connect to a running Ollama instance\nWarning: client version is 0.32.14\n"))

	// What it prints when one is.
	assert.Equal(t, "0.32.14", parseOllamaVersion("ollama version is 0.32.14\n"))

	// With OLLAMA_HOST pointing at another machine both lines appear. The
	// client line is the binary installed here, which is what the package
	// version has to describe; the server line belongs to a different host.
	assert.Equal(t, "0.31.0", parseOllamaVersion(
		"ollama version is 0.32.14\nWarning: client version is 0.31.0\n"))

	for _, in := range []string{"", "\n", "command not found", "ollama version is"} {
		assert.Empty(t, parseOllamaVersion(in), "input %q", in)
	}
}

func writeVSCodeExtension(t *testing.T, home, editorDir, dirName, packageJSON string) {
	t.Helper()
	rel := filepath.Join(editorDir, dirName)
	mkdirAllTest(t, home, rel)
	writeTestFile(t, home, filepath.Join(rel, "package.json"), packageJSON)
}

// An IDE-plugin agent is present when its VS Code extension is installed, even
// without its own config directory, and the extension supplies the version.
// npmGlobalTree lays out `npm install -g @anthropic-ai/claude-code @openai/codex`
// as found on RHEL 7.9 (package.json heads copied from that host).
func npmGlobalTree(t *testing.T) *afero.Afero {
	t.Helper()
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	files := map[string]string{
		"/usr/local/lib/node_modules/@anthropic-ai/claude-code/package.json": `{
  "name": "@anthropic-ai/claude-code",
  "version": "2.1.197",
  "bin": {
    "claude": "bin/claude.exe"
  }
}`,
		"/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe": "ELF",
		"/usr/local/lib/node_modules/@openai/codex/package.json": `{
  "name": "@openai/codex",
  "version": "0.160.0",
  "description": "Codex CLI is a coding agent from OpenAI that runs locally on your computer.",
  "bin": {
    "codex": "bin/codex.js"
  },
  "type": "module"
}`,
		"/usr/local/lib/node_modules/@openai/codex/bin/codex.js": "#!/usr/bin/env node\n",
		// a package.json above the package, which must not be read
		"/usr/local/lib/package.json": `{"name": "@openai/codex", "version": "9.9.9"}`,
		// the native installer keeps each release as a bare binary
		"/home/alice/.local/share/claude/versions/2.1.197": "ELF",
		"/home/alice/.local/share/package.json":            `{"name": "@anthropic-ai/claude-code", "version": "1.0.0"}`,
	}
	for p, content := range files {
		require.NoError(t, afs.WriteFile(p, []byte(content), 0o644))
	}
	return afs
}

func TestNpmPackageVersion(t *testing.T) {
	afs := npmGlobalTree(t)

	assert.Equal(t, "2.1.197", npmPackageVersion(afs,
		"/usr/local/lib/node_modules/@anthropic-ai/claude-code/bin/claude.exe", "@anthropic-ai/claude-code"))
	// codex is a #!/usr/bin/env node script: under sudo's secure_path a node
	// that lives only in /usr/local/bin is not found, so running it fails
	assert.Equal(t, "0.160.0", npmPackageVersion(afs,
		"/usr/local/lib/node_modules/@openai/codex/bin/codex.js", "@openai/codex"))

	// a binary of another package is not ours
	assert.Empty(t, npmPackageVersion(afs,
		"/usr/local/lib/node_modules/@openai/codex/bin/codex.js", "@anthropic-ai/claude-code"))
	// only node_modules/<name>/package.json counts, never one above it
	assert.Empty(t, npmPackageVersion(afs, "/usr/local/lib/node_modules/codex", "@openai/codex"))
	// not inside an npm package
	assert.Empty(t, npmPackageVersion(afs, "/home/alice/.local/share/claude/versions/2.1.197", "@anthropic-ai/claude-code"))
	assert.Empty(t, npmPackageVersion(afs, "/usr/bin/codex", "@openai/codex"))
}

func TestNpmPackageVersionRejectsNonSemver(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, afs.WriteFile("/n/node_modules/@openai/codex/package.json", []byte(`{"name":"@openai/codex","version":"not a version"}`), 0o644))
	assert.Empty(t, npmPackageVersion(afs, "/n/node_modules/@openai/codex/bin/codex.js", "@openai/codex"))
	// a package.json that names another package is not trusted for this one
	require.NoError(t, afs.WriteFile("/m/node_modules/@openai/codex/package.json", []byte(`{"name":"@openai/codex-sdk","version":"1.0.0"}`), 0o644))
	assert.Empty(t, npmPackageVersion(afs, "/m/node_modules/@openai/codex/bin/codex.js", "@openai/codex"))
}

func TestParseToolVersionOutput(t *testing.T) {
	assert.Equal(t, "2.1.197", parseClaudeVersion("2.1.197 (Claude Code)\n"))
	assert.Empty(t, parseClaudeVersion(""))
	assert.Empty(t, parseClaudeVersion("error: unknown option\n"))
	assert.Equal(t, "0.160.0", parseCodexVersion("codex-cli 0.160.0\n"))
	assert.Empty(t, parseCodexVersion("env: node: No such file or directory\n"))
}

func TestFindVSCodeExtension(t *testing.T) {
	afs := testAfero()
	alice, bob := t.TempDir(), t.TempDir()
	writeVSCodeExtension(t, alice, ".vscode/extensions", "saoudrizwan.claude-dev-4.1.19",
		`{"name":"claude-dev","publisher":"saoudrizwan","version":"4.1.19"}`)
	writeVSCodeExtension(t, bob, ".cursor/extensions", "saoudrizwan.claude-dev-4.1.20",
		`{"name":"claude-dev","publisher":"saoudrizwan","version":"4.1.20"}`)
	// Same prefix, different extension: must not count as Cline.
	writeVSCodeExtension(t, alice, ".vscode/extensions", "saoudrizwan.claude-devtools-1.0.0",
		`{"name":"claude-devtools","publisher":"saoudrizwan","version":"9.9.9"}`)

	v, ok, err := findVSCodeExtension(afs, []string{alice, bob}, []string{"saoudrizwan.claude-dev"})
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "4.1.20", v, "the highest installed version across users and editors")

	_, ok, err = findVSCodeExtension(afs, []string{alice, bob}, []string{"Continue.continue"})
	require.NoError(t, err)
	assert.False(t, ok)
}

// Marketplace ids are case-insensitive; the folder is lower-case while the
// package.json publisher keeps its case. Folder name and package.json as a
// Windows VS Code install of Continue writes them.
func TestFindVSCodeExtensionCaseInsensitive(t *testing.T) {
	home := t.TempDir()
	writeVSCodeExtension(t, home, ".vscode/extensions", "continue.continue-2.0.0-win32-x64",
		`{"name":"continue","publisher":"Continue","version":"2.0.0"}`)

	v, ok, err := findVSCodeExtension(testAfero(), []string{home}, []string{"Continue.continue"})
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "2.0.0", v)
}

// A directory named like the extension whose package.json names another one
// (or has none) is not the extension.
func TestFindVSCodeExtensionChecksPackageJSON(t *testing.T) {
	home := t.TempDir()
	writeVSCodeExtension(t, home, ".vscode/extensions", "saoudrizwan.claude-dev-4.1.20",
		`{"name":"other","publisher":"someone","version":"1.0.0"}`)
	mkdirAllTest(t, home, ".vscode/extensions/saoudrizwan.claude-dev-4.1.19")

	_, ok, err := findVSCodeExtension(testAfero(), []string{home}, []string{"saoudrizwan.claude-dev"})
	require.NoError(t, err)
	assert.False(t, ok)
}

// Synthetic: a downgrade from 4.1.20 to 4.1.19; VS Code lists the newer
// directory in .obsolete (the format measured on VS Code for macOS 26.6.2)
// and deletes it on its next start.
func TestFindVSCodeExtensionSkipsObsolete(t *testing.T) {
	home := t.TempDir()
	writeVSCodeExtension(t, home, ".vscode/extensions", "saoudrizwan.claude-dev-4.1.19",
		`{"name":"claude-dev","publisher":"saoudrizwan","version":"4.1.19"}`)
	writeVSCodeExtension(t, home, ".vscode/extensions", "saoudrizwan.claude-dev-4.1.20",
		`{"name":"claude-dev","publisher":"saoudrizwan","version":"4.1.20"}`)
	require.NoError(t, os.WriteFile(filepath.Join(home, ".vscode/extensions/.obsolete"), []byte(`{"saoudrizwan.claude-dev-4.1.20":true}`), 0o644))

	v, ok, err := findVSCodeExtension(testAfero(), []string{home}, []string{"saoudrizwan.claude-dev"})
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, "4.1.19", v)
}

func TestSemverLess(t *testing.T) {
	assert.True(t, semverLess("3.9.0", "3.10.0"), "numeric, not lexical")
	assert.False(t, semverLess("3.10.0", "3.9.0"))
	assert.False(t, semverLess("1.0.0", "1.0.0"))
}

// A binary name owned by an unrelated package attributes that package to the
// tool: dpkg -S zed on a ZFS host answers zfs-zed.
func TestToolBinaryNamesAvoidCollisions(t *testing.T) {
	colliding := map[string]string{
		"goose":  "pressly/goose DB-migration tool",
		"gemini": "ambiguous across unrelated packages",
		"zed":    "OpenZFS event daemon (zfs-zed)",
	}
	for resource, spec := range toolPackageSpecs {
		for _, bin := range spec.binaryNames {
			owner, ok := colliding[bin]
			assert.False(t, ok, "%s: binary name %q collides with the %s", resource, bin, owner)
		}
	}
}

// Package names as scanned assets report them (product metrics, 2026-09): each
// real install resolves to its tool, and each lookalike to none.
func TestToolPackageCandidates(t *testing.T) {
	owners := func(name string) []string {
		var res []string
		for resource, spec := range toolPackageSpecs {
			if slices.Contains(spec.managerCandidates, name) {
				res = append(res, resource)
			}
		}
		return res
	}
	tests := []struct {
		name string
		tool string // "" when the package is not an AI tool
	}{
		{"claude-code", "claude.code"},           // pkg:brew/homebrew/cask/claude-code
		{"claude-code@latest", "claude.code"},    // pkg:brew/homebrew/cask/claude-code%40latest
		{"Claude Code", "claude.code"},           // pkg:windows/windows/Claude%20Code
		{"Claude CLI", "claude.code"},            // pkg:windows/windows/Claude%20CLI
		{"Claude", "claude.desktop"},             // bundle-id=com.anthropic.claudefordesktop, pkg:appx/windows/Claude
		{"codex", "openai.codex"},                // pkg:brew/homebrew/core/codex
		{"OpenAI.Codex", "openai.codex"},         // pkg:appx/windows/OpenAI.Codex
		{"cursor", "cursor"},                     // pkg:windows/windows/cursor
		{"Cursor", "cursor"},                     // bundle-id=com.todesktop.230313mzl4w4u92
		{"Cursor (User)", "cursor"},              // pkg:windows/windows/Cursor%20%28User%29
		{"block-goose", "goose"},                 // pkg:brew/homebrew/cask/block-goose
		{"gemini-cli", "gemini"},                 // pkg:brew/homebrew/core/gemini-cli
		{"Windsurf", "windsurf"},                 // pkg:macos/macos/Windsurf, pkg:windows/windows/Windsurf
		{"Windsurf (User)", "windsurf"},          // pkg:windows/windows/Windsurf%20%28User%29
		{"zed", "zed"},                           // pkg:brew/homebrew/cask/zed
		{"Zed", "zed"},                           // bundle-id=dev.zed.Zed, pkg:windows/windows/Zed
		{"ZedIndustries.Zed", "zed"},             // pkg:appx/windows/ZedIndustries.Zed
		{"kiro", "kiro"},                         // pkg:brew/homebrew/cask/kiro
		{"Kiro", "kiro"},                         // bundle-id=dev.kiro.desktop
		{"opencode", "opencode"},                 // pkg:brew/anomalyco/tap/opencode
		{"opencode-desktop", "opencode"},         // pkg:brew/homebrew/cask/opencode-desktop
		{"OpenCode", "opencode"},                 // pkg:windows/windows/OpenCode
		{"antigravity", "antigravity"},           // pkg:brew/homebrew/cask/antigravity
		{"Antigravity", "antigravity"},           // bundle-id=com.google.antigravity
		{"Antigravity (User)", "antigravity"},    // pkg:windows/windows/Antigravity%20%28User%29
		{"Antigravity IDE", "antigravity"},       // bundle-id=com.google.antigravity-ide
		{"OpenClaw", "openclaw"},                 // bundle-id=ai.openclaw.mac
		{"Warp", "warp"},                         // bundle-id=dev.warp.Warp-Stable
		{"aider", "aider"},                       // pkg:brew/homebrew/core/aider
		{"ollama", "ollama"},                     // pkg:brew/homebrew/core/ollama
		{"Ollama", "ollama"},                     // bundle-id=com.electron.ollama
		{"ollama-app", "ollama"},                 // pkg:brew/homebrew/cask/ollama-app
		{"devin-desktop", "devin.desktop"},       // Homebrew cask, deb and rpm
		{"Devin", "devin.desktop"},               // pkg:windows/windows/Devin, Devin.app
		{"Devin (User)", "devin.desktop"},        // pkg:windows/windows/Devin%20%28User%29
		{"zcode", "zcode"},                       // Homebrew cask, deb and rpm
		{"ZCode", "zcode"},                       // pkg:macos/macos/ZCode
		{"qualia", "qualia"},                     // deb
		{"Qualia", "qualia"},                     // Qualia.app
		{"Builder.io", "builderio"},              // pkg:windows/windows/Builder.io, Builder.io.app
		{"T3 Code (Beta)", "t3code"},             // T3 Code (Beta).app, NSIS install directory
		{"T3 Code", "t3code"},                    // stable releases drop the channel
		{"t3code-bin", "t3code"},                 // AUR
		{"devin-cli", "devin.cli"},               // pkg:brew/homebrew/cask/devin-cli
		{"cursor-cli", "cursor.cli"},             // pkg:brew/homebrew/cask/cursor-cli
		{"coderabbit", "coderabbit.cli"},         // pkg:brew/homebrew/cask/coderabbit
		{"deepseek-harness", "deepseek.harness"}, // pkg:brew/homebrew/cask/deepseek-harness
		{"grok-build", "grok.build"},             // pkg:brew/homebrew/cask/grok-build
		{"xAI.GrokBuild", "grok.build"},          // WinGet id
		{"Grok Build", "grok.build"},             // WinGet portable package name
		{"DeepSeek Harness", "deepseek.harness"}, // bundle-id=com.deepseek.dsh
		{"orca-ide", "orca"},                     // deb, rpm
		{"stably-orca-bin", "orca"},              // AUR
		{"stably-orca-git", "orca"},              // AUR, built from source
		{"Orca", "orca"},                         // bundle-id=com.stablyai.orca, Windows installer

		{"claude", ""},                       // Claude Code's macOS app AND Claude Desktop's cask
		{"orca", ""},                         // GNOME screen reader (deb, rpm); Plotly's Homebrew cask
		{"zfs-zed", ""},                      // pkg:deb/debian/zfs-zed, OpenZFS event daemon
		{"Zed Axis 12.2", ""},                // pkg:windows/windows/Zed%20Axis%2012.2
		{"Gemini 2", ""},                     // duplicate-file finder
		{"warp", ""},                         // GNOME Warp on Arch and Alpine; also the terminal's cask
		{"goose", ""},                        // Homebrew formula is pressly/goose (DB migrations)
		{"grok", ""},                         // jordansissel/grok (formula and deb), regex tool
		{"Cloudflare WARP", ""},              // VPN client
		{"cortex-agent", ""},                 // Palo Alto Cortex XDR agent
		{"Cortex XDR 9.1.0.20483", ""},       // Palo Alto Cortex XDR
		{"adwaita-cursor-theme", ""},         // pkg:rpm/redhat/adwaita-cursor-theme
		{"node-cli-cursor", ""},              // pkg:deb/ubuntu/node-cli-cursor
		{"Microsoft.Copilot", ""},            // Microsoft Copilot, not GitHub Copilot
		{"Claude Code URL Handler", ""},      // bundle-id=com.anthropic.claude-code-url-handler
		{"Microsoft 365 Copilot", ""},        // Microsoft 365 Copilot
		{"@anthropic-ai/claude-code", ""},    // npm, not an OS package
		{"Ollama version 0.34.4", ""},        // version in the name; exact match cannot reach it
		{"ant", ""},                          // Apache Ant (formula, deb, rpm) AND the Claude Platform CLI's cask
		{"ZCode 3.15.1", ""},                 // versioned name; versionedCandidates reaches it
		{"Qualia 0.8.14", ""},                // versioned name; versionedCandidates reaches it
		{"T3 Code (Beta) 0.1.0", ""},         // versioned name; versionedCandidates reaches it
		{"Visual Studio Code", ""},           // a runtime host, not a tool
		{"Microsoft Visual Studio Code", ""}, // a runtime host, not a tool
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var want []string
			if tt.tool != "" {
				want = []string{tt.tool}
			}
			assert.Equal(t, want, owners(tt.name))
		})
	}
	assert.NotContains(t, toolPackageSpecs["zed"].binaryNames, "zed", "zfs-zed owns /usr/sbin/zed")
}

// Only an absent path means the tool's config is absent. A stat that failed
// for another reason, such as an SSH transport that stalled mid-scan
// ("could not parse file stat"), must not read as "not installed".
func TestConfigStatError(t *testing.T) {
	missing := fmt.Errorf("stat /home/alice/.continue: %w", fs.ErrNotExist)
	notDir := &fs.PathError{Op: "stat", Path: "/home/alice/.claude.json/x", Err: syscall.ENOTDIR}
	denied := &fs.PathError{Op: "stat", Path: "/home/alice/.claude", Err: fs.ErrPermission}
	stalled := errors.New("could not parse file stat: '/home/alice/.continue'")

	assert.NoError(t, configStatError(missing), "a missing path is an absence")
	assert.NoError(t, configStatError(notDir), "a path under a file is an absence")
	assert.Equal(t, stalled, configStatError(stalled), "a failed stat is an error")

	t.Run("v13 reads a refused stat as absent", func(t *testing.T) {
		require.False(t, plugin.StructuredErrors())
		assert.NoError(t, configStatError(denied))
	})
	t.Run("structured errors", func(t *testing.T) {
		enableStructuredErrorsForTest(t)
		err := configStatError(denied)
		assert.True(t, errors.Is(err, llx.ErrForbidden))
		assert.NoError(t, configStatError(missing))
	})
}

func TestConfigPresent(t *testing.T) {
	mockFS := afero.NewMemMapFs()
	require.NoError(t, mockFS.MkdirAll("/home/alice/.continue", 0o755))
	writeMemFSFile(t, mockFS, "/home/alice/.claude.json", []byte("{}"))
	rt := memFSRuntime(t, mockFS)

	ok, err := configPresent(rt, "/home/alice/.continue", false)
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = configPresent(rt, "/home/alice/.continue", true)
	require.NoError(t, err)
	assert.False(t, ok, "a directory is not a config file")
	ok, err = configPresent(rt, "/home/alice/.claude.json", true)
	require.NoError(t, err)
	assert.True(t, ok)
	ok, err = configPresent(rt, "/home/alice/.claude.json", false)
	require.NoError(t, err)
	assert.False(t, ok, "a file is not a config directory")
	ok, err = configPresent(rt, "/home/alice/.codex", false)
	require.NoError(t, err)
	assert.False(t, ok)
}

// A connection whose platform came back empty must not report the OS as a
// package named "" with the purl "pkg:platform/".
func TestResolveOSRuntimePackageEmptyPlatform(t *testing.T) {
	rt := memFSRuntime(t, afero.NewMemMapFs())
	asset := rt.Connection.(shared.Connection).Asset()

	asset.Platform = nil
	pkg, err := resolveOSRuntimePackage(rt)
	require.NoError(t, err)
	assert.Nil(t, pkg)

	asset.Platform = &inventory.Platform{}
	_, err = resolveOSRuntimePackage(rt)
	assert.ErrorIs(t, err, errPlatformUnknown)

	asset.Platform = &inventory.Platform{Name: "sles", Title: "SUSE Linux Enterprise Server 15 SP7", Version: "15.7", Family: []string{"suse", "linux", "unix", "os"}}
	pkg, err = resolveOSRuntimePackage(rt)
	require.NoError(t, err)
	require.NotNil(t, pkg)
	assert.Equal(t, "SUSE Linux Enterprise Server 15 SP7", pkg.GetName().Data)
}

// VS Code and its forks as scanned assets report them, so an IDE-plugin agent
// resolves its host editor on macOS and Windows too.
func TestVSCodeHostCandidates(t *testing.T) {
	for _, name := range []string{
		"code",                                  // pkg:deb/ubuntu/code, pkg:rpm/fedora/code
		"visual-studio-code",                    // pkg:brew/homebrew/cask/visual-studio-code
		"Visual Studio Code",                    // bundle-id=com.microsoft.VSCode
		"Microsoft Visual Studio Code",          // pkg:windows/windows/Microsoft%20Visual%20Studio%20Code
		"Microsoft Visual Studio Code (User)",   // user-scope Windows install
		"Microsoft Visual Studio Code (System)", // system-scope Windows install
		"vscodium",                              // pkg:brew/homebrew/cask/vscodium
		"VSCodium",                              // bundle-id=com.vscodium
		"VSCodium (User)",                       // user-scope Windows install
		"Cursor",                                // bundle-id=com.todesktop.230313mzl4w4u92
		"Windsurf",                              // pkg:macos/macos/Windsurf
	} {
		assert.Contains(t, vscodeHostCandidates, name)
	}
}

func TestVersionCommand(t *testing.T) {
	assert.Equal(t, "/usr/local/bin/ollama --version", versionCommand("/usr/local/bin/ollama"))
	assert.Equal(t, "claude --version", versionCommand("claude"))
	// a path the shell would split is quoted
	assert.Equal(t, "'/opt/ollama app/bin/ollama' --version", versionCommand("/opt/ollama app/bin/ollama"))
}

// The native installer puts the launcher at ~/.local/bin/claude, a symlink to
// ~/.local/share/claude/versions/<version>. The active version is the link
// target, not the highest one kept on disk (layout from a native 2.1.288
// install on Ubuntu 26.04).
func TestClaudeNativeVersionFromLauncherLink(t *testing.T) {
	home := t.TempDir()
	versions := filepath.Join(home, ".local", "share", "claude", "versions")
	require.NoError(t, os.MkdirAll(versions, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o755))
	for _, v := range []string{"2.1.288", "2.1.290"} {
		require.NoError(t, os.WriteFile(filepath.Join(versions, v), []byte("bin"), 0o755))
	}
	require.NoError(t, os.Symlink(filepath.Join(versions, "2.1.288"), filepath.Join(home, ".local", "bin", "claude")))

	afs := &afero.Afero{Fs: afero.NewOsFs()}
	assert.Equal(t, "2.1.288", claudeNativeVersion(afs, filepath.Join(home, ".claude")))
	// A config dir that is not ~/.claude names no home to look in.
	assert.Equal(t, "", claudeNativeVersion(afs, filepath.Join(home, "custom-claude")))
}

// A launcher that points somewhere else (an npm install linked into
// ~/.local/bin) is not the native installer, so its versions dir says nothing.
func TestClaudeNativeVersionLauncherElsewhere(t *testing.T) {
	home := t.TempDir()
	versions := filepath.Join(home, ".local", "share", "claude", "versions")
	require.NoError(t, os.MkdirAll(versions, 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".local", "bin"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(versions, "2.1.288"), []byte("bin"), 0o755))
	other := filepath.Join(home, "npm-claude")
	require.NoError(t, os.WriteFile(other, []byte("bin"), 0o755))
	require.NoError(t, os.Symlink(other, filepath.Join(home, ".local", "bin", "claude")))

	afs := &afero.Afero{Fs: afero.NewOsFs()}
	assert.Equal(t, "", claudeNativeVersion(afs, filepath.Join(home, ".claude")))
}

// Where links cannot be read (an SFTP-style filesystem), the highest version
// in the versions dir stands in, and only while the launcher exists.
func TestClaudeNativeVersionWithoutLinkReader(t *testing.T) {
	fs := afero.NewMemMapFs()
	afs := &afero.Afero{Fs: fs}
	home := "/home/alice"
	versions := home + "/.local/share/claude/versions"
	for _, v := range []string{"2.1.9", "2.1.288", "not-a-version"} {
		require.NoError(t, afs.WriteFile(versions+"/"+v, []byte("bin"), 0o755))
	}
	assert.Equal(t, "", claudeNativeVersion(afs, home+"/.claude"), "no launcher, no install")

	require.NoError(t, afs.WriteFile(home+"/.local/bin/claude", []byte("bin"), 0o755))
	assert.Equal(t, "2.1.288", claudeNativeVersion(afs, home+"/.claude"))
}

func TestClaudeNativeVersionAbsent(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	assert.Equal(t, "", claudeNativeVersion(afs, "/root/.claude"))
}

func TestFindHomeBinary(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	rels := toolPackageSpecs["antigravity"].homeBinaries
	homes := []string{"/home/alice", "/home/bob"}

	assert.Equal(t, "", findHomeBinary(afs, homes, rels), "no binary in any home")

	// A directory where the binary belongs is not an install.
	require.NoError(t, afs.MkdirAll("/home/alice/.local/bin/agy", 0o755))
	assert.Equal(t, "", findHomeBinary(afs, homes, rels))

	// Measured: the agy 1.4.7 installer (install.sh) writes ~/.local/bin/agy.
	require.NoError(t, afs.WriteFile("/home/bob/.local/bin/agy", []byte("bin"), 0o755))
	assert.Equal(t, filepath.Join("/home/bob", ".local", "bin", "agy"), findHomeBinary(afs, homes, rels))

	// Measured: install.ps1 writes %LOCALAPPDATA%\agy\bin\agy.exe.
	win := &afero.Afero{Fs: afero.NewMemMapFs()}
	require.NoError(t, win.WriteFile("/Users/carol/AppData/Local/agy/bin/agy.exe", []byte("bin"), 0o755))
	assert.Equal(t, filepath.Join("/Users/carol", "AppData", "Local", "agy", "bin", "agy.exe"),
		findHomeBinary(win, []string{"/Users/carol"}, rels))
}

func TestFirstSemverToken(t *testing.T) {
	// Synthetic: a bare version.
	assert.Equal(t, "1.4.7", firstSemverToken("1.4.7\n"))
	// Synthetic: a leading non-version token is skipped, the shape
	// `codex --version` prints.
	assert.Equal(t, "0.44.0", firstSemverToken("codex-cli 0.44.0\n"))
	// Synthetic: no token is a version.
	assert.Equal(t, "", firstSemverToken("command not found"))
	assert.Equal(t, "", firstSemverToken(""))
}

func TestFindVSCodeExtensionUnreadableManifestErrors(t *testing.T) {
	mem := afero.NewMemMapFs()
	manifest := filepath.Join("/home/alice", ".vscode", "extensions", "example.extension-1.0.0", "package.json")
	writeMemFSFile(t, mem, manifest, []byte(`{"publisher":"example","name":"extension"}`))
	fs := &boundedReadFS{Fs: mem, path: manifest, mode: os.ModeNamedPipe}
	_, found, err := findVSCodeExtension(&afero.Afero{Fs: fs}, []string{"/home/alice"}, []string{"example.extension"})
	require.Error(t, err)
	assert.False(t, found)
	assert.Zero(t, fs.opens)
}

func TestToolPackageUnreadableManifestErrors(t *testing.T) {
	mem := afero.NewMemMapFs()
	home := "/home/alice"
	manifest := filepath.Join(home, ".vscode", "extensions", "rooveterinaryinc.roo-cline-1.0.0", "package.json")
	writeMemFSFile(t, mem, manifest, []byte(`{"publisher":"RooVeterinaryInc","name":"roo-cline","version":"1.0.0"}`))
	for _, tc := range []struct {
		name string
		mode os.FileMode
		size int64
	}{
		{"fifo", os.ModeNamedPipe, 0}, {"oversize", 0o644, maxExtensionManifestSize + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := &boundedReadFS{Fs: mem, path: manifest, mode: tc.mode, size: tc.size}
			runtime := memFSRuntime(t, fs)
			seedUsersCache(t, runtime, &mqlUser{
				Name: plugin.TValue[string]{Data: "alice", State: plugin.StateIsSet}, Home: plugin.TValue[string]{Data: home, State: plugin.StateIsSet},
			})
			raw, err := NewResource(runtime, "roo", map[string]*llx.RawData{"configPath": llx.StringData(filepath.Join(home, ".roo"))})
			require.NoError(t, err)
			result := raw.(*mqlRoo).GetPackage()
			require.Error(t, result.Error, "an unreadable manifest cannot report an uninstalled package")
			assert.Nil(t, result.Data)
			assert.Zero(t, fs.opens)
		})
	}
}

func TestVersionedPackageMatch(t *testing.T) {
	pkg := func(name, version string) *mqlPackage {
		return &mqlPackage{
			Name:      plugin.TValue[string]{Data: name, State: plugin.StateIsSet},
			Version:   plugin.TValue[string]{Data: version, State: plugin.StateIsSet},
			Installed: plugin.TValue[bool]{Data: true, State: plugin.StateIsSet},
		}
	}
	byName := map[string]*mqlPackage{}
	for _, p := range []*mqlPackage{
		pkg("ZCode 3.15.1", "3.15.1"),        // pkg:windows/windows/ZCode%203.15.1@3.15.1
		pkg("ZCode Helper 3.15.1", "3.15.1"), // the app's helper, registered beside it
		pkg("Qualia 0.8.14", "0.8.15"),       // name and version disagree
	} {
		byName[p.Name.Data] = p
	}

	got := versionedPackageMatch(byName, "ZCode")
	require.NotNil(t, got)
	assert.Equal(t, "ZCode 3.15.1", got.Name.Data)
	assert.Nil(t, versionedPackageMatch(byName, "Qualia"))
	assert.Nil(t, versionedPackageMatch(byName, "Zed"))
}

func TestParseAnthropicCLIVersion(t *testing.T) {
	assert.Equal(t, "2.1.0", parseAnthropicCLIVersion("ant version 2.1.0\n"))
	// Apache Ant's version banner, should a wrapper ever map --version to it.
	assert.Equal(t, "", parseAnthropicCLIVersion("Apache Ant(TM) version 1.10.15 compiled on August 25 2024\n"))
	assert.Equal(t, "", parseAnthropicCLIVersion(""))
	assert.Equal(t, "", parseAnthropicCLIVersion("ant version unknown"))
}

// A config directory other software also creates is not an install signal.
func TestToolPackageSpecsSharedConfig(t *testing.T) {
	assert.True(t, toolPackageSpecs["devin.desktop"].configShared, "the Devin CLI shares ~/.config/devin")
	assert.True(t, toolPackageSpecs["anthropic.cli"].configShared, "every anthropic-sdk-go client writes ~/.config/anthropic")
	assert.Empty(t, toolPackageSpecs["anthropic.cli"].binaryNames, "Apache Ant owns a binary named ant")
}

// A CLI installed with `npm install -g` keeps its version in its package.json
// under a global prefix, which is read without running the binary.
func TestNpmGlobalVersion(t *testing.T) {
	fs := afero.NewMemMapFs()
	write := func(path, body string) {
		require.NoError(t, afero.WriteFile(fs, path, []byte(body), 0o644))
	}
	write("/usr/local/lib/node_modules/@google/gemini-cli/package.json", `{"name":"@google/gemini-cli","version":"0.64.0"}`)
	write("/home/dev/.nvm/versions/node/v22.11.0/lib/node_modules/@google/gemini-cli/package.json", `{"name":"@google/gemini-cli","version":"0.66.0"}`)
	// A directory whose manifest names another package is not the tool.
	write("/usr/lib/node_modules/@openai/codex/package.json", `{"name":"something-else","version":"9.9.9"}`)

	afs := &afero.Afero{Fs: fs}
	assert.Equal(t, "0.66.0", npmGlobalVersion(afs, false, "@google/gemini-cli"), "highest version across prefixes")
	assert.Equal(t, "", npmGlobalVersion(afs, false, "@openai/codex"))
	assert.Equal(t, "", npmGlobalVersion(afs, false, "@mariozechner/pi-coding-agent"))
}

// Synthetic: npm's default global prefix on Windows,
// %APPDATA%\npm\node_modules. With afero.Glob the pattern never matched from a
// Linux or macOS scanner (WinRM), and a Windows asset was also searched with
// every Unix prefix.
func TestNpmGlobalVersion_Windows(t *testing.T) {
	mem := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mem, "/C:/Users/dev/AppData/Roaming/npm/node_modules/@google/gemini-cli/package.json",
		[]byte(`{"name":"@google/gemini-cli","version":"0.66.0"}`), 0o644))
	// a Unix prefix is not a location on a Windows asset
	require.NoError(t, afero.WriteFile(mem, "/usr/local/lib/node_modules/@google/gemini-cli/package.json",
		[]byte(`{"name":"@google/gemini-cli","version":"9.0.0"}`), 0o644))

	afs := &afero.Afero{Fs: windowsPathFs{mem}}
	assert.Equal(t, "0.66.0", npmGlobalVersion(afs, true, "@google/gemini-cli"))
}

func TestFindVSCodeExtensionTrailingBytes(t *testing.T) {
	mem := afero.NewMemMapFs()
	manifest := filepath.Join("/home/alice", ".vscode", "extensions", "example.extension-1.0.0", "package.json")
	// Synthetic: a complete object followed by leftover bytes of an older, longer file.
	writeMemFSFile(t, mem, manifest, []byte(`{"publisher":"example","name":"extension","version":"1.2.3"}`+"\n]}\"leftover"))
	version, found, err := findVSCodeExtension(&afero.Afero{Fs: mem}, []string{"/home/alice"}, []string{"example.extension"})
	require.NoError(t, err)
	assert.True(t, found)
	assert.Equal(t, "1.2.3", version)
}

// Measured: codex-package.json content copied from a macOS host with the ChatGPT app.
func TestCodexPackageVersion(t *testing.T) {
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	assert.Empty(t, codexPackageVersion(afs, chatGPTCodexPackageFile), "no ChatGPT app")

	require.NoError(t, afs.WriteFile(chatGPTCodexPackageFile, []byte(`{
  "layoutVersion": 1,
  "version": "0.167.0-alpha.4.1",
  "target": "aarch64-apple-darwin",
  "variant": "codex",
  "entrypoint": "bin/codex",
  "execServer": "bin/codex-exec-server",
  "resourcesDir": "codex-resources",
  "pathDir": "codex-path"
}`), 0o644))
	assert.Equal(t, "0.167.0-alpha.4.1", codexPackageVersion(afs, chatGPTCodexPackageFile))

	require.NoError(t, afs.WriteFile(chatGPTCodexPackageFile, []byte(`{"version":"not a version"}`), 0o644))
	assert.Empty(t, codexPackageVersion(afs, chatGPTCodexPackageFile))
}

func TestIsOrcaDesktopPackage(t *testing.T) {
	pkg := func(name, vendor string, app *packages.MacOSApp) *mqlPackage {
		p := &mqlPackage{Name: plugin.TValue[string]{Data: name}, Vendor: plugin.TValue[string]{Data: vendor}}
		p.macosApp = app
		return p
	}
	assert.True(t, isOrcaDesktopPackage(pkg("Orca", "", &packages.MacOSApp{BundleID: "com.stablyai.orca"})))
	assert.False(t, isOrcaDesktopPackage(pkg("Orca", "", &packages.MacOSApp{BundleID: "com.stably.orca.mobile"})), "Orca's iPhone app on a Mac")
	assert.False(t, isOrcaDesktopPackage(pkg("Orca", "", &packages.MacOSApp{})))
	assert.True(t, isOrcaDesktopPackage(pkg("Orca", "stablyai", nil)))
	assert.False(t, isOrcaDesktopPackage(pkg("Orca", "Microsoft Corporation", nil)), "the Windows SDK's MSI table editor")
	assert.True(t, isOrcaDesktopPackage(pkg("orca-ide", "", nil)))
}

// The abstract package's installed and version come from the instance's
// configPath, so two users' instances in one runtime must not share one.
func TestSyntheticToolPackagePerConfigPath(t *testing.T) {
	rt := memFSRuntime(t, afero.NewMemMapFs())
	spec := toolPackageSpecs["aider"]

	aliceID := syntheticToolPackageID(spec, "/home/alice/.aider.conf.yml")
	bobID := syntheticToolPackageID(spec, "/home/bob/.aider.conf.yml")
	require.NotEqual(t, aliceID, bobID)

	alice, err := newSyntheticPackage(rt, aliceID, spec.packageName, "", "", "", true)
	require.NoError(t, err)
	bob, err := newSyntheticPackage(rt, bobID, spec.packageName, "", "", "", false)
	require.NoError(t, err)
	assert.True(t, alice.Installed.Data)
	assert.False(t, bob.Installed.Data, "bob's package must not be alice's cached one")
}
