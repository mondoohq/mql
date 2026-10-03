// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/spf13/afero"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/core/resources/versions/semver"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/fsutil"
	"go.mondoo.com/mql/providers/os/resources/packages"
	"go.mondoo.com/mql/providers/os/resources/purl"
)

// runtimeKind selects how the runtime() accessor resolves an agent's host — the
// software the agent runs *inside* (docs/adr/058-ai-security-ard.md). The host is
// returned as a package resource, mirroring package() (the installer).
type runtimeKind int

const (
	// runtimeOS: a standalone agent (a CLI, or a standalone editor such as Cursor
	// or Zed) runs directly on the operating system — runtime() is the OS as a
	// package (purl pkg:platform/...).
	runtimeOS runtimeKind = iota
	// runtimeIDE: an editor plugin runs inside an IDE — runtime() is the editor
	// package (VS Code, a fork, or a JetBrains IDE).
	runtimeIDE
	// runtimeBrowser: a browser extension runs inside a browser — runtime() is
	// the browser package.
	runtimeBrowser
)

// toolPackageSpec describes how a tool resource resolves its backing package
// (the `package` accessor added to each AI coding-tool resource). See
// docs/adr/028-tool-install-indicator.md for the design.
type toolPackageSpec struct {
	// packageName is the canonical name used for an abstract package. Because
	// an abstract package has an unknown source (origin "unknown"), this is a
	// clean tool identifier (the resource name with dots turned into hyphens),
	// not a guess at an upstream package name.
	packageName string
	// binaryNames are the tool's executables on the target's PATH. They drive
	// the primary attribution path: resolve the binary, ask the OS package
	// manager which package owns it (pacman -Qo / dpkg -S / rpm -qf / apk
	// who-owns), and return that real, manager-tracked package. This works
	// regardless of how the package is named, so it is preferred over
	// managerCandidates. Leave empty for tools whose binary name collides with
	// an unrelated package (e.g. bare "goose"/"gemini"/"zed") to avoid mis-attributing
	// the wrong install; those rely on managerCandidates instead.
	binaryNames []string
	// managerCandidates are names tried against the system package managers via
	// the name-based `package(name)` lookup, used as a fallback when binary
	// ownership finds nothing. Curated conservatively: only distinctive,
	// low-false-positive names are listed.
	managerCandidates []string
	// vendor is the producing vendor when confidently known; empty otherwise.
	vendor string
	// inferVersion optionally determines the tool version for the abstract
	// package. Best-effort: it returns "" (unknown) rather than an error when
	// the source is missing or unreadable.
	inferVersion func(runtime *plugin.Runtime, configPath string) (string, error)

	// runtime selects the host the tool runs in (see runtimeKind). The zero value
	// (runtimeOS) means a standalone agent hosted by the OS.
	runtime runtimeKind
	// runtimeHostName is the display name of the host (editor/browser) used for
	// the abstract fallback when no real host package can be resolved. Only
	// consulted for runtimeIDE / runtimeBrowser.
	runtimeHostName string
	// runtimeHostCandidates are package-manager names tried (by name) to resolve
	// the real host editor/browser package. Only consulted for runtimeIDE /
	// runtimeBrowser; falls back to an abstract host package named runtimeHostName.
	runtimeHostCandidates []string

	// vscodeExtensionIDs are the marketplace ids ("publisher.name") of the VS
	// Code extension that is the tool, for agents that ship as an editor
	// plugin. An installed extension is a stronger presence signal than the
	// config directory, which many of these plugins never create (they keep
	// their state in the editor's globalStorage), and it carries the version.
	vscodeExtensionIDs []string
	// configIsFile marks a tool whose configPath names a file rather than a
	// directory (Aider's .aider.conf.yml), so presence is the file existing.
	configIsFile bool
	// configShared marks a tool whose configPath directory other software
	// creates too (Devin Desktop shares ~/.config/devin with the Devin CLI;
	// every anthropic-sdk-go client writes ~/.config/anthropic), so the
	// directory existing is not an install signal. The abstract package then
	// counts as installed only when inferVersion finds a version.
	configShared bool
	// versionedCandidates are names a Windows installer registers with the
	// release appended ("Qualia 0.8.14"), which the exact managerCandidates
	// lookup cannot reach. A package matches when its name is the candidate,
	// a space, and the package's own version, so "ZCode Helper 3.15.1" does not.
	versionedCandidates []string
	// homeBinaries are paths, relative to a user's home, where the tool's own
	// installer drops its executable outside any package manager (the
	// Antigravity CLI's ~/.local/bin/agy). One present in any home marks the
	// tool installed even when its configuration directory does not exist. It
	// is never executed: any user can write a file there, and a scan running as
	// root would run it with root's privileges.
	homeBinaries []string
	// npmPackage is the tool's npm package name ("@google/gemini-cli"). When the
	// tool is installed with `npm install -g`, its package.json under a global
	// or per-user npm prefix carries the version. It is read before inferVersion runs the
	// binary, so the version is known even when `--version` fails or the scan's
	// PATH misses the binary.
	npmPackage string
	// acceptCandidate, when set, must approve a package that managerCandidates
	// found by name. It tells the tool apart from an unrelated application of
	// the same name: "Orca" is also Orca's own mobile app on Apple Silicon Macs
	// and the Windows SDK's MSI table editor.
	acceptCandidate func(pkg *mqlPackage) bool
}

// toolPackageSpecs is keyed by MQL resource name.
var toolPackageSpecs = map[string]toolPackageSpec{
	"claude.code":    {packageName: "claude-code", binaryNames: []string{"claude"}, managerCandidates: []string{"claude-code", "claude-code@latest", "Claude Code", "Claude CLI"}, vendor: "Anthropic", npmPackage: "@anthropic-ai/claude-code", inferVersion: inferClaudeCodeVersion},
	"openai.codex":   {packageName: "openai-codex", binaryNames: []string{"codex"}, managerCandidates: []string{"codex", "OpenAI.Codex"}, vendor: "OpenAI", npmPackage: "@openai/codex", inferVersion: inferCodexVersion},
	"cursor":         {packageName: "cursor", binaryNames: []string{"cursor"}, managerCandidates: []string{"cursor", "Cursor", "Cursor (User)"}, vendor: "Anysphere"},
	"github.copilot": {packageName: "github-copilot", vendor: "GitHub", runtime: runtimeIDE, runtimeHostName: "Visual Studio Code", runtimeHostCandidates: vscodeHostCandidates, vscodeExtensionIDs: []string{"GitHub.copilot", "GitHub.copilot-chat"}},
	// Bare "goose"/"gemini" are intentionally NOT used as binaryNames: "goose"
	// collides with the widely-packaged pressly/goose DB-migration tool, and
	// "gemini" is ambiguous — attributing either by binary name risks pointing
	// at the wrong package. They fall back to distinctive candidate package
	// names (the real Gemini CLI ships as npm `@google/gemini-cli`, which no OS
	// manager owns, so it resolves to an abstract package).
	// Bare "zed" is not a binaryName either: /usr/sbin/zed is the OpenZFS event
	// daemon, owned by Debian/Ubuntu's zfs-zed. The editor's candidates are its
	// real package names: the Homebrew cask, and the macOS app and Windows
	// app/appx names (package(name) matches case-sensitively).
	// Warp's candidate is its macOS app "Warp", not "warp": Arch and Alpine
	// package GNOME Warp (file transfer) under that name, and package(name)
	// cannot tell it from the terminal's Homebrew cask.
	"goose":            {packageName: "goose", managerCandidates: []string{"block-goose-cli", "block-goose"}, vendor: "Block"},
	"gemini":           {packageName: "gemini", managerCandidates: []string{"gemini-cli"}, vendor: "Google", npmPackage: "@google/gemini-cli"},
	"windsurf":         {packageName: "windsurf", binaryNames: []string{"windsurf"}, managerCandidates: []string{"windsurf", "Windsurf", "Windsurf (User)"}},
	"breezell":         {packageName: "breezell", binaryNames: []string{"breezell"}, managerCandidates: []string{"breezell", "Breezell", "Breezell (User)"}},
	"zed":              {packageName: "zed", managerCandidates: []string{"zed", "Zed", "ZedIndustries.Zed"}, vendor: "Zed Industries"},
	"roo":              {packageName: "roo", runtime: runtimeIDE, runtimeHostName: "Visual Studio Code", runtimeHostCandidates: vscodeHostCandidates, vscodeExtensionIDs: []string{"RooVeterinaryInc.roo-cline"}},
	"cline":            {packageName: "cline", runtime: runtimeIDE, runtimeHostName: "Visual Studio Code", runtimeHostCandidates: vscodeHostCandidates, vscodeExtensionIDs: []string{"saoudrizwan.claude-dev"}, npmPackage: "cline"},
	"kiro":             {packageName: "kiro", binaryNames: []string{"kiro"}, managerCandidates: []string{"kiro", "Kiro"}},
	"continuedev":      {packageName: "continuedev", runtime: runtimeIDE, runtimeHostName: "Visual Studio Code", runtimeHostCandidates: vscodeHostCandidates, vscodeExtensionIDs: []string{"Continue.continue"}, npmPackage: "@continuedev/cli"},
	"trae":             {packageName: "trae", managerCandidates: []string{"trae"}},
	"opencode":         {packageName: "opencode", binaryNames: []string{"opencode"}, managerCandidates: []string{"opencode", "opencode-desktop", "OpenCode"}, npmPackage: "opencode-ai"},
	"pi":               {packageName: "pi", npmPackage: "@mariozechner/pi-coding-agent"},
	"mistral.vibe":     {packageName: "mistral-vibe", vendor: "Mistral AI"},
	"antigravity":      {packageName: "antigravity", managerCandidates: []string{"antigravity", "Antigravity", "Antigravity (User)", "Antigravity IDE", "Antigravity IDE (User)"}, vendor: "Google", homeBinaries: []string{".local/bin/agy", "AppData/Local/agy/bin/agy.exe"}},
	"ibm.bob":          {packageName: "ibm-bob", vendor: "IBM"},
	"openclaw":         {packageName: "openclaw", managerCandidates: []string{"OpenClaw"}},
	"snowflake.cortex": {packageName: "snowflake-cortex", vendor: "Snowflake"},
	"junie":            {packageName: "junie", managerCandidates: []string{"junie"}, vendor: "JetBrains", runtime: runtimeIDE, runtimeHostName: "JetBrains IDE"},
	"augment":          {packageName: "augment", runtime: runtimeIDE, runtimeHostName: "Visual Studio Code", runtimeHostCandidates: vscodeHostCandidates, vscodeExtensionIDs: []string{"augment.vscode-augment"}},
	"warp":             {packageName: "warp", managerCandidates: []string{"Warp"}, vendor: "Warp"},
	"kilocode":         {packageName: "kilocode", managerCandidates: []string{"kilocode"}, runtime: runtimeIDE, runtimeHostName: "Visual Studio Code", runtimeHostCandidates: vscodeHostCandidates, vscodeExtensionIDs: []string{"kilocode.Kilo-Code"}},
	"openhands":        {packageName: "openhands", binaryNames: []string{"openhands"}, managerCandidates: []string{"openhands"}},
	"qwen.code":        {packageName: "qwen-code", binaryNames: []string{"qwen"}, vendor: "Alibaba", npmPackage: "@qwen-code/qwen-code"},
	// The desktop app installs per user (Windows, macOS), so no package manager
	// owns it; its app name ("Claude", macOS and Windows) carries the version.
	// The Homebrew cask "claude" is left out: a macOS Claude Code install also
	// reports an app named "claude", and package(name) cannot tell them apart.
	"claude.desktop": {packageName: "claude-desktop", managerCandidates: []string{"Claude"}, vendor: "Anthropic"},
	// Aider installs with pip/pipx/uv, which OS package managers do not track;
	// "aider-chat" (AUR) and "aider" (Homebrew) are its names where one does.
	"aider": {packageName: "aider", binaryNames: []string{"aider"}, managerCandidates: []string{"aider-chat", "aider"}, configIsFile: true},
	// Devin Desktop continues Windsurf's release line and shares its
	// ~/.codeium/windsurf directory, so its configPath is ~/.config/devin, where
	// its MCP servers and skills live. The Devin CLI uses that directory too,
	// hence configShared: only a Devin Desktop package proves the install.
	// "devin-desktop" is the deb, rpm and Homebrew cask name and the binary.
	"devin.desktop": {packageName: "devin-desktop", binaryNames: []string{"devin-desktop"}, managerCandidates: []string{"devin-desktop", "Devin", "Devin (User)"}, vendor: "Cognition", configShared: true},
	// "zcode" is the deb, rpm and Homebrew cask name, "ZCode" the macOS app; the
	// Windows installer registers "ZCode <version>".
	"zcode": {packageName: "zcode", binaryNames: []string{"zcode"}, managerCandidates: []string{"zcode", "ZCode"}, versionedCandidates: []string{"ZCode"}, vendor: "Zhipu AI"},
	// T3 Code's macOS app and Windows program carry the release channel in
	// their name ("T3 Code (Beta)", earlier "T3 Code (Alpha)", "T3 Code
	// (Nightly)"); a stable release drops it. The NSIS installer registers the
	// name with the version appended. "t3code" is the Linux binary, and
	// t3code-bin and t3code-nightly-bin the AUR packages.
	"t3code": {packageName: "t3code", binaryNames: []string{"t3code"}, managerCandidates: []string{"T3 Code", "T3 Code (Beta)", "T3 Code (Alpha)", "T3 Code (Nightly)", "t3code-bin", "t3code-nightly-bin"}, versionedCandidates: []string{"T3 Code", "T3 Code (Beta)", "T3 Code (Alpha)", "T3 Code (Nightly)"}, vendor: "T3 Tools"},
	// "qualia" is the deb, "Qualia" the macOS app; the per-user Windows
	// installer registers "Qualia <version>".
	"qualia": {packageName: "qualia", binaryNames: []string{"qualia"}, managerCandidates: []string{"qualia", "Qualia"}, versionedCandidates: []string{"Qualia"}, vendor: "Quadrillion Labs"},
	// The desktop app registers as "Builder.io" (Windows MSI, macOS app). The
	// CLI ships on npm, which no OS package manager tracks.
	"builderio": {packageName: "builderio", managerCandidates: []string{"Builder.io"}, vendor: "Builder.io"},
	// Every package name the Claude Platform CLI ships under ("ant": Homebrew
	// cask, deb, rpm, apk) is also Apache Ant's (Homebrew formula, Debian,
	// Fedora), and so is the binary, so neither is used. Presence is the
	// config directory plus `ant --version` answering in the CLI's own format.
	"anthropic.cli": {packageName: "anthropic-cli", vendor: "Anthropic", inferVersion: inferAnthropicCLIVersion, configShared: true},
	// The Devin CLI shares Devin Desktop's ~/.config/devin, so the directory
	// is no install signal (configShared). It is installed by its Homebrew cask
	// "devin-cli", the binary its install script links into ~/.local/bin (or
	// copies to %LOCALAPPDATA%\devin\cli\bin), or a release under the install
	// script's versions directory, which inferVersion reads.
	"devin.cli": {packageName: "devin-cli", managerCandidates: []string{"devin-cli"}, vendor: "Cognition", configShared: true, homeBinaries: []string{".local/bin/devin", "AppData/Local/devin/cli/bin/devin.exe"}, inferVersion: inferDevinCLIVersion},
	// Grok Build: $GROK_HOME (~/.grok) is also written by unrelated
	// community CLIs named grok, hence configShared. Bare "grok" is never a
	// candidate or binary name: it is also jordansissel's regex tool, as a
	// Homebrew formula and a Debian package. Bare "agent", which the install
	// script also links, is the Cursor CLI's too. Presence is the grok-build
	// cask, the portable WinGet package (id xAI.GrokBuild, listed as Grok
	// Build), the npm package, or the bin/grok its installers write.
	"grok.build": {packageName: "grok-build", managerCandidates: []string{"grok-build", "xAI.GrokBuild", "Grok Build"}, vendor: "xAI", configShared: true, npmPackage: "@xai-official/grok", homeBinaries: []string{".grok/bin/grok", ".grok/bin/grok.exe"}, inferVersion: inferGrokBuildVersion},
	// Orca (Stably AI). Linux ships deb, rpm and AUR packages as "orca-ide"
	// (bare "orca" is the GNOME screen reader) with the binary orca-ide. The
	// macOS app and the Windows installer register as plain "Orca", a name
	// other applications use too, so those must be Stably AI's (see
	// isOrcaDesktopPackage). Bare "orca" as a Homebrew cask is Plotly's.
	"orca": {packageName: "orca", binaryNames: []string{"orca-ide"}, managerCandidates: []string{"orca-ide", "stably-orca-bin", "stably-orca-git", "Orca"}, vendor: "Stably AI", acceptCandidate: isOrcaDesktopPackage},
	// The Cursor CLI's configPath is its own cli-config.json, which the editor
	// never writes; the rest of ~/.cursor is the editor's too. "cursor-cli" is
	// the Homebrew cask. Bare "agent", the script's second link name, is too
	// generic to mark it.
	"cursor.cli": {packageName: "cursor-cli", managerCandidates: []string{"cursor-cli"}, vendor: "Anysphere", configIsFile: true, homeBinaries: []string{".local/bin/cursor-agent", "AppData/Local/cursor-agent/cursor-agent.exe"}, inferVersion: inferCursorCLIVersion},
	// "coderabbit" is the Homebrew cask. The install scripts write
	// ~/.local/bin/coderabbit and %LOCALAPPDATA%\Programs\coderabbit, and
	// neither leaves a version on disk.
	"coderabbit.cli": {packageName: "coderabbit-cli", managerCandidates: []string{"coderabbit"}, vendor: "CodeRabbit", homeBinaries: []string{".local/bin/coderabbit", "AppData/Local/Programs/coderabbit/coderabbit.exe"}},
	// "deepseek-harness" is the Homebrew cask; "DeepSeek Harness" the macOS
	// app and the per-user Windows installer's DisplayName, which carries no
	// version.
	"deepseek.harness": {packageName: "deepseek-harness", managerCandidates: []string{"deepseek-harness", "DeepSeek Harness"}, vendor: "DeepSeek"},
	// Ollama is a model server rather than a coding agent, but it is installed
	// and versioned the same way, so it resolves through the same path.
	"ollama": {packageName: "ollama", binaryNames: []string{"ollama"}, managerCandidates: []string{"ollama", "Ollama", "ollama-app"}, vendor: "Ollama", inferVersion: inferOllamaVersion},
}

// resolveToolPackage returns the real system-package-manager entry that
// installed the tool when it can be attributed to one, otherwise an abstract
// package (origin "unknown", empty format, never inserted into `packages`).
func resolveToolPackage(runtime *plugin.Runtime, configPath string, spec toolPackageSpec) (*mqlPackage, error) {
	// (a) Strongest signal: ask the OS package manager which installed package
	// owns the tool's binary (pacman -Qo / dpkg -S / rpm -qf / apk who-owns),
	// then resolve that name to the real, manager-tracked package already in
	// the `packages` collection. This works regardless of the package's name.
	if conn, ok := runtime.Connection.(shared.Connection); ok {
		for _, bin := range spec.binaryNames {
			ownerName, err := packages.FindPackageOwningBinary(conn, bin, func() ([]packages.OperatingSystemPkgManager, error) {
				return systemPkgManagers(runtime)
			})
			if err != nil {
				return nil, err
			}
			if ownerName == "" {
				continue
			}
			pkg, err := lookupInstalledPackage(runtime, ownerName)
			if err != nil {
				return nil, err
			}
			if pkg != nil {
				return pkg, nil
			}
		}
	}

	// (b) Weaker signal: try curated candidate package names by name. Resolves
	// to the same real, cached `packages` instance when one matches.
	for _, name := range spec.managerCandidates {
		pkg, err := lookupInstalledPackage(runtime, name)
		if err != nil {
			return nil, err
		}
		if pkg != nil && (spec.acceptCandidate == nil || spec.acceptCandidate(pkg)) {
			return pkg, nil
		}
	}

	for _, name := range spec.versionedCandidates {
		pkg, err := lookupVersionedPackage(runtime, name)
		if err != nil {
			return nil, err
		}
		if pkg != nil {
			return pkg, nil
		}
	}

	// (c) Not attributable to any manager — detect presence and, where
	// possible, a version, then synthesize an abstract package. An installed
	// editor extension is both a presence signal and the version source.
	configFound, configErr := configPresent(runtime, configPath, spec.configIsFile)
	installed := configFound && !spec.configShared
	version := ""
	if len(spec.vscodeExtensionIDs) > 0 {
		homes, err := targetUserHomes(runtime)
		if err != nil {
			return nil, err
		}
		dirs := make([]string, 0, len(homes))
		for _, u := range homes {
			dirs = append(dirs, u.home)
		}
		v, ok, err := findVSCodeExtension(connectionAfs(runtime), dirs, spec.vscodeExtensionIDs)
		if err != nil {
			return nil, err
		}
		if ok {
			installed = true
			version = v
		}
	}
	if !installed && len(spec.homeBinaries) > 0 {
		homes, err := targetUserHomes(runtime)
		if err != nil {
			return nil, err
		}
		dirs := make([]string, 0, len(homes))
		for _, u := range homes {
			dirs = append(dirs, u.home)
		}
		installed = findHomeBinary(connectionAfs(runtime), dirs, spec.homeBinaries) != ""
	}
	if (installed || configFound) && version == "" && spec.npmPackage != "" {
		if v := npmGlobalVersion(connectionAfs(runtime), isWindowsAsset(runtime.Connection.(shared.Connection)), spec.npmPackage); v != "" {
			version = v
			installed = true
		}
	}
	if !installed && configErr != nil {
		// Nothing else showed the tool installed, and the config path could
		// not be read: "not installed" would be a guess.
		return nil, configErr
	}
	if (installed || configFound) && version == "" && spec.inferVersion != nil {
		v, err := spec.inferVersion(runtime, configPath)
		if err != nil {
			return nil, err
		}
		version = v
		if v != "" {
			installed = true
		}
	}

	return newSyntheticPackage(runtime, syntheticToolPackageID(spec, configPath), spec.packageName, version, spec.vendor, "", installed)
}

// syntheticToolPackageID is the id of a tool's abstract package: distinct from
// the real "format://name/version/arch" scheme and hidden (no `id` field on
// package). installed and version come from configPath, so the id carries it:
// one query can hold one instance per user, and a shared id would report the
// first user's answer for all of them.
func syntheticToolPackageID(spec toolPackageSpec, configPath string) string {
	return "tool://" + spec.packageName + "/" + configPath
}

// newSyntheticPackage creates an abstract package resource (origin "unknown", no
// package-manager format, never inserted into `packages`) with the given
// identity. Every remaining field is given a resolved state (null unless
// meaningful) so any field queries cleanly, mirroring the initPackage not-found
// stub. Shared by the tool package() accessor and the runtime() host accessor;
// pass purlStr for a host whose package URL is known (e.g. the OS), "" otherwise.
func newSyntheticPackage(runtime *plugin.Runtime, id, name, version, vendor, purlStr string, installed bool) (*mqlPackage, error) {
	raw, err := CreateResource(runtime, "package", map[string]*llx.RawData{
		"__id":      llx.StringData(id),
		"name":      llx.StringData(name),
		"installed": llx.BoolData(installed),
		"origin":    llx.StringData("unknown"), // abstract discriminator (seeds origin())
		"format":    llx.StringData(""),        // no package-manager format
	})
	if err != nil {
		return nil, err
	}
	pkg := raw.(*mqlPackage)

	setStrOrNull(&pkg.Version, version)
	setStrOrNull(&pkg.Vendor, vendor)
	setStrOrNull(&pkg.Purl, purlStr)

	pkg.Outdated = plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}
	pkg.Epoch.State = plugin.StateIsSet | plugin.StateIsNull
	pkg.Available.State = plugin.StateIsSet | plugin.StateIsNull
	pkg.Description.State = plugin.StateIsSet | plugin.StateIsNull
	pkg.Cpes.State = plugin.StateIsSet | plugin.StateIsNull
	pkg.Arch.State = plugin.StateIsSet | plugin.StateIsNull
	pkg.Status.State = plugin.StateIsSet | plugin.StateIsNull
	pkg.Files.State = plugin.StateIsSet | plugin.StateIsNull
	pkg.License.State = plugin.StateIsSet | plugin.StateIsNull
	pkg.InstallDate.State = plugin.StateIsSet | plugin.StateIsNull
	pkg.Macos.State = plugin.StateIsSet | plugin.StateIsNull

	return pkg, nil
}

// vscodeHostCandidates are the package-manager names of VS Code and its common
// forks, tried when resolving the real host editor package for an IDE-plugin
// agent (mirrors vsCodeEditors in vscode.go). Falls back to an abstract editor
// package when none is manager-tracked (the common case for user-space installs).
var vscodeHostCandidates = []string{
	"code", "code-insiders", "visual-studio-code", "Visual Studio Code", "Microsoft Visual Studio Code", "Microsoft Visual Studio Code (User)", "Microsoft Visual Studio Code (System)",
	"vscodium", "VSCodium", "VSCodium (User)",
	"cursor", "Cursor", "Cursor (User)",
	"windsurf", "Windsurf", "Windsurf (User)",
	"breezell", "Breezell", "Breezell (User)",
}

// resolveRuntimePackage returns the host the tool runs inside — the OS for a
// standalone agent, the editor for an IDE plugin, the browser for a browser
// extension — as a package resource (docs/adr/058-ai-security-ard.md). runtime()
// is optional: it returns (nil, nil) when the host cannot be determined.
func resolveRuntimePackage(runtime *plugin.Runtime, spec toolPackageSpec) (*mqlPackage, error) {
	switch spec.runtime {
	case runtimeIDE, runtimeBrowser:
		return resolveHostRuntimePackage(runtime, spec)
	case runtimeOS:
		return resolveOSRuntimePackage(runtime)
	default:
		// any future/unset kind: treat as a standalone OS-hosted agent
		return resolveOSRuntimePackage(runtime)
	}
}

// resolveOSRuntimePackage synthesizes the operating system as a package, carrying
// the platform purl (pkg:platform/...) so the server can look the OS up in its
// vulnerability data exactly as it does for the agent's own installer package.
func resolveOSRuntimePackage(runtime *plugin.Runtime) (*mqlPackage, error) {
	conn, ok := runtime.Connection.(shared.Connection)
	if !ok || conn.Asset() == nil || conn.Asset().Platform == nil {
		return nil, nil // host undeterminable; runtime is optional
	}
	pf := conn.Asset().Platform
	if pf.Name == "" {
		return nil, errPlatformUnknown
	}
	purlStr, err := purl.NewPlatformPurl(pf)
	if err != nil {
		purlStr = ""
	}
	name := pf.Title
	if name == "" {
		name = pf.Name
	}
	return newSyntheticPackage(runtime, "runtime://os/"+pf.Name+"@"+pf.Version, name, pf.Version, "", purlStr, true)
}

// resolveHostRuntimePackage resolves an IDE/browser host. It first tries the real
// manager-tracked editor/browser package by name (which carries a purl the server
// can score); when none is found — the usual case for user-space editor/browser
// installs — it synthesizes an abstract host package named for the host so the
// runtime is still identified (name, no version/purl).
func resolveHostRuntimePackage(runtime *plugin.Runtime, spec toolPackageSpec) (*mqlPackage, error) {
	for _, name := range spec.runtimeHostCandidates {
		pkg, err := lookupInstalledPackage(runtime, name)
		if err != nil {
			return nil, err
		}
		if pkg != nil {
			return pkg, nil
		}
	}
	if spec.runtimeHostName == "" {
		return nil, nil // host undeterminable; runtime is optional
	}
	return newSyntheticPackage(runtime, "runtime://host/"+spec.packageName, spec.runtimeHostName, "", "", "", true)
}

// resolveRuntime resolves the host the tool runs inside (OS / IDE / browser) and
// wraps it as an extensionRuntime resource whose `package` carries the host's
// software identity for vulnerability lookup. runtime is optional: when the host
// cannot be determined it marks field explicitly null and returns (nil, nil).
// Setting the null state is required — GetOrCompute records only StateIsSet (not
// StateIsNull) for a nil result, and a singular resource accessor that returns
// nil without a null state makes the runtime panic or re-fetch (CLAUDE.md §3).
func resolveRuntime(field *plugin.TValue[*mqlExtensionRuntime], runtime *plugin.Runtime, spec toolPackageSpec) (*mqlExtensionRuntime, error) {
	pkg, err := resolveRuntimePackage(runtime, spec)
	if err != nil {
		return nil, err
	}
	if pkg == nil {
		field.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil // host undeterminable; runtime is optional
	}
	// One extensionRuntime per distinct host package: keying by the package id
	// lets agents that share a host (e.g. all VS Code plugins) share the wrapper.
	raw, err := CreateResource(runtime, "extensionRuntime", map[string]*llx.RawData{
		"__id":    llx.StringData(pkg.MqlID()),
		"package": llx.ResourceData(pkg, "package"),
	})
	if err != nil {
		return nil, err
	}
	return raw.(*mqlExtensionRuntime), nil
}

// lookupInstalledPackage resolves a package by name to the real, cached
// instance from the `packages` collection (via initPackage — the same object
// that appears in `packages`). Returns nil when no such package is installed,
// so callers fall through to the next attribution signal.
func lookupInstalledPackage(runtime *plugin.Runtime, name string) (*mqlPackage, error) {
	raw, err := NewResource(runtime, "package", map[string]*llx.RawData{
		"name": llx.StringData(name),
	})
	if err != nil {
		return nil, err
	}
	if pkg, ok := raw.(*mqlPackage); ok && pkg.Installed.Data {
		return pkg, nil
	}
	return nil, nil
}

// lookupVersionedPackage resolves a package registered as "<name> <version>",
// where version is the package's own version, from the `packages` collection.
// Returns nil when none is installed.
func lookupVersionedPackage(runtime *plugin.Runtime, name string) (*mqlPackage, error) {
	raw, err := CreateResource(runtime, "packages", nil)
	if err != nil {
		return nil, err
	}
	pkgs := raw.(*mqlPackages)
	if err := pkgs.refreshCache(nil); err != nil {
		return nil, err
	}
	return versionedPackageMatch(pkgs.packagesByName, name), nil
}

// versionedPackageMatch picks the package named name + " " + its own version.
func versionedPackageMatch(byName map[string]*mqlPackage, name string) *mqlPackage {
	prefix := name + " "
	for pkgName, pkg := range byName {
		if pkg == nil || !pkg.Installed.Data || pkg.Version.Data == "" {
			continue
		}
		if strings.HasPrefix(pkgName, prefix) && pkgName[len(prefix):] == pkg.Version.Data {
			return pkg
		}
	}
	return nil
}

// userNpmPrefixes are the places under a home directory where npm, pnpm, bun
// and the Node version managers put global packages, beyond those in
// unixNpmPaths. "{pkg}" is the package name: Volta keeps one tree per package.
// They are searched for the AI tools only, so npm.packages does not change.
var userNpmPrefixes = []string{
	".npm-global/lib",
	".npm-packages/lib",
	".local/lib",
	".volta/tools/image/packages/{pkg}/lib",
	".local/share/fnm/node-versions/*/installation/lib",
	".fnm/node-versions/*/installation/lib",
	".local/share/mise/installs/node/*/lib",
	".asdf/installs/nodejs/*/lib",
	".local/share/pnpm/global/*/node_modules",
	".bun/install/global/node_modules",
}

// userNpmSearchPaths expands userNpmPrefixes for root and every home under
// /home, and adds Homebrew's prefix on Linux. /home is listed once, not once
// per prefix.
func userNpmSearchPaths(fs afero.Fs, pkgName string) []string {
	homes, err := fsutil.Glob(fs, "/home/*")
	if err != nil {
		homes = nil
	}
	paths := []string{"/home/linuxbrew/.linuxbrew/lib"}
	for _, home := range append(homes, "/root") {
		if home == "/home/linuxbrew" {
			continue // Homebrew's prefix, added above, not a user's home
		}
		for _, prefix := range userNpmPrefixes {
			paths = append(paths, home+"/"+strings.ReplaceAll(prefix, "{pkg}", pkgName))
		}
	}
	return paths
}

// npmGlobalVersion returns the highest version of the npm package pkgName
// installed under any of the asset's global npm locations (npmSearchPaths) or,
// on Unix, per-user ones (userNpmSearchPaths), read from its package.json
// without running anything. Empty when none is found.
//
// ponytail: the highest across every user's npm prefix, not only the one in
// the home that owns the tool's configPath; scope it per home if users on one
// machine running different versions turns out to matter.
func npmGlobalVersion(afs *afero.Afero, windows bool, pkgName string) string {
	version := ""
	prefixes := npmSearchPaths(windows)
	if !windows {
		prefixes = slices.Concat(prefixes, userNpmSearchPaths(afs.Fs, pkgName))
	}
	for _, prefix := range prefixes {
		modules := prefix + "/node_modules"
		if isNodeModuleRootPath(prefix) {
			modules = prefix
		}
		// fsutil.Glob splits a Windows pattern on / as well as \
		matches, err := fsutil.Glob(afs.Fs, modules+"/"+pkgName+"/package.json")
		if err != nil {
			continue
		}
		for _, m := range matches {
			pkg, err := readVSCodePackageJSON(afs, m)
			if err != nil || pkg.Name != pkgName || !isSemverVersion(pkg.Version) {
				continue
			}
			if version == "" || semverLess(version, pkg.Version) {
				version = pkg.Version
			}
		}
	}
	return version
}

// findHomeBinary returns the first of rels, joined onto each home in turn, that
// is a regular file on the target. Empty when none is.
func findHomeBinary(afs *afero.Afero, homes []string, rels []string) string {
	for _, home := range homes {
		for _, rel := range rels {
			p := filepath.Join(home, filepath.FromSlash(rel))
			if info, err := afs.Stat(p); err == nil && info.Mode().IsRegular() {
				return p
			}
		}
	}
	return ""
}

// firstSemverToken returns the first whitespace-separated token of out that
// MQL's semver parser recognizes, empty when none does.
func firstSemverToken(out string) string {
	for field := range strings.FieldsSeq(out) {
		if isSemverVersion(field) {
			return field
		}
	}
	return ""
}

// errPlatformUnknown is returned for an OS runtime when the asset's platform
// was not detected: a package named "" with the purl "pkg:platform/" would
// identify no operating system.
var errPlatformUnknown = errors.New("cannot report the operating system as the runtime: the asset's platform is not known")

// configPresent reports whether configPath exists on the target as a directory,
// or as a regular file when isFile is set. Only an absent path is an absent
// config; a stat that failed otherwise is returned (see configStatError).
func configPresent(runtime *plugin.Runtime, configPath string, isFile bool) (bool, error) {
	if configPath == "" {
		return false, nil
	}
	info, err := connectionAfs(runtime).Stat(configPath)
	if err != nil {
		return false, configStatError(err)
	}
	if isFile {
		return info.Mode().IsRegular(), nil
	}
	return info.IsDir(), nil
}

// configStatError turns the error of a stat on a tool's config path into the
// error the package lookup returns: nil when the path is absent (or sits
// under a file), so the tool reads as not installed. A refused stat is a
// refusal (ADR 046), returned only with structured errors on, since v13 read
// it as absent. Anything else, such as a transport that stalled, is returned
// as is: "not installed" would be a confident answer nobody measured.
func configStatError(err error) error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return nil
	}
	if errors.Is(err, fs.ErrPermission) {
		if !plugin.StructuredErrors() {
			return nil
		}
		return llx.Forbidden(err)
	}
	return err
}

// findVSCodeExtension looks for an installed VS Code-family extension with one
// of the given marketplace ids ("publisher.name") in the extension directories
// of each home (vsCodeEditors), and returns the highest installed version.
// Matching reads each candidate's package.json, since the directory name is
// only "<id>-<version>" by convention and its case differs between editors.
// Ids compare case-insensitively, as the marketplace does. Directories VS Code
// lists as obsolete are versions it has uninstalled or replaced, so they are
// skipped: a downgrade leaves the newer version behind until VS Code restarts.
// ok is true when an extension is found, even if its package.json carries no version.
func findVSCodeExtension(afs *afero.Afero, homes []string, ids []string) (version string, ok bool, err error) {
	want := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		want[strings.ToLower(id)] = struct{}{}
	}
	for _, home := range homes {
		for _, editor := range vsCodeEditors {
			extensionsDir := filepath.Join(home, editor.dir)
			entries, err := afs.ReadDir(extensionsDir)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return "", false, fmt.Errorf("cannot inspect VS Code extension directory %s: %w", extensionsDir, err)
			}
			obsolete := readVSCodeObsolete(afs, filepath.Join(extensionsDir, vscodeObsoleteFile))
			for _, entry := range entries {
				if !entry.IsDir() || !hasExtensionIDPrefix(entry.Name(), want) || skipVSCodeExtensionDir(entry.Name(), obsolete) {
					continue
				}
				pkg, err := readVSCodePackageJSON(afs, filepath.Join(extensionsDir, entry.Name(), "package.json"))
				if err != nil {
					if os.IsNotExist(err) {
						continue
					}
					return "", false, fmt.Errorf("cannot inspect VS Code extension manifest in %s: %w", entry.Name(), err)
				}
				if _, match := want[strings.ToLower(pkg.Publisher+"."+pkg.Name)]; !match {
					continue
				}
				ok = true
				if pkg.Version != "" && (version == "" || semverLess(version, pkg.Version)) {
					version = pkg.Version
				}
			}
		}
	}
	return version, ok, nil
}

// hasExtensionIDPrefix is a cheap pre-filter on an extension directory name
// ("<publisher>.<name>-<version>") before its package.json is read.
func hasExtensionIDPrefix(dirName string, want map[string]struct{}) bool {
	lower := strings.ToLower(dirName)
	for id := range want {
		if lower == id || strings.HasPrefix(lower, id+"-") {
			return true
		}
	}
	return false
}

// semverLess reports whether a sorts before b by MQL's semver parser, falling
// back to a string comparison when either does not parse.
func semverLess(a, b string) bool {
	if cmp, err := (semver.Parser{}).Compare(a, b); err == nil {
		return cmp < 0
	}
	return a < b
}

// setStrOrNull sets a string field to val, or to a resolved-null state when val
// is empty, so the field always reads cleanly in MQL.
func setStrOrNull(t *plugin.TValue[string], val string) {
	if val != "" {
		*t = plugin.TValue[string]{Data: val, State: plugin.StateIsSet}
	} else {
		*t = plugin.TValue[string]{State: plugin.StateIsSet | plugin.StateIsNull}
	}
}

// toolBinaryVersion reads the version of the tool installed as binaryName.
// On Unix targets the binary is located by absolute path (see
// packages.FindBinary), because the scan's PATH can miss it: sudo's
// secure_path on RHEL-family hosts leaves out /usr/local/bin, where npm -g and
// the Ollama installer put their binaries.
//
// Reading comes before running. A binary that resolves into an npm package
// named npmPackage reports that package's version from its package.json. Only
// otherwise is `<binary> --version` run, and only for a binary no other
// account can replace (see packages.ResolveTrustedExecutable): a root scan
// would otherwise run another account's code as root. parse turns the
// command's output into a version. Windows targets keep the bare name.
// Best-effort: empty when the version is unknown.
func toolBinaryVersion(runtime *plugin.Runtime, binaryName, npmPackage string, parse func(stdout string) string) string {
	cmdline := versionCommand(binaryName)
	if conn, ok := runtime.Connection.(shared.Connection); ok && !isWindowsAsset(conn) {
		bin, found := packages.LocateBinary(conn, binaryName)
		if !found {
			return ""
		}
		if npmPackage != "" && bin.Target != "" {
			if v := npmPackageVersion(connectionAfs(runtime), bin.Target, npmPackage); v != "" {
				return v
			}
		}
		if !bin.Trusted {
			return ""
		}
		cmdline = versionCommand(bin.Path)
	}
	return runVersionCommand(runtime, cmdline, parse)
}

// runVersionCommand runs a `--version` command line through the command
// resource and parses its output. Empty when it fails.
func runVersionCommand(runtime *plugin.Runtime, cmdline string, parse func(stdout string) string) string {
	o, err := CreateResource(runtime, "command", map[string]*llx.RawData{
		"command": llx.StringData(cmdline),
	})
	if err != nil {
		return ""
	}
	cmd := o.(*mqlCommand)
	if exit := cmd.GetExitcode(); exit.Error != nil || exit.Data != 0 {
		return ""
	}
	return parse(cmd.GetStdout().Data)
}

// versionCommand is the `--version` command line for a binary name or path.
func versionCommand(binary string) string {
	return shellQuote(binary) + " --version"
}

// chatGPTCodexPackageFile describes the Codex bundled in the ChatGPT macOS app.
const chatGPTCodexPackageFile = "/Applications/ChatGPT.app/Contents/Resources/codex-cli/codex-package.json"

// codexPackageVersion returns the "version" of a codex-package.json, or "" when
// the file is absent or the value is not a version. The file is read, never
// executed.
func codexPackageVersion(afs *afero.Afero, path string) string {
	data, err := afs.ReadFile(path)
	if err != nil {
		return ""
	}
	var pkg struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &pkg) != nil || !isSemverVersion(pkg.Version) {
		return ""
	}
	return pkg.Version
}

// npmPackageVersion returns the version from the package.json of the npm
// package named pkgName that holds target, the resolved path of the binary
// npm linked onto the PATH (for example
// /usr/local/lib/node_modules/@openai/codex/bin/codex.js). npm, pnpm and bun
// all keep a package in node_modules/<name>. Empty when target is not inside
// that package. It runs nothing, so it is safe whoever owns the files.
func npmPackageVersion(afs *afero.Afero, target, pkgName string) string {
	marker := "/node_modules/" + pkgName + "/"
	i := strings.LastIndex(target, marker)
	if i < 0 {
		return ""
	}
	data, err := afs.ReadFile(target[:i+len(marker)] + "package.json")
	if err != nil {
		return ""
	}
	var pkg struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	if json.Unmarshal(data, &pkg) != nil || pkg.Name != pkgName || pkg.Version == "" || !isSemverVersion(pkg.Version) {
		return ""
	}
	return pkg.Version
}

// inferCodexVersion reads the version of the codex CLI. npm installs it as
// @openai/codex, whose package.json carries the version. Otherwise the binary
// is asked: Codex writes no authoritative version file (its version.json only
// records the latest release seen during an update check, which goes stale
// and is not the installed version). The output is e.g. "codex-cli 0.44.0"; we
// keep the first token MQL's semver parser recognizes. Best-effort: unknown
// when the binary is absent or the output carries no recognizable version.
//
// A binary another account can replace is never run. When the CLI gives no
// version, it is read from the codex-package.json of the standalone installer
// under configPath, or of the Codex bundled in the ChatGPT macOS app, and last
// from the newest session, which names the version that was used and so can lag
// behind the installed one.
func inferCodexVersion(runtime *plugin.Runtime, configPath string) (string, error) {
	if v := toolBinaryVersion(runtime, "codex", "@openai/codex", parseCodexVersion); v != "" {
		return v, nil
	}
	afs := connectionAfs(runtime)
	standalone := filepath.Join(configPath, "packages", "standalone", "current", "codex-package.json")
	if v := codexPackageVersion(afs, standalone); v != "" {
		return v, nil
	}
	if v := codexPackageVersion(afs, chatGPTCodexPackageFile); v != "" {
		return v, nil
	}
	return codexSessionVersion(afs, configPath), nil
}

// parseCodexVersion pulls the version out of `codex --version`.
func parseCodexVersion(stdout string) string {
	return firstSemverToken(stdout)
}

// inferClaudeVersion reads the version of the claude CLI. npm installs it as
// @anthropic-ai/claude-code, whose package.json carries the version. Otherwise
// the binary is asked (Claude Code writes no version file). The output is e.g.
// "2.1.191 (Claude Code)"; we take the leading token and keep it only if MQL's
// semver parser recognizes it. Best-effort: unknown when the binary is absent
// or the output carries no recognizable version.
func inferClaudeVersion(runtime *plugin.Runtime, configPath string) (string, error) {
	return toolBinaryVersion(runtime, "claude", "@anthropic-ai/claude-code", parseClaudeVersion), nil
}

// parseClaudeVersion pulls the version out of `claude --version`.
func parseClaudeVersion(stdout string) string {
	fields := strings.Fields(stdout)
	if len(fields) == 0 || !isSemverVersion(fields[0]) {
		return ""
	}
	return fields[0]
}

// inferAnthropicCLIVersion runs `ant --version`. The Claude Platform CLI answers
// "ant version 2.1.0"; Apache Ant, which installs a binary of the same name,
// rejects --version with a usage error, so only the CLI's own format counts.
func inferAnthropicCLIVersion(runtime *plugin.Runtime, configPath string) (string, error) {
	return toolBinaryVersion(runtime, "ant", "", parseAnthropicCLIVersion), nil
}

// parseAnthropicCLIVersion returns the version from "ant version X.Y.Z", or ""
// for any other output.
func parseAnthropicCLIVersion(out string) string {
	fields := strings.Fields(out)
	if len(fields) < 3 || fields[0] != "ant" || fields[1] != "version" {
		return ""
	}
	if _, err := (semver.Parser{}).Compare(fields[2], fields[2]); err != nil {
		return ""
	}
	return fields[2]
}

// compute_package accessors — one per tool resource. Each delegates to the
// shared resolver with the tool's spec. The method name is compute_package (not
// package) because `package` is a Go keyword; the generator's fieldCall prefixes
// reserved words with "compute_".

func (r *mqlClaudeCode) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["claude.code"])
}

func (r *mqlOpenaiCodex) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["openai.codex"])
}

func (r *mqlCursor) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["cursor"])
}

func (r *mqlGithubCopilot) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["github.copilot"])
}

func (r *mqlGoose) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["goose"])
}

func (r *mqlGemini) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["gemini"])
}

func (r *mqlWindsurf) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["windsurf"])
}

func (r *mqlBreezell) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["breezell"])
}

func (r *mqlZed) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["zed"])
}

func (r *mqlRoo) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["roo"])
}

func (r *mqlCline) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["cline"])
}

func (r *mqlKiro) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["kiro"])
}

func (r *mqlContinuedev) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["continuedev"])
}

func (r *mqlTrae) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["trae"])
}

func (r *mqlOpencode) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["opencode"])
}

func (r *mqlPi) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["pi"])
}

func (r *mqlMistralVibe) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["mistral.vibe"])
}

func (r *mqlAntigravity) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["antigravity"])
}

func (r *mqlIbmBob) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["ibm.bob"])
}

func (r *mqlOpenclaw) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["openclaw"])
}

func (r *mqlSnowflakeCortex) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["snowflake.cortex"])
}

func (r *mqlJunie) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["junie"])
}

func (r *mqlAugment) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["augment"])
}

func (r *mqlWarp) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["warp"])
}

func (r *mqlKilocode) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["kilocode"])
}

func (r *mqlOpenhands) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["openhands"])
}

func (r *mqlQwenCode) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["qwen.code"])
}

func (r *mqlOrca) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["orca"])
}

func (r *mqlDevinDesktop) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["devin.desktop"])
}

func (r *mqlT3code) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["t3code"])
}

func (r *mqlZcode) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["zcode"])
}

func (r *mqlQualia) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["qualia"])
}

func (r *mqlBuilderio) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["builderio"])
}

func (r *mqlAnthropicCli) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["anthropic.cli"])
}

func (r *mqlClaudeDesktop) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["claude.desktop"])
}

func (r *mqlAider) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["aider"])
}

// runtime() accessors — one per tool resource — return the host the agent runs
// inside (OS / IDE / browser) as an extensionRuntime, per each tool's spec.
// `runtime` is not a Go keyword, so the generator emits a plain runtime()
// method (unlike compute_package).

func (r *mqlClaudeCode) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["claude.code"])
}

func (r *mqlOpenaiCodex) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["openai.codex"])
}

func (r *mqlCursor) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["cursor"])
}

func (r *mqlGithubCopilot) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["github.copilot"])
}

func (r *mqlGoose) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["goose"])
}

func (r *mqlGemini) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["gemini"])
}

func (r *mqlWindsurf) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["windsurf"])
}

func (r *mqlBreezell) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["breezell"])
}

func (r *mqlZed) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["zed"])
}

func (r *mqlRoo) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["roo"])
}

func (r *mqlCline) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["cline"])
}

func (r *mqlKiro) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["kiro"])
}

func (r *mqlContinuedev) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["continuedev"])
}

func (r *mqlTrae) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["trae"])
}

func (r *mqlOpencode) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["opencode"])
}

func (r *mqlPi) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["pi"])
}

func (r *mqlMistralVibe) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["mistral.vibe"])
}

func (r *mqlAntigravity) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["antigravity"])
}

func (r *mqlIbmBob) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["ibm.bob"])
}

func (r *mqlOpenclaw) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["openclaw"])
}

func (r *mqlSnowflakeCortex) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["snowflake.cortex"])
}

func (r *mqlJunie) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["junie"])
}

func (r *mqlAugment) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["augment"])
}

func (r *mqlWarp) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["warp"])
}

func (r *mqlKilocode) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["kilocode"])
}

func (r *mqlOpenhands) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["openhands"])
}

func (r *mqlQwenCode) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["qwen.code"])
}

func (r *mqlOrca) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["orca"])
}

func (r *mqlDevinDesktop) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["devin.desktop"])
}

func (r *mqlT3code) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["t3code"])
}

func (r *mqlZcode) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["zcode"])
}

func (r *mqlQualia) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["qualia"])
}

func (r *mqlBuilderio) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["builderio"])
}

func (r *mqlAnthropicCli) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["anthropic.cli"])
}

func (r *mqlClaudeDesktop) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["claude.desktop"])
}

func (r *mqlAider) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["aider"])
}

// inferOllamaVersion runs `ollama --version`, for an installation no package
// manager owns (the official install script drops a binary into
// /usr/local/bin without registering it anywhere). Best-effort: unknown when
// the binary is absent, may not be run, or the output carries no version.
func inferOllamaVersion(runtime *plugin.Runtime, configPath string) (string, error) {
	return toolBinaryVersion(runtime, "ollama", "", parseOllamaVersion), nil
}

// parseOllamaVersion pulls the version out of `ollama --version`. The command
// reports two different lines depending on whether a server is reachable:
// "ollama version is 0.32.14" when one is, and a "client version is 0.32.14"
// warning when none is. The client line is preferred, because it is the version
// of the binary installed here rather than of whatever server OLLAMA_HOST points
// at, which may be another machine entirely.
func parseOllamaVersion(stdout string) string {
	var serverVersion string
	for line := range strings.SplitSeq(stdout, "\n") {
		_, rest, found := strings.Cut(line, "version is")
		if !found {
			continue
		}
		v := strings.TrimSpace(rest)
		if v == "" {
			continue
		}
		v = strings.Fields(v)[0]
		if strings.Contains(line, "client version") {
			return v
		}
		if serverVersion == "" {
			serverVersion = v
		}
	}
	return serverVersion
}

// inferClaudeCodeVersion reads the version of a native install in the home
// that owns configPath, and otherwise asks the claude binary on the system.
// The native installer puts claude in ~/.local/bin, which the binary lookup
// leaves out on purpose (it is not a system path), so a root scan of a user's
// native install read no version.
func inferClaudeCodeVersion(runtime *plugin.Runtime, configPath string) (string, error) {
	if v := claudeNativeVersion(connectionAfs(runtime), configPath); v != "" {
		return v, nil
	}
	return inferClaudeVersion(runtime, configPath)
}

// claudeNativeVersion returns the version of Claude Code's native install for
// the home that holds configPath (<home>/.claude), without running anything.
// The installer keeps each release as ~/.local/share/claude/versions/<version>
// and points the ~/.local/bin/claude launcher at the active one. When the
// filesystem cannot read links, the highest version kept stands in while the
// launcher exists. Empty when there is no native install.
func claudeNativeVersion(afs *afero.Afero, configPath string) string {
	if configPath == "" || filepath.Base(configPath) != ".claude" {
		return ""
	}
	home := filepath.Dir(configPath)
	launcher := filepath.Join(home, ".local", "bin", "claude")
	versionsDir := filepath.Join(home, ".local", "share", "claude", "versions")

	if lr, ok := afs.Fs.(afero.LinkReader); ok {
		if target, err := lr.ReadlinkIfPossible(launcher); err == nil {
			if !filepath.IsAbs(target) {
				target = filepath.Join(filepath.Dir(launcher), target)
			}
			target = filepath.Clean(target)
			if filepath.Dir(target) != versionsDir || !isSemverVersion(filepath.Base(target)) {
				return ""
			}
			return filepath.Base(target)
		}
	}

	if _, err := afs.Stat(launcher); err != nil {
		return ""
	}
	entries, err := afs.ReadDir(versionsDir)
	if err != nil {
		return ""
	}
	version := ""
	for _, e := range entries {
		if e.IsDir() || !isSemverVersion(e.Name()) {
			continue
		}
		if version == "" || semverLess(version, e.Name()) {
			version = e.Name()
		}
	}
	return version
}

// isSemverVersion reports whether MQL's semver parser recognizes v. The parser
// exposes only Compare, so a valid version is one that compares against itself
// without error.
func isSemverVersion(v string) bool {
	_, err := (semver.Parser{}).Compare(v, v)
	return err == nil
}

func (r *mqlDevinCli) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["devin.cli"])
}

func (r *mqlDevinCli) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["devin.cli"])
}

func (r *mqlGrokBuild) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["grok.build"])
}

func (r *mqlGrokBuild) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["grok.build"])
}

func (r *mqlCursorCli) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["cursor.cli"])
}

func (r *mqlCursorCli) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["cursor.cli"])
}

func (r *mqlCoderabbitCli) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["coderabbit.cli"])
}

func (r *mqlCoderabbitCli) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["coderabbit.cli"])
}

func (r *mqlDeepseekHarness) compute_package() (*mqlPackage, error) {
	return resolveToolPackage(r.MqlRuntime, r.ConfigPath.Data, toolPackageSpecs["deepseek.harness"])
}

func (r *mqlDeepseekHarness) runtime() (*mqlExtensionRuntime, error) {
	return resolveRuntime(&r.Runtime, r.MqlRuntime, toolPackageSpecs["deepseek.harness"])
}

// orcaDesktopBundleIDs are the macOS bundle identifiers of the Orca desktop
// app (stable and release candidate builds share one). Orca's iPhone app,
// which Apple Silicon Macs can install, is "com.stably.orca.mobile".
var orcaDesktopBundleIDs = []string{"com.stablyai.orca"}

// isOrcaDesktopPackage accepts a package found under one of Orca's names when
// it is the desktop IDE: on macOS the app's bundle identifier, on Windows the
// installer's publisher, which electron-builder takes from the app's author,
// "stablyai". Linux package names are Orca's own and need no check.
func isOrcaDesktopPackage(pkg *mqlPackage) bool {
	if pkg.macosApp != nil {
		return slices.Contains(orcaDesktopBundleIDs, pkg.macosApp.BundleID)
	}
	if pkg.Name.Data == "Orca" {
		return strings.Contains(strings.ToLower(pkg.Vendor.Data), "stably")
	}
	return true
}
