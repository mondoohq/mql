// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/package-url/packageurl-go"
	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/types"
)

// newVscodeExtensionPurl builds a vscode-extension PURL per the purl-spec
// definition at:
//
//	https://github.com/package-url/purl-spec/blob/main/docs/types/definitions/vscode-extension-definition.md
//
// Format: pkg:vscode-extension/<publisher>/<name>@<version>?editor=<editor>
// The editor qualifier is not part of the purl-spec definition. It records
// which VS Code based editor the extension is installed in, because forks
// like Cursor install from their own marketplace, so the same
// publisher/name@version can be different code in different editors.
// An empty editor omits the qualifier.
// Empty publisher / name / version yields an empty string — callers that
// pass incomplete extension metadata get no PURL rather than a malformed one.
func newVscodeExtensionPurl(publisher, name, version, editor string) string {
	if publisher == "" || name == "" {
		return ""
	}
	var qualifiers packageurl.Qualifiers
	if editor != "" {
		qualifiers = packageurl.QualifiersFromMap(map[string]string{"editor": editor})
	}
	return packageurl.NewPackageURL("vscode-extension", publisher, name, version, qualifiers, "").String()
}

// vsCodeEditor represents a VS Code-based editor with its extension directory
type vsCodeEditor struct {
	dir  string // Extension directory relative to user home
	name string // Human-readable editor name
	id   string // Editor identifier used in the PURL editor qualifier
}

// VS Code extension directories relative to user home (same across platforms).
// The *-server directories hold the extensions a remote session (Remote-SSH,
// WSL, dev tunnels) installs on the host it connects to. They come from the
// client's marketplace, so they share its PURL editor qualifier.
var vsCodeEditors = []vsCodeEditor{
	{".vscode/extensions", "Visual Studio Code", "vscode"},
	{".vscode-server/extensions", "Visual Studio Code Server", "vscode"},
	{".vscode-insiders/extensions", "Visual Studio Code Insiders", "vscode-insiders"},
	{".vscode-server-insiders/extensions", "Visual Studio Code Insiders Server", "vscode-insiders"},
	{".vscode-oss/extensions", "VSCodium", "vscodium"},
	{".cursor/extensions", "Cursor", "cursor"},
	{".cursor-server/extensions", "Cursor Server", "cursor"},
	{".antigravity/extensions", "Antigravity", "antigravity"},
	{".windsurf/extensions", "Windsurf", "windsurf"},
	{".windsurf-server/extensions", "Windsurf Server", "windsurf"},
	{".breezell-editor/extensions", "Breezell", "breezell"},
	{".positron/extensions", "Positron", "positron"},
	{".kiro/extensions", "Kiro", "kiro"},
}

// validHomePrefixes lists path prefixes where real user home directories live.
// Anything outside these prefixes is treated as a system account.
// NOTE: Non-standard setups (FreeBSD /usr/home/, NixOS /persist/home/, custom
// /opt/users/) may need additions here if those targets should be supported.
var validHomePrefixes = []string{
	"/Users/",     // macOS
	"/home/",      // Linux, FreeBSD default
	"/root/",      // Linux root
	"/usr/home/",  // FreeBSD alternate
	"C:\\Users\\", // Windows
}

// isSystemHomeDir returns true if home looks like a system-account directory.
// It uses an allowlist approach: only paths under known user-home prefixes
// (e.g. /Users/, /home/, /root) are considered real users. Comparison is
// case- and separator-insensitive so Windows homes match regardless of drive
// case or slash direction (C:\Users\, c:\users\, C:/Users/).
func isSystemHomeDir(home string) bool {
	if home == "" {
		return true
	}
	norm := strings.ToLower(strings.ReplaceAll(home, "\\", "/"))
	for _, p := range validHomePrefixes {
		pp := strings.ToLower(strings.ReplaceAll(p, "\\", "/"))
		if strings.HasPrefix(norm, pp) || norm == strings.TrimSuffix(pp, "/") {
			return false
		}
	}
	return true
}

// vscodePackageJSON represents the package.json structure for VS Code extensions
type vscodePackageJSON struct {
	Name        string   `json:"name"`
	DisplayName string   `json:"displayName"`
	Publisher   string   `json:"publisher"`
	Version     string   `json:"version"`
	Description string   `json:"description"`
	Categories  []string `json:"categories"`
	Engines     struct {
		VSCode string `json:"vscode"`
	} `json:"engines"`
}

func (c *mqlVscode) id() (string, error) {
	return "vscode", nil
}

// vscodeUserHomePaths needs the profiles on disk, not account details. On
// Windows, users.list also runs Get-LocalUser, which can block a scan before
// it ever looks for extensions. ProfileList already contains the paths for
// local, domain and Entra ID users, including users who are not logged in.
func vscodeUserHomePaths(runtime *plugin.Runtime) ([]string, error) {
	conn := runtime.Connection.(shared.Connection)
	if asset := conn.Asset(); asset != nil && asset.Platform != nil && asset.Platform.IsFamily("windows") {
		return vscodeWindowsProfilePaths(runtime)
	}

	users, err := targetUserHomes(runtime)
	if err != nil {
		return nil, err
	}
	homes := make([]string, 0, len(users))
	for _, user := range users {
		homes = append(homes, user.home)
	}
	return homes, nil
}

func vscodeWindowsProfilePaths(runtime *plugin.Runtime) ([]string, error) {
	profiles, err := windowsProfileHomes(runtime)
	if err != nil {
		return nil, err
	}
	homes := make([]string, 0, len(profiles))
	for _, profile := range profiles {
		homes = append(homes, profile.home)
	}
	return homes, nil
}

func (c *mqlVscode) paths() ([]any, error) {
	conn := c.MqlRuntime.Connection.(shared.Connection)
	afs := &afero.Afero{Fs: conn.FileSystem()}

	homes, err := vscodeUserHomePaths(c.MqlRuntime)
	if err != nil {
		return nil, err
	}

	var paths []string

	for _, homeDir := range homes {
		for _, editor := range vsCodeEditors {
			extensionsDir := filepath.Join(homeDir, editor.dir)
			// Use DirExists which is more efficient than Exists for directories
			exists, err := afs.DirExists(extensionsDir)
			if err != nil || !exists {
				continue
			}
			paths = append(paths, extensionsDir)
		}
	}

	sort.Strings(paths)

	result := make([]any, len(paths))
	for i, p := range paths {
		result[i] = p
	}
	return result, nil
}

func (c *mqlVscode) extensions() ([]any, error) {
	conn := c.MqlRuntime.Connection.(shared.Connection)
	afs := &afero.Afero{Fs: conn.FileSystem()}

	homes, err := vscodeUserHomePaths(c.MqlRuntime)
	if err != nil {
		return nil, err
	}

	var extensions []any
	seen := make(map[string]bool)

	for _, homeDir := range homes {
		for _, editor := range vsCodeEditors {
			extensionsDir := filepath.Join(homeDir, editor.dir)

			// ReadDir will fail if directory doesn't exist - no need for separate Exists check
			entries, err := afs.ReadDir(extensionsDir)
			if err != nil {
				if !os.IsNotExist(err) {
					log.Debug().Err(err).Str("path", extensionsDir).Msg("failed to read VS Code extensions directory")
				}
				continue
			}

			obsolete := readVSCodeObsolete(afs, filepath.Join(extensionsDir, vscodeObsoleteFile))
			for _, entry := range entries {
				if !entry.IsDir() || skipVSCodeExtensionDir(entry.Name(), obsolete) {
					continue
				}

				extPath := filepath.Join(extensionsDir, entry.Name())
				packageJSONPath := filepath.Join(extPath, "package.json")

				// ReadFile will fail if file doesn't exist - no need for separate Exists check
				pkgJSON, err := readVSCodePackageJSON(afs, packageJSONPath)
				if err != nil {
					if os.IsNotExist(err) {
						continue
					}
					// A truncated or unreadable manifest must not fail the whole list.
					log.Debug().Err(err).Str("path", packageJSONPath).Msg("skipping VS Code extension with unreadable manifest")
					continue
				}

				// Create unique identifier
				identifier := pkgJSON.Publisher + "." + pkgJSON.Name
				if identifier == "." {
					// Fallback to directory name if publisher/name not available
					identifier = entry.Name()
				}

				// Create unique ID for caching (including path to handle multiple installs)
				uniqueID := identifier + "|" + extPath

				if seen[uniqueID] {
					continue
				}
				seen[uniqueID] = true

				// Convert categories to []any
				categories := make([]any, len(pkgJSON.Categories))
				for i, cat := range pkgJSON.Categories {
					categories[i] = cat
				}

				// Create extension resource
				ext, err := CreateResource(c.MqlRuntime, "vscode.extension", map[string]*llx.RawData{
					"__id":          llx.StringData(uniqueID),
					"identifier":    llx.StringData(identifier),
					"name":          llx.StringData(pkgJSON.Name),
					"displayName":   llx.StringData(pkgJSON.DisplayName),
					"version":       llx.StringData(pkgJSON.Version),
					"description":   llx.StringData(pkgJSON.Description),
					"publisher":     llx.StringData(pkgJSON.Publisher),
					"editor":        llx.StringData(editor.name),
					"path":          llx.StringData(extPath),
					"vscodeVersion": llx.StringData(pkgJSON.Engines.VSCode),
					"categories":    llx.ArrayData(categories, types.String),
					"purl":          llx.StringData(newVscodeExtensionPurl(pkgJSON.Publisher, pkgJSON.Name, pkgJSON.Version, editor.id)),
				})
				if err != nil {
					log.Debug().Err(err).Str("extension", identifier).Msg("failed to create VS Code extension resource")
					continue
				}
				extensions = append(extensions, ext)
			}
		}
	}

	return extensions, nil
}

func (e *mqlVscodeExtension) id() (string, error) {
	return e.Identifier.Data + "|" + e.Path.Data, nil
}

// purl is populated eagerly in the vscode.extensions() enumerator from
// the extension's package.json publisher/name/version. The stub satisfies
// the generated lazy-init contract; if for any reason a caller constructs
// a vscode.extension without going through the enumerator (e.g. tests),
// returning the empty string keeps the field non-nil rather than panicking.
func (e *mqlVscodeExtension) purl() (string, error) {
	e.Purl = plugin.TValue[string]{State: plugin.StateIsSet, Data: newVscodeExtensionPurl(e.Publisher.Data, e.Name.Data, e.Version.Data, vscodeEditorID(e.Editor.Data))}
	return e.Purl.Data, nil
}

// vscodeEditorID returns the PURL editor qualifier for a human-readable
// editor name, or the empty string for an unknown editor.
func vscodeEditorID(name string) string {
	for _, editor := range vsCodeEditors {
		if editor.name == name {
			return editor.id
		}
	}
	return ""
}

// vscodeObsoleteFile is the file in an extensions directory where VS Code
// lists the extension directories it has uninstalled or replaced with a newer
// version, as {"<dir>": true}. VS Code deletes them on its next start, so
// until then the old version's files are still on disk.
const vscodeObsoleteFile = ".obsolete"

// readVSCodeObsolete returns the directory names an extensions directory's
// .obsolete file lists. A missing or unparsable file lists nothing.
func readVSCodeObsolete(afs *afero.Afero, path string) map[string]bool {
	data, err := readBoundedRegularFile(afs, path, maxExtensionManifestSize)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Debug().Err(err).Str("path", path).Msg("cannot read VS Code obsolete extensions list")
		}
		return nil
	}
	return parseVSCodeObsolete(data)
}

func parseVSCodeObsolete(data []byte) map[string]bool {
	var entries map[string]bool
	if err := json.Unmarshal(data, &entries); err != nil {
		log.Debug().Err(err).Msg("cannot parse VS Code obsolete extensions list")
		return nil
	}
	return entries
}

// skipVSCodeExtensionDir reports whether a directory in an extensions
// directory holds no installed extension: one VS Code lists as obsolete, or
// a hidden directory, which is where VS Code extracts a download before it
// moves it into place.
func skipVSCodeExtensionDir(name string, obsolete map[string]bool) bool {
	return strings.HasPrefix(name, ".") || obsolete[name]
}

// readVSCodePackageJSON reads and parses a VS Code extension package.json file
func readVSCodePackageJSON(afs *afero.Afero, path string) (*vscodePackageJSON, error) {
	data, err := readBoundedRegularFile(afs, path, maxExtensionManifestSize)
	if err != nil {
		return nil, err
	}

	// Decode only the first JSON value: an extension update can rewrite the file
	// without truncating it, leaving trailing bytes after a complete object.
	var pkg vscodePackageJSON
	dec := json.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&pkg); err != nil {
		return nil, err
	}
	if dec.More() {
		log.Debug().Str("path", path).Msg("ignoring trailing data after VS Code extension manifest")
	}

	return &pkg, nil
}
