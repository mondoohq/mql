// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

var (
	_ plugin.Connection = (*BicepConnection)(nil)
	_ plugin.Closer     = (*BicepConnection)(nil)
)

type BicepConnection struct {
	plugin.Connection
	Conf            *inventory.Config
	asset           *inventory.Asset
	path            string
	bicepFiles      []*BicepFile
	bicepParamFiles []*BicepParamFile
	armTemplates    []*ARMTemplateFile
	bicepConfig     *BicepConfigFile
	closer          func()
	// cloneRoot is the directory a git connection cloned into, "" for a
	// path the user gave.
	cloneRoot string
}

// BicepConfigFile holds a `bicepconfig.json` path and its raw content. Bicep
// reads the file as JSON with comments, so the content is kept as written and
// parsed by the consumer.
type BicepConfigFile struct {
	Path    string
	Content string
}

// bicepConfigName is the file name Bicep looks up for its configuration.
const bicepConfigName = "bicepconfig.json"

// BicepFile holds a Bicep source file path and its raw content.
type BicepFile struct {
	Path    string
	Content string
}

// BicepParamFile holds a `.bicepparam` parameter file path and its raw content.
type BicepParamFile struct {
	Path    string
	Content string
}

// ARMTemplateFile pairs a parsed ARM template with the path it was read from.
// A scanned directory can hold several templates, and each needs its own path
// to build a stable, non-colliding resource id.
type ARMTemplateFile struct {
	Path     string
	Template *ARMTemplate
}

// ARMTemplate holds a parsed ARM template JSON.
//
// Resources is kept raw because ARM has two encodings for it: the classic
// array, and the object keyed by symbolic name that `bicep build` emits for
// any template declaring "languageVersion": "2.0". ResourceList decodes both.
type ARMTemplate struct {
	Schema          string                     `json:"$schema"`
	ContentVersion  string                     `json:"contentVersion"`
	LanguageVersion string                     `json:"languageVersion"`
	Parameters      map[string]json.RawMessage `json:"parameters"`
	Variables       map[string]json.RawMessage `json:"variables"`
	Resources       json.RawMessage            `json:"resources"`
	Outputs         map[string]json.RawMessage `json:"outputs"`
	// Metadata carries the template's top-level `metadata` object, where the
	// Bicep compiler records itself under `_generator`.
	Metadata json.RawMessage `json:"metadata"`
	// Definitions holds the user-defined types, keyed by type name.
	Definitions map[string]json.RawMessage `json:"definitions"`
	// Functions is the array of user-defined function namespaces.
	Functions json.RawMessage `json:"functions"`
}

// ARMResource is one entry of a template's `resources`. SymbolicName is the
// object key for a symbolic-name (languageVersion 2.0) template and empty for
// the classic array form, where a resource has no name of its own in the
// template beyond its position.
type ARMResource struct {
	SymbolicName string
	Raw          json.RawMessage
}

// ResourceList decodes `resources` in whichever of the two ARM encodings the
// template uses. Object-form entries are returned in key-sorted order so the
// materialized resource list is deterministic.
func (t *ARMTemplate) ResourceList() []ARMResource {
	if len(t.Resources) == 0 {
		return nil
	}

	var arr []json.RawMessage
	if err := json.Unmarshal(t.Resources, &arr); err == nil {
		out := make([]ARMResource, 0, len(arr))
		for _, raw := range arr {
			out = append(out, ARMResource{Raw: raw})
		}
		return out
	}

	var obj map[string]json.RawMessage
	if err := json.Unmarshal(t.Resources, &obj); err != nil {
		log.Warn().Err(err).Msg("ARM template `resources` is neither an array nor a symbolic-name object")
		return nil
	}
	names := make([]string, 0, len(obj))
	for name := range obj {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]ARMResource, 0, len(names))
	for _, name := range names {
		out = append(out, ARMResource{SymbolicName: name, Raw: obj[name]})
	}
	return out
}

func NewBicepConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*BicepConnection, error) {
	if len(asset.Connections) == 0 {
		return nil, errors.New("no connections configured on asset")
	}

	conn := &BicepConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}

	// If a git clone is performed below, clean up the temporary directory on any
	// error path. Close() is a no-op when nothing was cloned, and the guard is
	// disarmed once the connection is returned and takes ownership of cleanup.
	cleanup := true
	defer func() {
		if cleanup {
			conn.Close()
		}
	}()

	cc := asset.Connections[0]
	bicepPath := cc.Options["path"]
	// When discovered from a git repository (e.g. by the GitHub provider) the
	// asset carries the repo URL instead of a local path. Clone the repo and
	// scan the resulting directory for Bicep/ARM files.
	if bicepPath == "" {
		if _, ok := cc.Options["http-url"]; ok {
			clonePath, closer, err := plugin.NewGitClone(asset)
			if err != nil {
				return nil, err
			}
			conn.closer = closer
			conn.cloneRoot = clonePath
			bicepPath = clonePath
			// Intentionally do NOT overwrite cc.Options["path"]: the detector
			// reads it to derive a platform ID, and a non-deterministic temp
			// clone path would produce a different ID on every scan. The
			// detector's git-discovered branch (ssh-url) handles naming for
			// this path.
		}
	}
	conn.path = bicepPath

	fi, err := os.Stat(bicepPath)
	if err != nil {
		return nil, err
	}

	configDir := filepath.Dir(bicepPath)
	if fi.IsDir() {
		configDir = bicepPath
	}
	conn.bicepConfig = loadBicepConfig(configDir)

	if fi.IsDir() {
		files, paramFiles, templates := walkDir(bicepPath)
		conn.bicepFiles = files
		conn.bicepParamFiles = paramFiles
		conn.armTemplates = templates
		if len(files) == 0 && len(paramFiles) == 0 && len(templates) == 0 {
			return nil, fmt.Errorf("no .bicep, .bicepparam, or ARM template JSON files found at %s: %w", bicepPath, plugin.ErrNoMatch)
		}
	} else {
		// A single file is reported by its base name, the same way a file in
		// a scanned directory is reported relative to that directory.
		name := filepath.Base(bicepPath)
		switch {
		case strings.HasSuffix(bicepPath, ".json"):
			tmpl, err := loadARMTemplate(bicepPath)
			if err != nil {
				return nil, err
			}
			conn.armTemplates = []*ARMTemplateFile{{Path: name, Template: tmpl}}
		case strings.HasSuffix(bicepPath, ".bicepparam"):
			content, err := readSourceFile(bicepPath)
			if err != nil {
				return nil, err
			}
			conn.bicepParamFiles = []*BicepParamFile{{Path: name, Content: content}}
		default:
			content, err := readSourceFile(bicepPath)
			if err != nil {
				return nil, err
			}
			conn.bicepFiles = []*BicepFile{{Path: name, Content: content}}
		}
	}

	cleanup = false
	return conn, nil
}

// CloneRoot is the directory a git connection cloned into, or "" when the
// connection reads a path the user gave.
func (c *BicepConnection) CloneRoot() string {
	return c.cloneRoot
}

// Close cleans up any temporary directory created by a git clone.
func (c *BicepConnection) Close() {
	if c.closer != nil {
		c.closer()
	}
}

func (c *BicepConnection) Name() string {
	return "bicep"
}

func (c *BicepConnection) Asset() *inventory.Asset {
	return c.asset
}

func (c *BicepConnection) BicepFiles() []*BicepFile {
	return c.bicepFiles
}

func (c *BicepConnection) BicepParamFiles() []*BicepParamFile {
	return c.bicepParamFiles
}

// ARMTemplate returns the first discovered ARM template, or nil when the scan
// found none. It stays the right answer for a direct `bicep <file>.json`
// connection; use ARMTemplates to reach every template in a scanned tree.
func (c *BicepConnection) ARMTemplate() *ARMTemplate {
	if len(c.armTemplates) == 0 {
		return nil
	}
	return c.armTemplates[0].Template
}

// ARMTemplatePath returns the path the first discovered ARM template was read
// from, or "" when the scan found none.
func (c *BicepConnection) ARMTemplatePath() string {
	if len(c.armTemplates) == 0 {
		return ""
	}
	return c.armTemplates[0].Path
}

// ARMTemplates returns every ARM template the scan discovered, each with the
// path it came from, in path-sorted order.
func (c *BicepConnection) ARMTemplates() []*ARMTemplateFile {
	return c.armTemplates
}

func (c *BicepConnection) Path() string {
	return c.path
}

// BicepConfig returns the `bicepconfig.json` of the scanned project, or nil
// when there is none.
func (c *BicepConnection) BicepConfig() *BicepConfigFile {
	return c.bicepConfig
}

// loadBicepConfig reads `bicepconfig.json` from dir, the scanned directory or
// the directory of a scanned file. Only a regular file is read: a symlink can
// point outside the scanned tree. Parent directories are not searched, so the
// scan never reads above what it was pointed at.
func loadBicepConfig(dir string) *BicepConfigFile {
	path := filepath.Join(dir, bicepConfigName)
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil
	}
	content, err := os.ReadFile(path)
	if err != nil {
		log.Warn().Err(err).Str("path", path).Msg("failed to read bicepconfig.json")
		return nil
	}
	return &BicepConfigFile{Path: bicepConfigName, Content: string(content)}
}

// skippedDirs are directories the walk never descends into: version control
// metadata and package-manager dependency trees. Neither holds the project's
// own deployment code, and a vendored package can ship its own `.bicep` or
// ARM template JSON that would otherwise be reported as part of the project.
var skippedDirs = map[string]struct{}{
	".git":         {},
	".hg":          {},
	".svn":         {},
	"node_modules": {},
}

// walkDir collects every Bicep source file, `.bicepparam` file and ARM
// deployment template under root in a single walk. Each file's Path is
// relative to root (slash-separated), so it stays the same across scans even
// when root is a temporary clone directory.
//
// ARM template discovery is recursive and name-agnostic, the same as for
// `.bicep` files: an `infra/azuredeploy.json` or an `arm/storage.prod.json` is
// as much a template as a root `main.json`. A template compiled from a
// `.bicep` file in the same tree is kept as well; it is the compiled view of
// that file.
func walkDir(root string) ([]*BicepFile, []*BicepParamFile, []*ARMTemplateFile) {
	var (
		files      []*BicepFile
		paramFiles []*BicepParamFile
		templates  []*ARMTemplateFile
	)

	// filepath.Walk does not descend into a root that is itself a symlink, so
	// a scan pointed at a linked directory would find nothing. Resolve it once;
	// the paths reported stay relative to the resolved root.
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}

	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			// An unreadable entry must not abort the whole scan. info is nil
			// on an error, so fall back to SkipDir only when we can tell it's
			// a directory.
			log.Warn().Err(err).Str("path", path).Msg("skipping unreadable path")
			if info != nil && info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if info.IsDir() {
			if _, skip := skippedDirs[info.Name()]; skip && path != root {
				return filepath.SkipDir
			}
			return nil
		}
		// A symlinked file is read only when it resolves to a regular file
		// inside the scanned tree. Following it anywhere else would report a
		// file outside what the scan was pointed at as part of the project.
		if info.Mode()&os.ModeSymlink != 0 && !symlinkWithin(root, path) {
			log.Debug().Str("path", path).Msg("skipping symlink that leaves the scanned directory")
			return nil
		}

		switch {
		case strings.HasSuffix(path, ".bicep"):
			content, err := readSourceFile(path)
			if err != nil {
				log.Warn().Err(err).Str("path", path).Msg("failed to read bicep file")
				return nil
			}
			files = append(files, &BicepFile{Path: relPath(root, path), Content: content})
		case strings.HasSuffix(path, ".bicepparam"):
			content, err := readSourceFile(path)
			if err != nil {
				log.Warn().Err(err).Str("path", path).Msg("failed to read bicepparam file")
				return nil
			}
			paramFiles = append(paramFiles, &BicepParamFile{Path: relPath(root, path), Content: content})
		case strings.HasSuffix(path, ".json"):
			tmpl, err := loadARMTemplate(path)
			if err != nil {
				// Most JSON in a repo is not an ARM template (package.json,
				// settings, fixtures), so a failed schema check is logged at
				// debug.
				log.Debug().Err(err).Str("path", path).Msg("json file is not an ARM deployment template")
				return nil
			}
			templates = append(templates, &ARMTemplateFile{Path: relPath(root, path), Template: tmpl})
		}
		return nil
	})
	if err != nil {
		log.Warn().Err(err).Str("dir", root).Msg("failed to walk directory")
	}

	sort.Slice(templates, func(i, j int) bool { return templates[i].Path < templates[j].Path })
	return files, paramFiles, templates
}

// symlinkWithin reports whether the symlink at path resolves to a regular file
// under root. root must already be free of symlinks.
func symlinkWithin(root, path string) bool {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	fi, err := os.Stat(target)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// relPath returns path relative to root with forward slashes, or path itself
// when no relative form exists.
func relPath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(rel)
}

func loadARMTemplate(path string) (*ARMTemplate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	// ARM templates may carry `//` and `/* */` comments and a byte order
	// mark; both are blanked so encoding/json accepts the file.
	var tmpl ARMTemplate
	if err := json.Unmarshal(StripJSONComments(data), &tmpl); err != nil {
		return nil, err
	}

	// Verify it looks like an ARM deployment template. The schema file is
	// deploymentTemplate.json for resource group scope and
	// subscriptionDeploymentTemplate.json, managementGroupDeploymentTemplate.json
	// or tenantDeploymentTemplate.json for the other scopes; parameter files
	// use deploymentParameters.json and are not templates.
	if !isDeploymentTemplateSchema(tmpl.Schema) {
		return nil, errors.New("not an ARM template: " + path)
	}

	return &tmpl, nil
}

// isDeploymentTemplateSchema reports whether schema names an ARM deployment
// template schema at any deployment scope.
func isDeploymentTemplateSchema(schema string) bool {
	return strings.Contains(strings.ToLower(schema), "deploymenttemplate.json")
}

// utf8BOM is the byte order mark some editors write at the start of a UTF-8
// file. It is not part of the source: left in place, a first-line
// `@secure()`, `param`, `targetScope` or `using` no longer starts the line.
var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// readSourceFile reads a .bicep or .bicepparam file without its byte order
// mark.
func readSourceFile(path string) (string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return string(bytes.TrimPrefix(content, utf8BOM)), nil
}

// StripJSONComments returns data with every `//` line comment and `/* */`
// block comment replaced by spaces, and a leading UTF-8 byte order mark
// blanked the same way. Bicep and ARM both read their JSON files with
// comments, and editors on Windows often save them with a BOM; encoding/json
// rejects both. Comment markers inside JSON strings are left alone, and so is
// an unterminated block comment. Newlines and byte offsets are kept, so a JSON
// syntax error still reports the line it is on.
func StripJSONComments(data []byte) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	if bytes.HasPrefix(out, utf8BOM) {
		copy(out, "   ")
	}
	inStr := false
	for i := 0; i < len(out); i++ {
		c := out[i]
		switch {
		case inStr:
			switch c {
			case '\\':
				i++
			case '"':
				inStr = false
			}
		case c == '"':
			inStr = true
		case c == '/' && i+1 < len(out) && out[i+1] == '/':
			for ; i < len(out) && out[i] != '\n'; i++ {
				out[i] = ' '
			}
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			end := bytes.Index(out[i+2:], []byte("*/"))
			if end < 0 {
				// Unterminated: left in place, so the JSON decode fails on
				// it the way Bicep does.
				return out
			}
			stop := i + 2 + end + 2
			for j := i; j < stop; j++ {
				if out[j] != '\n' {
					out[j] = ' '
				}
			}
			i = stop - 1
		}
	}
	return out
}
