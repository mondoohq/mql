// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

type ConnectionType string

var _ plugin.Closer = (*Connection)(nil)

// References:
// - https://developer.hashicorp.com/terraform/language/syntax/configuration
// - https://github.com/hashicorp/hcl/blob/main/hclsyntax/spec.md
type Connection struct {
	plugin.Connection
	name            string
	asset           *inventory.Asset
	platformID      string
	assetType       terraformAssetType
	parsed          *hclparse.Parser
	tfVars          map[string]*hcl.Attribute
	modulesManifest *ModuleManifest
	state           *State
	plan            *Plan
	closer          func()

	// hclSource is the root module a state or plan was applied from, nil
	// when the scan named none. workspace is the workspace of a state or
	// plan, empty for other connections.
	hclSource *HclSource
	workspace string

	// cloneRoot is the directory a git connection cloned into. It is empty for
	// connections that read a path the user gave.
	cloneRoot string

	// dialect records whether this configuration is Terraform's or OpenTofu's.
	// A connector or inventory option chooses it; without one, HCL detects it
	// from the files on disk and plan and state files from the registry their
	// providers were installed from.
	dialect Dialect

	// features carries the active MQL feature flags (encoded bitset) for this
	// connection, as sent by the client at Connect time.
	features []byte

	// tfVarsByDir holds the .tfvars values of each directory, which set the
	// variables of the module in that directory only. tfVars is the merged
	// view of all of them. Nil for a connection that reads a single file.
	tfVarsByDir map[string]map[string]*hcl.Attribute

	// rootDir is the root module directory: the scanned directory, or the
	// directory of the scanned file. Empty for state and plan connections.
	rootDir string

	// varCtx memoizes the resolved var.*/local.* evaluation context of each
	// module directory, so each is built only once per connection. Guarded
	// by varCtxLock.
	varCtx     map[string]*hcl.EvalContext
	varCtxLock sync.Mutex

	// moduleCalls holds the `module` blocks that call each module directory.
	// Built on first use, guarded by varCtxLock.
	moduleCalls map[string][]moduleCall

	// moduleFiles memoizes ModuleFiles. Guarded by moduleFilesOnce.
	moduleFiles     map[string]*hcl.File
	moduleFilesOnce sync.Once

	// namedRootModules are the root module directories the user named with
	// OptionRootModules, sorted; nil when the rule decides.
	namedRootModules []string

	// rootModules memoizes RootModules. Guarded by rootModulesOnce.
	rootModules     []*RootModule
	rootModulesOnce sync.Once

	// lockFileDir is the root module directory whose .terraform.lock.hcl is
	// read. Empty for state and plan connections, which have no lock file.
	lockFileDir  string
	lockFile     *LockFile
	lockFileErr  error
	lockFileOnce sync.Once
}

// LockFile returns the dependency lock file of the scanned root module, read
// on first use. It is nil when there is none.
func (c *Connection) LockFile() (*LockFile, error) {
	c.lockFileOnce.Do(func() {
		if c.lockFileDir == "" {
			return
		}
		c.lockFile, c.lockFileErr = readLockFile(c.lockFileDir)
	})
	return c.lockFile, c.lockFileErr
}

// FolderLockFile is the lock file of one configuration folder. File is nil
// when it exists but could not be read, and Err says why.
type FolderLockFile struct {
	Path string
	File *LockFile
	Err  error
}

// LockFiles returns the lock files of the root module directory and of every
// folder below it that holds a parsed configuration file, sorted by path. A
// folder without a lock file, such as a shared module, has no entry. It is nil
// for state and plan connections.
func (c *Connection) LockFiles() []FolderLockFile {
	if c.parsed == nil {
		return nil
	}
	dirs := map[string]struct{}{}
	if c.lockFileDir != "" {
		dirs[c.lockFileDir] = struct{}{}
	}
	for path := range c.parsed.Files() {
		dirs[filepath.Dir(path)] = struct{}{}
	}

	res := []FolderLockFile{}
	for _, dir := range slices.Sorted(maps.Keys(dirs)) {
		var lf *LockFile
		var err error
		if dir == c.lockFileDir {
			lf, err = c.LockFile()
		} else {
			lf, err = readLockFile(dir)
		}
		if lf == nil && err == nil {
			continue
		}
		res = append(res, FolderLockFile{Path: filepath.Join(dir, LockFileName), File: lf, Err: err})
	}
	return res
}

// SetFeatures stores the active MQL feature-flag bitset on the connection.
func (c *Connection) SetFeatures(features []byte) {
	c.features = features
}

// Features returns the active MQL feature-flag bitset for this connection.
func (c *Connection) Features() []byte {
	return c.features
}

// RootDir is the root module directory: the scanned directory, or the
// directory of the scanned file. When it is unknown, it is the directory of
// the first configuration file by path.
func (c *Connection) RootDir() string {
	if c.rootDir != "" {
		return c.rootDir
	}
	if c.parsed == nil {
		return ""
	}
	first := ""
	for path := range c.parsed.Files() {
		if first == "" || path < first {
			first = path
		}
	}
	if first == "" {
		return ""
	}
	return filepath.Dir(first)
}

// CloneRoot is the directory a git connection cloned into, or "" when the
// connection reads a path the user gave.
func (c *Connection) CloneRoot() string {
	return c.cloneRoot
}

// RepositoryPath is path as a user sees it in the repository a git connection
// cloned: relative to the clone, with forward slashes. The clone is a new
// temporary directory on every scan, so this is the path a user can open, and
// the same one on the next scan. A path outside the clone, and every path of a
// connection that reads a path the user gave, is returned as given.
func (c *Connection) RepositoryPath(path string) string {
	if c.cloneRoot == "" {
		return path
	}
	rel, err := filepath.Rel(c.cloneRoot, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return path
	}
	return filepath.ToSlash(rel)
}

// SourcePath is the file on disk that a RepositoryPath names: inside the clone
// for a git connection's repository path, as given otherwise.
func (c *Connection) SourcePath(path string) string {
	if c.cloneRoot == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(c.cloneRoot, filepath.FromSlash(path))
}

func (c *Connection) Close() {
	if c.closer != nil {
		c.closer()
	}
}

// Dialect reports whether this configuration belongs to Terraform or OpenTofu.
func (c *Connection) Dialect() Dialect {
	if c.dialect == "" {
		return DialectTerraform
	}
	return c.dialect
}

func (c *Connection) Kind() string {
	return "code"
}

// Runtime tracks the dialect so it agrees with the platform catalog, whose
// opentofu-* entries declare a runtime of "opentofu". Other providers build
// their platform from conn.Runtime(); keeping the two in step here means this
// one can be wired up the same way without silently reporting a runtime that
// contradicts the platform.
func (c *Connection) Runtime() string {
	return string(c.Dialect())
}

func (c *Connection) Asset() *inventory.Asset {
	return c.asset
}

func (c *Connection) Name() string {
	return c.name
}

func (c *Connection) Parser() *hclparse.Parser {
	return c.parsed
}

// ModuleFiles returns the parsed configuration files with override files
// merged in, the configuration Terraform and OpenTofu apply. It has the same
// keys as Parser().Files(): a normal file holds its blocks with every
// override applied, an override file only the blocks that had nothing to
// merge into. See mergeOverrideFiles. It returns nil for assets without an
// HCL parser (plan/state).
func (c *Connection) ModuleFiles() map[string]*hcl.File {
	if c.parsed == nil {
		return nil
	}
	c.moduleFilesOnce.Do(func() {
		c.moduleFiles = mergeOverrideFiles(c.parsed.Files())
	})
	return c.moduleFiles
}

func (c *Connection) TfVars() map[string]*hcl.Attribute {
	return c.tfVars
}

func (c *Connection) ModulesManifest() *ModuleManifest {
	return c.modulesManifest
}

func (c *Connection) Identifier() (string, error) {
	return c.platformID, nil
}

func (c *Connection) State() (*State, error) {
	return c.state, nil
}

func (c *Connection) Plan() (*Plan, error) {
	return c.plan, nil
}

// HclSource is the root module a state or plan was applied from, nil when the
// scan named none.
func (c *Connection) HclSource() *HclSource {
	return c.hclSource
}

// Workspace is the workspace of a state or plan, empty for an HCL
// configuration.
func (c *Connection) Workspace() string {
	return c.workspace
}
