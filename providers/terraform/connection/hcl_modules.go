// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/rs/zerolog/log"
	"github.com/zclconf/go-cty/cty"
)

// ModuleCallResolution says whether the directory a `module` block calls is
// known, and how it was found.
type ModuleCallResolution string

const (
	// ModuleCallLocal is a local source (./x, ../x), resolved from the
	// configuration alone.
	ModuleCallLocal ModuleCallResolution = "local"
	// ModuleCallInstalled is a registry, git or other remote source that `init`
	// installed: the root module's .terraform/modules/modules.json names its
	// directory.
	ModuleCallInstalled ModuleCallResolution = "installed"
	// ModuleCallNotInstalled is a remote source with no modules.json record,
	// because `init` did not run or the record is missing. Its directory is
	// unknown and is not guessed.
	ModuleCallNotInstalled ModuleCallResolution = "not-installed"
	// ModuleCallOutsideScan is a local source that names a directory outside the
	// scanned directory. It is not read.
	ModuleCallOutsideScan ModuleCallResolution = "outside-scan"
	// ModuleCallMissing names a directory inside the scan that holds no
	// configuration file.
	ModuleCallMissing ModuleCallResolution = "missing"
	// ModuleCallUnknownSource has a source that is not a plain string, so the
	// directory cannot be read from the configuration.
	ModuleCallUnknownSource ModuleCallResolution = "unknown-source"
)

// ModuleCall is a `module` block as applied by a root module.
type ModuleCall struct {
	// Name is the label of the module block.
	Name string
	// Path is the names of the module calls from the root module down to and
	// including this one.
	Path []string
	// Source is the source argument as written; empty when it is not a plain
	// string.
	Source string
	// Version is the version argument as written; empty when there is none.
	Version string
	// Repeated is true when the call has count or for_each, so each of its
	// instances adds an instance key to the addresses below it.
	Repeated bool
	// Block is the module block.
	Block *hcl.Block
	// CallerDir is the directory of the module that holds the block.
	CallerDir string
	// Dir is the directory the call resolves to; empty unless Resolution is
	// ModuleCallLocal or ModuleCallInstalled.
	Dir        string
	Resolution ModuleCallResolution
	// Record is the modules.json record of an installed call; nil otherwise.
	Record *Record
	// Calls are the module calls of the called module.
	Calls []*ModuleCall
}

// Resolved reports whether the directory of the call is known and was read.
func (m *ModuleCall) Resolved() bool {
	return m.Resolution == ModuleCallLocal || m.Resolution == ModuleCallInstalled
}

// AppliedBlock is a resource or data block as applied by one root module.
type AppliedBlock struct {
	Block *hcl.Block
	// ModulePath is the names of the module calls from the root module to the
	// module that declares the block; empty for a block of the root module.
	ModulePath []string
	// Address is the block's address within the root module, without instance
	// keys, e.g. `module.a.module.b.data.aws_ami.x`.
	Address string
}

// RootModule is a root module found in the scanned directory: the directory
// Terraform or OpenTofu is run in, with everything it applies.
type RootModule struct {
	// Dir is the directory of the root module.
	Dir string
	// Calls are the module calls of the root module. Each holds the calls of
	// the module it calls, to any depth.
	Calls []*ModuleCall
	// Blocks are the resource and data blocks the root module applies: its
	// own and those of every module it calls, to any depth. A block of a
	// module called twice is listed twice, under two addresses.
	Blocks []AppliedBlock
}

// OptionRootModules is the connection option, and the command-line flag,
// naming the root modules of an HCL scan: directories relative to the scanned
// directory, comma-separated. An inventory can set it directly. When it is set, the
// named directories are the root modules and isRootModuleDir is not asked.
const OptionRootModules = "root-modules"

// parseRootModulesOption returns the directories an OptionRootModules value
// names, cleaned, relative to scanDir and sorted, without duplicates. A
// directory must be the scanned directory or below it, and must hold a
// configuration file of the scan (one of dirs).
func parseRootModulesOption(value, scanDir string, dirs map[string]struct{}) ([]string, error) {
	seen := map[string]bool{}
	var res []string
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		rel := filepath.Clean(filepath.FromSlash(entry))
		if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, fmt.Errorf("root module %q is not inside the scanned directory; name it relative to the scanned directory", entry)
		}
		dir := filepath.Join(scanDir, rel)
		if _, ok := dirs[dir]; !ok {
			return nil, fmt.Errorf("root module %q holds no Terraform or OpenTofu configuration file", entry)
		}
		if seen[dir] {
			continue
		}
		seen[dir] = true
		res = append(res, dir)
	}
	if len(res) == 0 {
		return nil, fmt.Errorf("option %s names no root module", OptionRootModules)
	}
	slices.Sort(res)
	return res, nil
}

// moduleDirFacts is what decides whether a directory is a root module.
type moduleDirFacts struct {
	// Dir is the module directory.
	Dir string
	// Called is true when a local module call in the scanned configuration
	// resolves to Dir.
	Called bool
	// HasBackend is true when Dir declares where its state is stored: a
	// backend, cloud or state_store block in a terraform block.
	HasBackend bool
}

// isRootModuleDir decides whether a directory of configuration files is a root
// module. Terraform and OpenTofu have no marker for one: any module can be run
// as a root. A module that another module of the scan calls is taken to be a
// module, unless it declares a backend, which only a root module uses.
func isRootModuleDir(f moduleDirFacts) bool {
	return !f.Called || f.HasBackend
}

// RootModules returns the root modules in the scanned directory, sorted by
// directory. It is nil for plan and state connections.
func (c *Connection) RootModules() []*RootModule {
	if c.parsed == nil {
		return nil
	}
	c.rootModulesOnce.Do(func() {
		c.rootModules = c.buildRootModules()
	})
	return c.rootModules
}

func (c *Connection) buildRootModules() []*RootModule {
	if c.namedRootModules != nil {
		roots := make([]*RootModule, 0, len(c.namedRootModules))
		for _, dir := range c.namedRootModules {
			roots = append(roots, c.buildRootModule(dir))
		}
		return roots
	}

	dirs := c.configDirs()

	called := map[string]bool{}
	for dir := range dirs {
		for _, b := range topLevelBlocks(c.moduleDirFiles(dir), "module") {
			if source, ok := localModuleSource(blockAttributes(b)["source"]); ok {
				called[filepath.Join(dir, source)] = true
			}
		}
	}

	var roots []*RootModule
	for _, dir := range slices.Sorted(maps.Keys(dirs)) {
		facts := moduleDirFacts{
			Dir:        dir,
			Called:     called[dir],
			HasBackend: declaresBackend(c.moduleDirFiles(dir)),
		}
		if !isRootModuleDir(facts) {
			continue
		}
		roots = append(roots, c.buildRootModule(dir))
	}
	return roots
}

func (c *Connection) buildRootModule(dir string) *RootModule {
	root := &RootModule{Dir: dir}
	records := c.manifestRecordsForRoot(dir)
	var walk func(moduleDir string, path []string, visiting map[string]bool) []*ModuleCall
	walk = func(moduleDir string, path []string, visiting map[string]bool) []*ModuleCall {
		moduleFiles := c.moduleDirFiles(moduleDir)
		for _, b := range appliedBlocks(moduleFiles) {
			root.Blocks = append(root.Blocks, AppliedBlock{
				Block:      b,
				ModulePath: slices.Clone(path),
				Address:    BlockAddress(path, b),
			})
		}

		var calls []*ModuleCall
		for _, b := range topLevelBlocks(moduleFiles, "module") {
			if len(b.Labels) == 0 {
				continue
			}
			call := c.resolveModuleCall(dir, moduleDir, b, append(slices.Clone(path), b.Labels[0]), records)
			calls = append(calls, call)
			if !call.Resolved() {
				continue
			}
			// Terraform refuses a configuration whose modules call each other in
			// a circle; stop rather than recurse forever.
			if visiting[call.Dir] {
				log.Warn().Str("dir", call.Dir).Msg("terraform module calls itself through its module calls; not followed")
				continue
			}
			visiting[call.Dir] = true
			call.Calls = walk(call.Dir, call.Path, visiting)
			delete(visiting, call.Dir)
		}
		return calls
	}
	root.Calls = walk(dir, nil, map[string]bool{dir: true})
	return root
}

// resolveModuleCall finds the directory a module block in moduleDir calls,
// within the root module in rootDir.
func (c *Connection) resolveModuleCall(rootDir, moduleDir string, b *hcl.Block, path []string, records map[string]Record) *ModuleCall {
	attrs := blockAttributes(b)
	call := &ModuleCall{
		Name:      b.Labels[0],
		Path:      path,
		Block:     b,
		CallerDir: moduleDir,
		Repeated:  attrs["count"] != nil || attrs["for_each"] != nil,
		Version:   staticString(attrs["version"]),
		Source:    staticString(attrs["source"]),
	}
	if call.Source == "" {
		call.Resolution = ModuleCallUnknownSource
		return call
	}

	if source, ok := localModuleSource(attrs["source"]); ok {
		target := filepath.Join(moduleDir, source)
		switch {
		case !c.insideScan(target):
			call.Resolution = ModuleCallOutsideScan
		case len(c.moduleDirFiles(target)) == 0:
			call.Resolution = ModuleCallMissing
		default:
			call.Resolution = ModuleCallLocal
			call.Dir = target
		}
		return call
	}

	record, ok := records[strings.Join(path, ".")]
	if !ok {
		call.Resolution = ModuleCallNotInstalled
		return call
	}
	target := filepath.FromSlash(record.Dir)
	if !filepath.IsAbs(target) {
		target = filepath.Join(rootDir, target)
	}
	target = filepath.Clean(target)
	switch {
	case !c.insideScan(target):
		call.Resolution = ModuleCallOutsideScan
	case len(c.moduleDirFiles(target)) == 0:
		call.Resolution = ModuleCallMissing
	default:
		call.Resolution = ModuleCallInstalled
		call.Dir = target
		call.Record = &record
	}
	return call
}

// manifestRecordsForRoot returns the modules.json records of the root module
// in dir by key.
func (c *Connection) manifestRecordsForRoot(dir string) map[string]Record {
	res := map[string]Record{}
	if c.modulesManifest == nil {
		return res
	}
	rel, err := filepath.Rel(c.RootDir(), dir)
	if err != nil {
		return res
	}
	rel = filepath.ToSlash(rel)
	for _, r := range c.modulesManifest.Records {
		manifestDir := r.ManifestDir
		if manifestDir == "" {
			manifestDir = "."
		}
		if manifestDir == rel && r.Key != "" {
			res[r.Key] = r
		}
	}
	return res
}

// configDirs returns the directories that hold a configuration file of the
// scan.
func (c *Connection) configDirs() map[string]struct{} {
	dirs := map[string]struct{}{}
	for path := range c.ModuleFiles() {
		dirs[filepath.Dir(path)] = struct{}{}
	}
	return dirs
}

// insideScan reports whether dir is the scanned directory or below it.
func (c *Connection) insideScan(dir string) bool {
	scan := filepath.Clean(c.RootDir())
	rel, err := filepath.Rel(scan, dir)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// moduleDirFiles returns the configuration files of the module in dir, with
// override files merged in. A directory of the scanned configuration comes from
// the parsed files. A directory the scan does not parse, a module `init`
// installed under .terraform/modules, is read on first use and kept; its files
// are not part of the scanned configuration.
func (c *Connection) moduleDirFiles(dir string) map[string]*hcl.File {
	dir = filepath.Clean(dir)
	res := map[string]*hcl.File{}
	for path, f := range c.ModuleFiles() {
		if filepath.Dir(path) == dir {
			res[path] = f
		}
	}
	if len(res) > 0 {
		return res
	}
	if _, installed := dotTerraformSubdir(filepath.ToSlash(dir)); !installed {
		return res
	}

	c.installedLock.Lock()
	defer c.installedLock.Unlock()
	if files, ok := c.installedModules[dir]; ok {
		return files
	}
	if c.installedModules == nil {
		c.installedModules = map[string]map[string]*hcl.File{}
	}
	files, raw := readModuleDir(dir, c.Dialect())
	c.installedModules[dir] = files
	if c.installedFiles == nil {
		c.installedFiles = map[string]*hcl.File{}
	}
	maps.Copy(c.installedFiles, raw)
	return files
}

// SourceFile returns the file at path as read from disk: a scanned
// configuration file, or a file of an installed module that a root module
// applies. It returns nil for any other path.
func (c *Connection) SourceFile(path string) *hcl.File {
	if c.parsed != nil {
		if f := c.parsed.Files()[path]; f != nil {
			return f
		}
	}
	c.installedLock.Lock()
	defer c.installedLock.Unlock()
	return c.installedFiles[path]
}

// ModuleDirs returns the directories of the module calls a root module
// resolved, to any depth.
func (r *RootModule) ModuleDirs() []string {
	var res []string
	var walk func([]*ModuleCall)
	walk = func(calls []*ModuleCall) {
		for _, call := range calls {
			if call.Resolved() {
				res = append(res, call.Dir)
			}
			walk(call.Calls)
		}
	}
	walk(r.Calls)
	return res
}

// readModuleDir parses the configuration files of one module directory, the
// files the dialect reads. It returns them with override files merged in, and
// as read from disk.
func readModuleDir(dir string, dialect Dialect) (merged, raw map[string]*hcl.File) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		log.Debug().Err(err).Str("dir", dir).Msg("cannot read terraform module directory")
		return map[string]*hcl.File{}, map[string]*hcl.File{}
	}
	var paths []string
	for _, e := range entries {
		if !e.IsDir() {
			paths = append(paths, filepath.Join(dir, e.Name()))
		}
	}
	loader := NewHCLFileLoader()
	for _, path := range resolveConfigFiles(paths, dialect).Configs {
		if err := loader.ParseHclFile(path); err != nil {
			log.Warn().Err(err).Str("path", path).Msg("could not parse file of an installed terraform module; skipping")
		}
	}
	files := map[string]*hcl.File{}
	for path, f := range loader.GetParser().Files() {
		if f != nil {
			files[path] = f
		}
	}
	return mergeOverrideFiles(files), files
}

// fileBlocks returns the top-level blocks of a configuration file in either
// syntax.
func fileBlocks(f *hcl.File) []*hcl.Block {
	if blocks, native := nativeBlocks(f.Body); native {
		return blocks
	}
	content, _, _ := f.Body.PartialContent(TerraformSchema_1)
	if content == nil {
		return nil
	}
	return content.Blocks
}

// topLevelBlocks returns the top-level blocks of the given type in files,
// sorted by file and then by position.
func topLevelBlocks(files map[string]*hcl.File, blockType string) []*hcl.Block {
	var res []*hcl.Block
	for _, path := range slices.Sorted(maps.Keys(files)) {
		for _, b := range fileBlocks(files[path]) {
			if b.Type == blockType {
				res = append(res, b)
			}
		}
	}
	return res
}

// checkSchema splits a JSON-syntax check block into its nested blocks.
var checkSchema = &hcl.BodySchema{
	Blocks: []hcl.BlockHeaderSchema{
		{Type: "data", LabelNames: []string{"type", "name"}},
		{Type: "assert"},
	},
}

// appliedBlocks returns the resource and data blocks of a module, including
// the data blocks nested in check blocks, sorted by file and position.
func appliedBlocks(files map[string]*hcl.File) []*hcl.Block {
	var res []*hcl.Block
	for _, path := range slices.Sorted(maps.Keys(files)) {
		for _, b := range fileBlocks(files[path]) {
			switch b.Type {
			case "resource", "data":
				if len(b.Labels) == 2 {
					res = append(res, b)
				}
			case "check":
				for _, nested := range checkDataBlocks(b) {
					if len(nested.Labels) == 2 {
						res = append(res, nested)
					}
				}
			}
		}
	}
	return res
}

func checkDataBlocks(check *hcl.Block) []*hcl.Block {
	var res []*hcl.Block
	if body, native := check.Body.(*hclsyntax.Body); native {
		for _, b := range body.Blocks {
			if b.Type == "data" {
				res = append(res, b.AsHCLBlock())
			}
		}
		return res
	}
	content, _, _ := check.Body.PartialContent(checkSchema)
	if content == nil {
		return nil
	}
	for _, b := range content.Blocks {
		if b.Type == "data" {
			res = append(res, b)
		}
	}
	return res
}

// declaresBackend reports whether a module's terraform blocks say where its
// state is stored.
func declaresBackend(files map[string]*hcl.File) bool {
	for _, b := range topLevelBlocks(files, "terraform") {
		content, _, _ := b.Body.PartialContent(TerraformSettingsSchema)
		if content == nil {
			continue
		}
		for _, nested := range content.Blocks {
			switch nested.Type {
			case "backend", "cloud", "state_store":
				return true
			}
		}
	}
	return false
}

// blockAttributes returns the attributes of a block body, ignoring its nested
// blocks.
func blockAttributes(b *hcl.Block) hcl.Attributes {
	attrs, _ := b.Body.JustAttributes()
	if attrs != nil {
		return attrs
	}
	// A body with nested blocks fails JustAttributes in native syntax; read
	// the attributes directly.
	if body, native := b.Body.(*hclsyntax.Body); native {
		res := hcl.Attributes{}
		for name, attr := range body.Attributes {
			res[name] = attr.AsHCLAttribute()
		}
		return res
	}
	return hcl.Attributes{}
}

// staticString returns the value of an attribute that is a plain string, and
// "" for anything else.
func staticString(attr *hcl.Attribute) string {
	if attr == nil {
		return ""
	}
	v, diags := attr.Expr.Value(nil)
	if diags.HasErrors() || v.IsNull() || !v.IsKnown() || v.Type() != cty.String {
		return ""
	}
	return v.AsString()
}

// BlockAddress returns the address of a resource or data block within a root
// module, given the names of the module calls that lead to its module:
// `aws_s3_bucket.logs`, `module.data.aws_s3_bucket.logs`,
// `module.a.module.b.data.aws_ami.x`. It has no instance keys. It returns ""
// for any other block.
func BlockAddress(modulePath []string, b *hcl.Block) string {
	if len(b.Labels) != 2 {
		return ""
	}
	var sb strings.Builder
	for _, name := range modulePath {
		sb.WriteString("module.")
		sb.WriteString(name)
		sb.WriteString(".")
	}
	switch b.Type {
	case "resource":
	case "data":
		sb.WriteString("data.")
	default:
		return ""
	}
	sb.WriteString(b.Labels[0])
	sb.WriteString(".")
	sb.WriteString(b.Labels[1])
	return sb.String()
}

// StripInstanceKeys removes the instance keys from a resource address, as
// Terraform and OpenTofu write it in a state or a plan:
// `module.a["x"].aws_instance.web[0]` becomes `module.a.aws_instance.web`. A
// string key may hold brackets, dots and escaped quotes.
func StripInstanceKeys(address string) string {
	var sb strings.Builder
	depth := 0
	inString := false
	for i := 0; i < len(address); i++ {
		ch := address[i]
		switch {
		case inString:
			if ch == '\\' {
				i++
			} else if ch == '"' {
				inString = false
			}
		case depth > 0:
			switch ch {
			case '"':
				inString = true
			case '[':
				depth++
			case ']':
				depth--
			}
		case ch == '[':
			depth++
		default:
			sb.WriteByte(ch)
		}
	}
	return sb.String()
}
