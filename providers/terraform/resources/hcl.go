// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/ext/typeexpr"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/rs/zerolog/log"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"go.mondoo.com/mql/checksums"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/terraform/connection"
	"go.mondoo.com/mql/types"
)

type mqlTerraformInternal struct {
	// lock guards every field below. The cache is populated exactly once by
	// ensureCache and is immutable afterwards; all readers must hold lock.
	lock sync.Mutex
	// cached reports whether ensureCache has already populated the fields below.
	cached bool

	// The parsed HCL blocks, split by type. allBlocks holds every block;
	// the type-specific slices are views into the same block instances.
	allBlocks        []any
	providerBlocks   []any
	datasourceBlocks []any
	variableBlocks   []any
	outputBlocks     []any
	resources        []*mqlTerraformBlock
	// these are blocks with the type set to "terraform", used for settings
	terraformBlocks []*mqlTerraformBlock

	blocksByName  map[string]*mqlTerraformBlock
	relatedBlocks map[string][]*mqlTerraformBlock

	// applicationsByBlock indexes the blocks of every root module by the id
	// of the terraform.block they apply. Built once by blockApplications.
	applicationsOnce    sync.Once
	applicationsByBlock map[string][]any
	applicationsErr     error
}

func (t *mqlTerraform) files() ([]any, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)

	// plan and state assets have no HCL parser; there are no files to list.
	parser := conn.Parser()
	if parser == nil {
		return []any{}, nil
	}

	mqlTerraformFiles := []any{}
	// Sorted: the parser holds the files in a map, so ranging it directly
	// listed them in a different order on every scan.
	for _, path := range slices.Sorted(maps.Keys(parser.Files())) {
		mqlTerraformFile, err := CreateResource(t.MqlRuntime, "terraform.file", map[string]*llx.RawData{
			"path": llx.StringData(conn.RepositoryPath(path)),
		})
		if err != nil {
			return nil, err
		}
		mqlTerraformFiles = append(mqlTerraformFiles, mqlTerraformFile)
	}

	return mqlTerraformFiles, nil
}

func (t *mqlTerraform) tfvars() (any, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)
	// .tfvars files hold the raw input values for variables. Terraform reads
	// them without an evaluation context, so they are surfaced the same way: a
	// JSON string such as "${var.x}" is that literal string, and nothing is
	// resolved or called. (Variable resolution against these values happens
	// in arguments() via the connection's eval context.)
	return hclLiteralAttributesToDict(conn.TfVars())
}

func (t *mqlTerraform) modules() ([]any, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)

	manifest := conn.ModulesManifest()
	if manifest == nil {
		return nil, nil
	}

	mqlModules := []any{}
	for i := range manifest.Records {
		record := manifest.Records[i]
		// Every modules.json carries a record for the root module itself, with
		// an empty key and source. It is the configuration under scan, not a
		// module it references.
		if record.Key == "" {
			continue
		}

		r, err := newMqlTerraformModule(t.MqlRuntime, record)
		if err != nil {
			return nil, err
		}
		mqlModules = append(mqlModules, r)
	}

	return mqlModules, nil
}

func (t *mqlTerraform) blocks() ([]any, error) {
	if err := t.ensureCache(); err != nil {
		return nil, err
	}
	t.lock.Lock()
	defer t.lock.Unlock()
	return t.allBlocks, nil
}

// ensureCache parses the HCL configuration once and populates every cached
// collection on the terraform singleton. It is safe to call concurrently from
// any terraform.* field getter or init function: the first caller does the
// work while holding lock, and every other caller blocks on lock and then
// observes the fully-populated cache. Populating under a single lock (instead
// of bouncing through GetBlocks/GetOrCompute, which is not synchronized) is
// what prevents the intermittently-empty terraform.resources list — several
// terraform.* fields resolve in parallel during a policy scan and previously
// raced on this shared state (mondoohq/mql#8966).
func (t *mqlTerraform) ensureCache() error {
	t.lock.Lock()
	defer t.lock.Unlock()
	if t.cached {
		return nil
	}

	var blocks []any
	// plan and state assets have no HCL parser; there are no blocks to list and
	// the cache is left empty (but marked populated so we don't re-parse).
	conn, ok := t.MqlRuntime.Connection.(*connection.Connection)
	if ok && conn != nil {
		if parser := conn.Parser(); parser != nil {
			// Override files merged in: an object an override file changes is
			// one block holding the values Terraform applies, not two.
			files := conn.ModuleFiles()
			// Sort the paths before building the block list. The files are a
			// Go map, so ranging it directly randomizes block order per process
			// — and several accessors take a last-writer-wins value while
			// iterating (terraform.settings.backend most visibly). A policy
			// asserting backend["type"] == "s3" against a configuration with two
			// `terraform {}` blocks therefore passed or failed by coin flip.
			paths := make([]string, 0, len(files))
			for k := range files {
				paths = append(paths, k)
			}
			sort.Strings(paths)

			for _, k := range paths {
				f := files[k]
				bs, err := listHclBlocks(t.MqlRuntime, f.Body, f, "")
				if err != nil {
					return err
				}
				blocks = append(blocks, bs...)
			}
		}
	}

	t.allBlocks = blocks
	t.blocksByName = map[string]*mqlTerraformBlock{}
	t.relatedBlocks = map[string][]*mqlTerraformBlock{}
	t.providerBlocks = []any{}
	t.datasourceBlocks = []any{}
	t.variableBlocks = []any{}
	t.outputBlocks = []any{}
	t.resources = []*mqlTerraformBlock{}
	t.terraformBlocks = []*mqlTerraformBlock{}

	for i := range blocks {
		block := blocks[i].(*mqlTerraformBlock)

		// type must be pre-initialized
		switch block.Type.Data {
		case "provider":
			t.providerBlocks = append(t.providerBlocks, block)
		case "data":
			t.datasourceBlocks = append(t.datasourceBlocks, block)
		case "resource":
			t.resources = append(t.resources, block)
		case "variable":
			t.variableBlocks = append(t.variableBlocks, block)
		case "output":
			t.outputBlocks = append(t.outputBlocks, block)
		case "terraform":
			t.terraformBlocks = append(t.terraformBlocks, block)
		default:
			// Note: we don't do anything with these blocks yet.
			// They might be worth looking into.
		}

		// labels must be pre-initialized
		key := block.blockKey()
		if key == "" {
			// Label-less blocks (terraform {}, locals {}, moved {}) have no
			// identity of their own. Mapping them all to one empty key made
			// every one of them report every other one's edges as related.
			continue
		}
		t.blocksByName[key] = block
	}

	// We need blocks by name before we can jump into
	// related blocks, because we need to access them
	// via their name
	edges := map[string]map[*mqlTerraformBlock]struct{}{}
	addEdge := func(key string, to *mqlTerraformBlock) {
		set, ok := edges[key]
		if !ok {
			set = map[*mqlTerraformBlock]struct{}{}
			edges[key] = set
		}
		if _, dup := set[to]; dup {
			return
		}
		set[to] = struct{}{}
		t.relatedBlocks[key] = append(t.relatedBlocks[key], to)
	}

	for i := range blocks {
		block := blocks[i].(*mqlTerraformBlock)
		key := block.blockKey()
		if key == "" {
			continue
		}

		rel := listRelatedBlocks(t, block)
		for j := range rel {
			// connect from this block to all related blocks...
			addEdge(key, rel[j])
			// ... and also connect the inverse (related to this block)
			addEdge(rel[j].blockKey(), block)
		}
	}

	t.cached = true
	return nil
}

// listRelatedBlocks collects the blocks a block's body references.
//
// It walks nested blocks as well as top-level attributes (an `ingress { ... }`
// rule naming a security group is the canonical reference shape and was
// previously invisible), and it uses hcl.Expression.Variables(), which returns
// every traversal in an expression tree — so references buried in templates,
// function calls, lists and conditionals are found too.
func listRelatedBlocks(t *mqlTerraform, block *mqlTerraformBlock) []*mqlTerraformBlock {
	if block.block.State != plugin.StateIsSet || block.block.Data == nil {
		return nil
	}
	body, ok := block.block.Data.Body.(*hclsyntax.Body)
	if !ok {
		// JSON-syntax (.tf.json) bodies carry no typed expression tree, so they
		// contribute no related edges. This has to degrade rather than fail:
		// ensureCache is the single entry point behind blocks(), providers(),
		// datasources(), variables(), outputs(), terraform.resources and
		// terraform.settings, so one unsupported body used to break every
		// terraform.* accessor on the asset — including for the native .tf
		// files beside it.
		return nil
	}

	dir := block.blockDir()
	var res []*mqlTerraformBlock
	seen := map[*mqlTerraformBlock]struct{}{}

	var walk func(b *hclsyntax.Body)
	walk = func(b *hclsyntax.Body) {
		for _, attr := range b.Attributes {
			for _, traversal := range attr.Expr.Variables() {
				key := referenceKey(dir, traversalNames(traversal))
				if key == "" {
					continue
				}
				ref := t.blocksByName[key]
				if ref == nil || ref == block {
					continue
				}
				if _, dup := seen[ref]; dup {
					continue
				}
				seen[ref] = struct{}{}
				res = append(res, ref)
			}
		}
		for _, nested := range b.Blocks {
			walk(nested.Body)
		}
	}
	walk(body)

	return res
}

// traversalNames renders the leading name path of a traversal
// (`data.aws_subnet.ec2[x].zone` -> data, aws_subnet, ec2). An index step ends
// the path, since anything past it addresses into a value rather than naming a
// block.
func traversalNames(traversal hcl.Traversal) []string {
	res := make([]string, 0, len(traversal))
	for _, step := range traversal {
		switch v := step.(type) {
		case hcl.TraverseRoot:
			res = append(res, v.Name)
		case hcl.TraverseAttr:
			res = append(res, v.Name)
		default:
			return res
		}
	}
	return res
}

// blockGraphKey builds the identity a block is tracked under in the block
// graph: the directory that declares it, its block type, and its labels.
//
// The directory matters because it is Terraform's module boundary. The
// connection walks the whole tree, so a root `main.tf` and a
// `modules/vpc/main.tf` that both declare `resource "aws_s3_bucket" "this"`
// used to share one key — and both buckets then reported the same related
// list containing both modules' policies, so "every bucket has a policy" could
// pass for a bucket that has none.
func blockGraphKey(dir, blockType string, labels ...string) string {
	return dir + "\x00" + blockType + "\x00" + strings.Join(labels, "\x00")
}

// referenceKey turns a reference traversal into the graph key of the block it
// points at, or "" when it does not name a block we track.
func referenceKey(dir string, names []string) string {
	if len(names) == 0 {
		return ""
	}
	switch names[0] {
	case "data":
		// data.<type>.<name>
		if len(names) < 3 {
			return ""
		}
		return blockGraphKey(dir, "data", names[1], names[2])
	case "module":
		if len(names) < 2 {
			return ""
		}
		return blockGraphKey(dir, "module", names[1])
	case "var":
		if len(names) < 2 {
			return ""
		}
		return blockGraphKey(dir, "variable", names[1])
	case "local", "count", "each", "self", "path", "terraform":
		// locals live in a label-less `locals` block that has no identity of
		// its own; the rest are not blocks at all.
		return ""
	default:
		// <type>.<name> for a managed resource
		if len(names) < 2 {
			return ""
		}
		return blockGraphKey(dir, "resource", names[0], names[1])
	}
}

func (t *mqlTerraform) providers() ([]any, error) {
	if err := t.ensureCache(); err != nil {
		return nil, err
	}
	t.lock.Lock()
	defer t.lock.Unlock()
	return t.providerBlocks, nil
}

func (t *mqlTerraform) datasources() ([]any, error) {
	if err := t.ensureCache(); err != nil {
		return nil, err
	}
	t.lock.Lock()
	defer t.lock.Unlock()
	return t.datasourceBlocks, nil
}

func (t *mqlTerraform) variables() ([]any, error) {
	if err := t.ensureCache(); err != nil {
		return nil, err
	}
	t.lock.Lock()
	defer t.lock.Unlock()
	return t.variableBlocks, nil
}

func (t *mqlTerraform) outputs() ([]any, error) {
	if err := t.ensureCache(); err != nil {
		return nil, err
	}
	t.lock.Lock()
	defer t.lock.Unlock()
	return t.outputBlocks, nil
}

func extractHclCodeSnippet(file *hcl.File, fileRange hcl.Range) string {
	if file == nil {
		return ""
	}

	lines := append([]string{""}, strings.Split(string(file.Bytes), "\n")...)

	// determine few surrounding lines
	start := fileRange.Start.Line - 3
	if start <= 0 {
		start = 1
	}
	end := fileRange.End.Line + 3
	if end >= len(lines) {
		end = len(lines) - 1
	}

	// build the snippet
	sb := strings.Builder{}
	for lineNo := start; lineNo <= end; lineNo++ {
		fmt.Fprintf(&sb, "% 6d | ", lineNo)
		sb.WriteString(lines[lineNo])
		sb.WriteString("\n")
	}

	return sb.String()
}

// blockID is the __id of a terraform.block: the file and position of the
// block's type keyword. In native syntax that position is unique to the block.
//
// In JSON syntax it is not: every block under one property shares the range of
// that property, so all resources of a .tf.json file had the position of its
// "resource" key and the resource cache returned the first one for all of
// them. A JSON block also carries the position of its own body, the closing
// brace of the object that holds it, which tells it apart from every other
// block of the file. Native ids stay as they were, so they are stable across
// versions.
func blockID(conn *connection.Connection, block *hcl.Block) string {
	id := "terraform.block/" + conn.RepositoryPath(block.TypeRange.Filename) + "/" +
		strconv.Itoa(block.TypeRange.Start.Line) + "/" + strconv.Itoa(block.TypeRange.Start.Column)
	base := connection.BaseBody(block.Body)
	if _, native := base.(*hclsyntax.Body); native {
		return id
	}
	body := base.MissingItemRange()
	return id + "/body/" + strconv.Itoa(body.Start.Line) + "/" + strconv.Itoa(body.Start.Column)
}

// blockEnd is the position just past the block's body: the closing brace in
// both syntaxes. It falls back to the end of the block header when the body
// does not say where it ends.
func blockEnd(block *hcl.Block) hcl.Pos {
	switch body := connection.BaseBody(block.Body).(type) {
	case *hclsyntax.Body:
		if body.SrcRange.Filename == block.DefRange.Filename {
			return body.SrcRange.End
		}
	case nil:
	default:
		// A JSON object body's missing-item range is its closing brace.
		r := body.MissingItemRange()
		if r.Filename == block.DefRange.Filename && r.End.Byte >= block.DefRange.Start.Byte {
			return r.End
		}
	}
	return block.DefRange.End
}

// sourceFile returns the parsed file at path, as read from disk.
func sourceFile(conn *connection.Connection, path string) *hcl.File {
	parser := conn.Parser()
	if parser == nil {
		return nil
	}
	return parser.Files()[path]
}

// newMqlHclBlock creates the terraform.block of an expanded block.
//
// A `dynamic` block expands to one block per for_each element, and every one
// of them has the source position of the same `content { ... }`. The runtime
// de-duplicates and looks resources up by id, so ids from the position alone
// would collapse the expansion onto one resource with one element's iterator.
// eb.idSuffix gives each element its own id.
func newMqlHclBlock(runtime *plugin.Runtime, eb expandedBlock, file *hcl.File) (plugin.Resource, error) {
	block := eb.block
	conn := runtime.Connection.(*connection.Connection)
	// A nested block merged in from an override file is in that file, not in
	// the file of the block that holds it.
	if f := sourceFile(conn, block.DefRange.Filename); f != nil {
		file = f
	}

	// The block starts at its header: the type keyword in native syntax, and
	// the opening brace of its object in JSON syntax, where the type is a
	// property shared by every block of that type.
	start, end, err := newFilePosRange(runtime, hcl.Range{
		Filename: block.DefRange.Filename,
		Start:    block.DefRange.Start,
		End:      blockEnd(block),
	})
	if err != nil {
		return nil, err
	}

	snippet := extractHclCodeSnippet(file, block.DefRange)

	id := blockID(conn, block)
	if eb.idSuffix != "" {
		id += "/" + eb.idSuffix
	}

	res, err := CreateResource(runtime, "terraform.block", map[string]*llx.RawData{
		"__id":    llx.StringData(id),
		"type":    llx.StringData(block.Type),
		"labels":  llx.ArrayData(llx.TArr2Raw(block.Labels), types.String),
		"start":   llx.ResourceData(start, "terraform.fileposition"),
		"end":     llx.ResourceData(end, "terraform.fileposition"),
		"snippet": llx.StringData(snippet),
	})
	if err != nil {
		return nil, err
	}
	r := res.(*mqlTerraformBlock)
	// CreateResource returns the ALREADY CACHED instance when the __id matches,
	// so this stamping runs on a shared struct: two goroutines reaching the same
	// block through terraform.blocks and terraform.file(path).blocks used to
	// write these fields concurrently. Stamp exactly once, which also publishes
	// the writes to every later reader of the cached instance.
	r.stampOnce.Do(func() {
		r.block = plugin.TValue[*hcl.Block]{State: plugin.StateIsSet, Data: block}
		r.cachedFile = plugin.TValue[*hcl.File]{State: plugin.StateIsSet, Data: file}
		r.iterVars = eb.iterVars
	})
	return r, nil
}

type mqlTerraformBlockInternal struct {
	// stampOnce guards the one-time population of the fields below, which
	// happens after CreateResource and therefore possibly on a shared,
	// already-cached instance.
	stampOnce  sync.Once
	block      plugin.TValue[*hcl.Block]
	cachedFile plugin.TValue[*hcl.File]
	// iterVars binds the `dynamic` iterator (e.g. `ingress.value`) for a block
	// generated by expanding a dynamic block's for_each. It is empty for an
	// ordinary block, and merged into the eval context when resolving this
	// block's attributes.
	iterVars map[string]cty.Value
}

func (t *mqlTerraformBlock) id() (string, error) {
	// NOTE: a hcl block is identified by its filename and position
	fp := t.Start

	if fp.State != plugin.StateIsSet || fp.Data == nil {
		return "", errors.New("terraform block has invalid position data")
	}

	file := fp.Data.Path.Data
	line := fp.Data.Line.Data
	column := fp.Data.Column.Data

	return "terraform.block/" + file + "/" + strconv.FormatInt(line, 10) + "/" + strconv.FormatInt(column, 10), nil
}

func (r *mqlTerraformContext) id() (string, error) {
	if r.Path.Data == "" {
		return "", errors.New("need path to exist for terraform.context ID")
	}

	rng := r.Range.Data.String()
	return r.Path.Data + ":" + rng, nil
}

func (r *mqlTerraformContext) content(path string, rnge llx.Range) (string, error) {
	if path == "" {
		return "", errors.New("no path information for terraform.context")
	}

	conn := r.MqlRuntime.Connection.(*connection.Connection)
	// plan and state assets have no HCL parser; there is no source text to read.
	parser := conn.Parser()
	if parser == nil {
		return "", errors.New("terraform.context content is not available for plan/state assets")
	}
	files := parser.Files()
	if files == nil {
		return "", errors.New("missing terraform files in cache")
	}
	file := files[conn.SourcePath(path)]
	if file == nil {
		return "", errors.New("failed to get contents for terraform file '" + path + "'")
	}

	return rnge.ExtractString(string(file.Bytes), llx.DefaultExtractConfig), nil
}

func (g *mqlTerraformBlock) context() (*mqlTerraformContext, error) {
	block := g.block.Data
	if block == nil {
		return nil, errors.New("missing underlying terraform block")
	}

	runtime := g.MqlRuntime

	conn := runtime.Connection.(*connection.Connection)
	// plan and state assets have no HCL parser; there is no source text to read.
	parser := conn.Parser()
	if parser == nil {
		return nil, errors.New("terraform block context is not available for plan/state assets")
	}
	files := parser.Files()
	if files == nil {
		return nil, errors.New("missing terraform files in cache")
	}
	// The parser's files are keyed by their path on disk; only the reported
	// path is the one in the repository.
	file := files[block.DefRange.Filename]
	if file == nil {
		return nil, errors.New("failed to get contents for terraform file '" + block.DefRange.Filename + "'")
	}

	end := blockEnd(block)
	endLine, endColumn := end.Line, end.Column

	rnge := llx.NewRange().AddLineColumnRange(uint32(block.DefRange.Start.Line), uint32(endLine), uint32(block.DefRange.Start.Column), uint32(endColumn))
	content := rnge.ExtractString(string(file.Bytes), llx.DefaultExtractConfig)

	cobj, err := CreateResource(runtime, "terraform.context", map[string]*llx.RawData{
		"path":    llx.StringData(conn.RepositoryPath(block.DefRange.Filename)),
		"range":   llx.RangeData(rnge),
		"content": llx.StringData(content),
	})
	if err != nil {
		return nil, err
	}

	return cobj.(*mqlTerraformContext), nil
}

func (g *mqlTerraformBlock) blockLabels() []string {
	labels := g.Labels.Data
	var namearr []string
	for i := range labels {
		if s, ok := labels[i].(string); ok {
			namearr = append(namearr, s)
		}
	}
	return namearr
}

// blockDir returns the directory of the file declaring this block, which is
// the Terraform module the block belongs to.
func (g *mqlTerraformBlock) blockDir() string {
	if g.block.State != plugin.StateIsSet || g.block.Data == nil {
		return ""
	}
	return filepath.Dir(g.block.Data.DefRange.Filename)
}

// blockKey is this block's identity in the terraform singleton's block graph.
// It returns "" for label-less blocks, which have no identity to key on.
func (g *mqlTerraformBlock) blockKey() string {
	labels := g.blockLabels()
	if len(labels) == 0 {
		return ""
	}
	return blockGraphKey(g.blockDir(), g.Type.Data, labels...)
}

func (t *mqlTerraformBlock) nameLabel() (string, error) {
	labels := t.Labels.Data

	// labels are string
	if len(labels) == 0 {
		return "", nil
	}

	return labels[0].(string), nil
}

// resourceType returns the Terraform resource type (the first label, e.g.
// "aws_instance"). It mirrors terraform.state.resource.type and
// terraform.plan.resourceChange.type so HCL policies can use the same field
// name as plan/state policies instead of nameLabel.
func (t *mqlTerraformBlock) resourceType() (string, error) {
	labels := t.Labels.Data
	if len(labels) == 0 {
		return "", nil
	}
	return labels[0].(string), nil
}

// resourceName returns the Terraform resource name (the second label, e.g.
// "web" in `resource "aws_instance" "web"`). It mirrors
// terraform.state.resource.name and terraform.plan.resourceChange.name,
// replacing the cryptic labels[1] index access in policies.
func (t *mqlTerraformBlock) resourceName() (string, error) {
	labels := t.Labels.Data
	if len(labels) < 2 {
		return "", nil
	}
	return labels[1].(string), nil
}

func initTerraformResources(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	tfraw, err := CreateResource(runtime, "terraform", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}

	tf := tfraw.(*mqlTerraform)
	if err := tf.ensureCache(); err != nil {
		return nil, nil, err
	}
	tf.lock.Lock()
	resources := make([]*mqlTerraformBlock, len(tf.resources))
	copy(resources, tf.resources)
	tf.lock.Unlock()

	resourceArg := args["resource"]
	nameArg := args["name"]

	matchResource, err := llx.StringOrRegexMatcher(resourceArg)
	if err != nil {
		return nil, nil, err
	}
	matchName, err := llx.StringOrRegexMatcher(nameArg)
	if err != nil {
		return nil, nil, err
	}

	// The unfiltered list must have a stable, non-empty __id. An empty __id
	// makes the resource cache key collide/race with concurrently-resolved
	// terraform.resources("...") selector instances (mondoohq/mql#8966).
	id := "terraform.resources"
	if matchResource != nil || matchName != nil {
		// Qualify each component by the argument key it came from.
		// RawData.String() renders a string identically whichever key it came
		// from, so hashing the bare values made terraform.resources(resource: X)
		// and terraform.resources(name: X) share a cache key and the second
		// query silently return the first one's list.
		s := checksums.New
		if matchResource != nil {
			s = s.Add("resource").Add(resourceArg.String())
		}
		if matchName != nil {
			s = s.Add("name").Add(nameArg.String())
		}
		id = s.String()
	}

	var res []any
	for i := range resources {
		r := resources[i]
		// A resource block carries two labels (type, name), but a malformed
		// config (e.g. `resource {}` or `resource "type" {}`) parses fine via
		// the native HCL parser, which does not enforce label arity. Guard the
		// label indices and assertions so a filtered query doesn't panic.
		if matchResource != nil {
			if len(r.Labels.Data) < 1 {
				continue
			}
			s, ok := r.Labels.Data[0].(string)
			if !ok || !matchResource(s) {
				continue
			}
		}
		if matchName != nil {
			if len(r.Labels.Data) < 2 {
				continue
			}
			s, ok := r.Labels.Data[1].(string)
			if !ok || !matchName(s) {
				continue
			}
		}
		res = append(res, r)
	}

	return map[string]*llx.RawData{
		"list": llx.ArrayData(res, types.Resource("terraform.block")),
		"__id": llx.StringData(id),
	}, nil, nil
}

func (t *mqlTerraformResources) list() ([]any, error) {
	return nil, errors.New("resource was not initializeed")
}

func (t *mqlTerraformBlock) attributes() (map[string]any, error) {
	var hclBlock *hcl.Block
	if t.block.State == plugin.StateIsSet {
		hclBlock = t.block.Data
	} else {
		if t.block.Error != nil {
			return nil, t.block.Error
		}
		return nil, errors.New("cannot get hcl block")
	}

	attributes := blockAttributes(hclBlock)
	return hclAttributesToDict(attributes, t.evalContext())
}

// evalContext returns the HCL evaluation context used to resolve this block's
// argument expressions: the connection's context that resolves var.*/local.*
// references to their effective values. It returns nil for connections that
// carry no such context (plan and state assets, which have no HCL parser), in
// which case references are surfaced as strings.
func (t *mqlTerraformBlock) evalContext() *hcl.EvalContext {
	conn, ok := t.MqlRuntime.Connection.(*connection.Connection)
	if !ok || conn == nil {
		return nil
	}
	// Each directory is a module with its own variables and locals.
	if t.block.State == plugin.StateIsSet && t.block.Data != nil {
		// A block generated from `dynamic` needs its iterator in scope on top of
		// that; an ordinary block has nothing to add.
		return withIterVars(conn.VariableEvalContextForDir(t.blockDir()), t.iterVars)
	}
	return conn.VariableEvalContext()
}

// settingsEvalContext returns the evaluation context for a block nested in a
// `terraform {}` block (backend, required_providers). OpenTofu 1.8+ evaluates
// variables and locals there. Terraform rejects them in native syntax, so a
// native block that uses them is only valid for OpenTofu and is resolved too.
// In JSON syntax Terraform reads "${var.env}" as a literal string, so a JSON
// block is resolved only in an OpenTofu configuration.
func (t *mqlTerraformBlock) settingsEvalContext(nested *hcl.Block) *hcl.EvalContext {
	if _, native := nested.Body.(*hclsyntax.Body); native {
		return t.evalContext()
	}
	conn, ok := t.MqlRuntime.Connection.(*connection.Connection)
	if !ok || conn == nil || conn.Dialect() != connection.DialectOpenTofu {
		return nil
	}
	return t.evalContext()
}

func (t *mqlTerraformBlock) arguments() (map[string]any, error) {
	var hclBlock *hcl.Block
	if t.block.State == plugin.StateIsSet {
		hclBlock = t.block.Data
	} else {
		if t.block.Error != nil {
			return nil, t.block.Error
		}
		return nil, errors.New("cannot get hcl block")
	}

	attributes := blockAttributes(hclBlock)
	return hclResolvedAttributesToDict(attributes, t.evalContext())
}

// argumentReferences returns the block's arguments with variable and local
// references left unresolved (e.g. "var.bucket_acl"). Use it to inspect that a
// value is parameterized even though arguments() resolves it to the effective
// value.
func (t *mqlTerraformBlock) argumentReferences() (map[string]any, error) {
	var hclBlock *hcl.Block
	if t.block.State == plugin.StateIsSet {
		hclBlock = t.block.Data
	} else {
		if t.block.Error != nil {
			return nil, t.block.Error
		}
		return nil, errors.New("cannot get hcl block")
	}

	attributes := blockAttributes(hclBlock)
	return hclResolvedAttributesToDict(attributes, nil)
}

// childBlocksOnlySchema returns the nested-block part of the schema that splits
// a body of blockType that is not native syntax, or nil when its nested blocks
// aren't known. The attributes of the schema are left out so that
// PartialContent leaves them in the remaining body. See
// connection.ChildBlockSchema.
func childBlocksOnlySchema(blockType string, body hcl.Body) *hcl.BodySchema {
	schema := connection.ChildBlockSchema(blockType, body)
	if schema == nil || len(schema.Blocks) == 0 {
		return nil
	}
	return &hcl.BodySchema{Blocks: schema.Blocks}
}

// blockAttributes returns the arguments of a block. In native syntax that is
// what JustAttributes returns. A JSON body can't tell an argument from a
// nested block, so JustAttributes also returns its nested blocks (backend and
// required_providers of a `terraform {}` block) as arguments; the nested
// blocks known for the block's type are split off first, so both syntaxes
// return the same arguments.
func blockAttributes(hb *hcl.Block) hcl.Attributes {
	body := hb.Body
	if _, native := body.(*hclsyntax.Body); !native {
		if schema := childBlocksOnlySchema(hb.Type, body); schema != nil {
			if _, remain, _ := body.PartialContent(schema); remain != nil {
				body = remain
			}
		}
	}
	// do not handle diag information here, it also throws errors for blocks nearby
	attributes, _ := body.JustAttributes()
	return attributes
}

// bodyToValuesDict folds a block body of either syntax into the values dict.
func bodyToValuesDict(rawBody hcl.Body, blockType string, ctx *hcl.EvalContext) (map[string]any, error) {
	if _, native := rawBody.(*hclsyntax.Body); native {
		return hclBodyToValuesDict(rawBody, ctx)
	}
	return jsonBodyToValuesDict(rawBody, blockType, ctx)
}

// jsonBodyToValuesDict is hclBodyToValuesDict for a body that is not native
// syntax (a JSON-syntax body, or a block merged with an override file in the
// other syntax): the nested blocks known for blockType become lists of maps
// keyed by block type, like in native syntax, and everything else is an
// argument.
func jsonBodyToValuesDict(rawBody hcl.Body, blockType string, ctx *hcl.EvalContext) (map[string]any, error) {
	schema := childBlocksOnlySchema(blockType, rawBody)
	if schema == nil {
		attributes, _ := rawBody.JustAttributes()
		return hclResolvedAttributesToDict(attributes, ctx)
	}
	content, remain, _ := rawBody.PartialContent(schema)
	attributes, _ := remain.JustAttributes()
	dict, err := hclResolvedAttributesToDict(attributes, ctx)
	if err != nil {
		return nil, err
	}
	for _, b := range content.Blocks {
		for _, nb := range normalizeHclBlock(b, ctx) {
			child, err := bodyToValuesDict(nb.block.Body, nb.block.Type, withIterVars(ctx, nb.iterVars))
			if err != nil {
				return nil, err
			}
			existing, _ := dict[nb.block.Type].([]any)
			dict[nb.block.Type] = append(existing, child)
		}
	}
	return dict, nil
}

// hclBodyToValuesDict folds an HCL block body into a single dict in the same
// shape Terraform plan (`change.after`) and state (`values`) expose: scalar
// arguments become direct values, and each nested block is collected into a
// list-of-maps keyed by its block type (recursively). This lets one MQL body
// run against terraform-hcl, terraform-plan, and terraform-state assets
// instead of three separately-written variants.
func hclBodyToValuesDict(rawBody hcl.Body, ctx *hcl.EvalContext) (map[string]any, error) {
	dict := map[string]any{}

	body, ok := rawBody.(*hclsyntax.Body)
	if !ok {
		// .tf.json and other non-native bodies: best effort, attributes only.
		// Nested-block traversal needs a schema we don't have here.
		attributes, _ := rawBody.JustAttributes()
		return hclResolvedAttributesToDict(attributes, ctx)
	}

	attributes := make(map[string]*hcl.Attribute, len(body.Attributes))
	for name, attr := range body.Attributes {
		attributes[name] = attr.AsHCLAttribute()
	}
	resolved, err := hclResolvedAttributesToDict(attributes, ctx)
	if err != nil {
		return nil, err
	}
	maps.Copy(dict, resolved)

	for _, block := range body.Blocks {
		// Expand `dynamic "X"` blocks into the `X` blocks they generate, exactly
		// as listHclBlocks does for blocks(). Terraform plan/state already expose
		// the generated blocks under their real type, so without this the HCL
		// values() folds them under a "dynamic" key (nested under "content") and a
		// policy written as values["X"] silently sees nothing on an HCL asset while
		// matching on the plan/state asset. normalizeHclSyntaxBlock returns the
		// block unchanged when it is not a dynamic block, so static blocks keep
		// their existing shape.
		for _, nb := range normalizeHclSyntaxBlock(block, ctx) {
			child, err := hclBodyToValuesDict(nb.block.Body, withIterVars(ctx, nb.iterVars))
			if err != nil {
				return nil, err
			}
			existing, _ := dict[nb.block.Type].([]any)
			dict[nb.block.Type] = append(existing, child)
		}
	}

	return dict, nil
}

func (t *mqlTerraformBlock) values() (map[string]any, error) {
	if t.block.State != plugin.StateIsSet {
		if t.block.Error != nil {
			return nil, t.block.Error
		}
		return nil, errors.New("cannot get hcl block")
	}
	return bodyToValuesDict(t.block.Data.Body, t.block.Data.Type, t.evalContext())
}

// hclEvalContextOrDefault returns ctx when it carries resolved variable/local
// values, or a functions-only context (no var.*/local.* resolution, as used by
// argumentReferences and by plan/state assets) when ctx is nil.
func hclEvalContextOrDefault(ctx *hcl.EvalContext) *hcl.EvalContext {
	if ctx != nil {
		return ctx
	}
	return &hcl.EvalContext{Functions: hclFunctions()}
}

func hclResolvedAttributesToDict(attributes map[string]*hcl.Attribute, ctx *hcl.EvalContext) (map[string]any, error) {
	ctx = hclEvalContextOrDefault(ctx)
	dict := map[string]any{}
	for k := range attributes {
		dict[k] = getCtyValue(attributes[k].Expr, ctx)
	}
	return dict, nil
}

func hclAttributesToDict(attributes map[string]*hcl.Attribute, ctx *hcl.EvalContext) (map[string]any, error) {
	ctx = hclEvalContextOrDefault(ctx)
	dict := map[string]any{}
	for k := range attributes {
		val, _ := attributes[k].Expr.Value(nil)
		dict[k] = map[string]any{
			"value": getCtyValue(attributes[k].Expr, ctx),
			"type":  typeexpr.TypeString(val.Type()),
		}
	}

	return dict, nil
}

// hclLiteralAttributesToDict is hclAttributesToDict without an evaluation
// context, the way Terraform reads a .tfvars file: no variable is resolved and
// no function is called, and a JSON string is never a template.
func hclLiteralAttributesToDict(attributes map[string]*hcl.Attribute) (map[string]any, error) {
	dict := map[string]any{}
	for k := range attributes {
		val, _ := attributes[k].Expr.Value(nil)
		dict[k] = map[string]any{
			"value": getCtyValue(attributes[k].Expr, nil),
			"type":  typeexpr.TypeString(val.Type()),
		}
	}
	return dict, nil
}

// hclFunctions returns the HCL function table. It delegates to
// connection.HCLEvalFunctions so expression evaluation here stays in lockstep
// with the variable/local resolution done in the connection layer.
func hclFunctions() map[string]function.Function {
	return connection.HCLEvalFunctions()
}

// appendCtyResult flattens nested []any results from getCtyValue into a single
// slice, matching the existing TupleConsExpr/TemplateExpr behavior. nil
// values are dropped.
func appendCtyResult(out *[]any, v any) {
	switch vv := v.(type) {
	case nil:
		// drop
	case []any:
		*out = append(*out, vv...)
	default:
		*out = append(*out, vv)
	}
}

// ctyValueToGo converts a fully-evaluated cty.Value into the plain Go types
// used in the resource dict (string/bool/float64, []any, map[string]any). It
// mirrors the scalar handling in getCtyValue's LiteralValueExpr case and
// recurses into collections. Null/unknown values become nil.
func ctyValueToGo(val cty.Value) any {
	if val.IsNull() || !val.IsKnown() {
		return nil
	}

	ty := val.Type()
	switch {
	case ty == cty.String:
		return val.AsString()
	case ty == cty.Bool:
		return val.True()
	case ty == cty.Number:
		f, _ := val.AsBigFloat().Float64()
		return f
	case ty.IsListType() || ty.IsSetType() || ty.IsTupleType():
		res := []any{}
		for it := val.ElementIterator(); it.Next(); {
			_, ev := it.Element()
			res = append(res, ctyValueToGo(ev))
		}
		return res
	case ty.IsMapType() || ty.IsObjectType():
		res := map[string]any{}
		for it := val.ElementIterator(); it.Next(); {
			ek, ev := it.Element()
			res[ek.AsString()] = ctyValueToGo(ev)
		}
		return res
	default:
		log.Warn().Msgf("unknown cty type %s", ty.GoString())
		return nil
	}
}

func getCtyValue(expr hcl.Expression, ctx *hcl.EvalContext) any {
	switch t := expr.(type) {
	case *hclsyntax.TupleConsExpr:
		results := []any{}
		for _, expr := range t.Exprs {
			res := getCtyValue(expr, ctx)
			switch v := res.(type) {
			case []any:
				results = append(results, v...)
			default:
				results = append(results, v)
			}
		}
		return results
	case *hclsyntax.ScopeTraversalExpr:
		// When the eval context carries resolved var.*/local.* values, resolve
		// the traversal to its effective value. If it can't be resolved (no
		// such variable/local, data/resource references, …), fall back to
		// surfacing the reference as a dotted string below.
		if ctx != nil && len(ctx.Variables) > 0 {
			if val, diags := t.Value(ctx); !diags.HasErrors() {
				return ctyValueToGo(val)
			}
		}
		traversal := t.Variables()
		res := []string{}
		for i := range traversal {
			tr := traversal[i]
			for j := range tr {
				switch v := tr[j].(type) {
				case hcl.TraverseRoot:
					res = append(res, v.Name)
				case hcl.TraverseAttr:
					res = append(res, v.Name)
				}
			}
		}
		// TODO: are we sure we want to do this?
		return strings.Join(res, ".")
	case *hclsyntax.FunctionCallExpr:
		// AsString panics on a null AND on an unknown value, and an unknown one
		// reaches here whenever the function resolves but an argument does not
		// (`jsonencode(<unknown>)` returns cty.UnknownVal with no diagnostic at
		// all). Guard on known/non-null before touching the value.
		if subVal, diags := t.Value(ctx); !diags.HasErrors() && subVal.IsKnown() && !subVal.IsNull() {
			if subVal.Type() == cty.String {
				results := []any{}
				if t.Name == "jsonencode" {
					// Decode into `any` so both a JSON object (`jsonencode({...})`)
					// and a JSON array (`jsonencode([...])`) resolve. Unmarshalling
					// into a map[string]any silently failed for a top-level array,
					// leaving the argument empty so a check iterating the encoded
					// list saw nothing and passed vacuously. appendCtyResult keeps
					// the object case list-wrapped while flattening a decoded list
					// into the result so it stays iterable.
					var res any
					if err := json.Unmarshal([]byte(subVal.AsString()), &res); err == nil {
						appendCtyResult(&results, res)
					}
					return results
				}
				results = append(results, subVal.AsString())
				return results
			}
			return ctyValueToGo(subVal)
		}
		// The function table registers only a small set of pure functions, so
		// `format`, `merge`, `join`, `lookup`, `try`, `coalesce`, ... all fail
		// with "Call to unknown function". Surface what the arguments reference,
		// the way ConditionalExpr does, rather than returning an empty list: a
		// tag-governance check reading arguments["tags"] on a
		// `merge(var.common_tags, {...})` value otherwise saw nothing at all.
		results := []any{}
		for _, arg := range t.Args {
			appendCtyResult(&results, getCtyValue(arg, ctx))
		}
		return results
	case *hclsyntax.ConditionalExpr:
		// When the whole ternary resolves to a concrete value (the condition
		// and chosen branch are statically knowable, e.g. `var.x ? a : b` with
		// var defaults in ctx), return that value. The previous fast path only
		// accepted a string result, so a bool/number ternary — the natural
		// output of `... ? true : false` — fell through to reference-surfacing
		// and returned the branch list `[cond, true, false]` instead of the
		// scalar, defeating a `!= true` scalar-equality check.
		if subVal, diags := t.Value(ctx); !diags.HasErrors() && subVal.IsKnown() && !subVal.IsNull() {
			return ctyValueToGo(subVal)
		}
		// Unbound variables/refs: surface the references in each branch so
		// policies can still inspect what the conditional depends on.
		results := []any{}
		appendCtyResult(&results, getCtyValue(t.Condition, ctx))
		appendCtyResult(&results, getCtyValue(t.TrueResult, ctx))
		appendCtyResult(&results, getCtyValue(t.FalseResult, ctx))
		return results
	case *hclsyntax.ForExpr:
		if val, diags := t.Value(ctx); !diags.HasErrors() && val.IsKnown() && !val.IsNull() {
			return ctyValueToGo(val)
		}
		results := []any{}
		appendCtyResult(&results, getCtyValue(t.CollExpr, ctx))
		if t.KeyExpr != nil {
			appendCtyResult(&results, getCtyValue(t.KeyExpr, ctx))
		}
		appendCtyResult(&results, getCtyValue(t.ValExpr, ctx))
		if t.CondExpr != nil {
			appendCtyResult(&results, getCtyValue(t.CondExpr, ctx))
		}
		return results
	case *hclsyntax.IndexExpr:
		if val, diags := t.Value(ctx); !diags.HasErrors() && val.IsKnown() && !val.IsNull() {
			return ctyValueToGo(val)
		}
		results := []any{}
		appendCtyResult(&results, getCtyValue(t.Collection, ctx))
		appendCtyResult(&results, getCtyValue(t.Key, ctx))
		return results
	case *hclsyntax.BinaryOpExpr:
		// Evaluate the operation so the RESULT is surfaced, not the operands.
		// `8080 + 1` read as [8080, 1] and `8080 > 80` as [8080, 80], which
		// defeats every scalar comparison a policy writes against them.
		// ConditionalExpr and UnaryOpExpr already did this; these arms did not.
		if val, diags := t.Value(ctx); !diags.HasErrors() && val.IsKnown() && !val.IsNull() {
			return ctyValueToGo(val)
		}
		results := []any{}
		appendCtyResult(&results, getCtyValue(t.LHS, ctx))
		appendCtyResult(&results, getCtyValue(t.RHS, ctx))
		return results
	case *hclsyntax.UnaryOpExpr:
		// `-1` and `!true` parse as a unary op wrapping a literal. Evaluate the
		// whole expression so the operator is actually applied — a bare descent
		// into t.Val drops the negation and surfaces the positive magnitude
		// (e.g. the `-1` sentinel becoming `1`). Fall back to the operand's
		// references when it can't be evaluated statically (e.g. `-var.x`).
		if val, diags := t.Value(ctx); !diags.HasErrors() {
			return ctyValueToGo(val)
		}
		return getCtyValue(t.Val, ctx)
	case *hclsyntax.SplatExpr:
		if val, diags := t.Value(ctx); !diags.HasErrors() && val.IsKnown() && !val.IsNull() {
			return ctyValueToGo(val)
		}
		results := []any{}
		appendCtyResult(&results, getCtyValue(t.Source, ctx))
		appendCtyResult(&results, getCtyValue(t.Each, ctx))
		return results
	case *hclsyntax.RelativeTraversalExpr:
		// `(source).a.b` — append attribute names from the traversal to the
		// source. Indexes are dropped, mirroring the existing
		// ScopeTraversalExpr handling. When the source resolves to a single
		// string ref (the common case, e.g. parenthesized scope traversal),
		// produce a dotted ref; otherwise flatten into a list so we don't
		// drop refs from a more complex source like an IndexExpr.
		source := getCtyValue(t.Source, ctx)
		pathParts := []string{}
		for _, step := range t.Traversal {
			if attr, ok := step.(hcl.TraverseAttr); ok {
				pathParts = append(pathParts, attr.Name)
			}
		}
		pathSuffix := strings.Join(pathParts, ".")
		switch s := source.(type) {
		case string:
			if pathSuffix != "" {
				return s + "." + pathSuffix
			}
			return s
		case []any:
			results := append([]any{}, s...)
			if pathSuffix != "" {
				results = append(results, pathSuffix)
			}
			return results
		case nil:
			if pathSuffix != "" {
				return pathSuffix
			}
			return nil
		default:
			return source
		}
	case *hclsyntax.TemplateJoinExpr:
		return getCtyValue(t.Tuple, ctx)
	case *hclsyntax.AnonSymbolExpr:
		// Placeholder for the iteration variable inside splat/for bodies —
		// no static value to surface.
		return nil
	case *hclsyntax.LiteralValueExpr:
		// The `null` keyword parses as a null literal of cty.DynamicPseudoType.
		// Like every other null value it reads as nil, without a warning.
		if t.Val.IsNull() {
			return nil
		}
		switch t.Val.Type() {
		case cty.String:
			return t.Val.AsString()
		case cty.Bool:
			return t.Val.True()
		case cty.Number:
			f, _ := t.Val.AsBigFloat().Float64()
			return f
		default:
			log.Warn().Msgf("unknown literal type %s", t.Val.Type().GoString())
			return nil
		}
	case *hclsyntax.TemplateExpr:
		// walk the parts of the expression to ensure that it has a literal value

		// When the eval context carries resolved var.*/local.* values, a fully
		// interpolated template (e.g. "app-${var.env}-bucket") can collapse to a
		// single string. Attempt that first; otherwise fall back to surfacing the
		// individual parts/references below (the historical behavior when off).
		if ctx != nil && len(ctx.Variables) > 0 {
			if subVal, diags := t.Value(ctx); !diags.HasErrors() && subVal.IsKnown() && !subVal.IsNull() && subVal.Type() == cty.String {
				return subVal.AsString()
			}
		}

		if len(t.Parts) == 1 {
			return getCtyValue(t.Parts[0], ctx)
		}

		results := []any{}
		for _, p := range t.Parts {
			res := getCtyValue(p, ctx)
			switch v := res.(type) {
			case []any:
				results = append(results, v...)
			default:
				results = append(results, v)
			}
		}
		return results
	case *hclsyntax.TemplateWrapExpr:
		results := []any{}
		res := getCtyValue(t.Wrapped, ctx)
		switch v := res.(type) {
		case []any:
			results = append(results, v...)
		default:
			results = append(results, v)
		}
		return results
	case *hclsyntax.ObjectConsExpr:
		result := map[string]any{}
		for _, o := range t.Items {
			key := getCtyValue(o.KeyExpr, ctx)
			value := getCtyValue(o.ValueExpr, ctx)
			keyString := GetKeyString(key)
			result[keyString] = value
		}
		return result
	case *hclsyntax.ObjectConsKeyExpr:
		res := getCtyValue(t.Wrapped, ctx)
		return res
	case *hclsyntax.ParenthesesExpr:
		v := getCtyValue(t.Expression, ctx)
		return v
	default:
		return getNonNativeCtyValue(expr, ctx)
	}
}

// getNonNativeCtyValue resolves an expression that isn't native HCL syntax,
// above all the expressions of JSON-syntax files (.tf.json, .tofu.json). It
// evaluates the expression against ctx, so a "${var.env}" template resolves
// like its native counterpart. When that fails (an unresolved reference, an
// unknown function), it falls back to the value read without a context, where
// JSON strings stay literal: "state/${var.env}.tfstate" is returned as
// written.
func getNonNativeCtyValue(expr hcl.Expression, ctx *hcl.EvalContext) any {
	if ctx != nil {
		if val, diags := expr.Value(ctx); !diags.HasErrors() && val.IsWhollyKnown() {
			return ctyValueToGo(val)
		}
	}
	if val, diags := expr.Value(nil); !diags.HasErrors() && val.IsWhollyKnown() {
		return ctyValueToGo(val)
	}
	log.Debug().Msgf("cannot resolve expression of type %T", expr)
	return nil
}

func GetKeyString(key any) string {
	switch v := key.(type) {
	case []string:
		return strings.Join(v, ",")
	case []any:
		var sb strings.Builder
		for i := range v {
			sb.WriteString(keyScalarToString(v[i]))
		}
		return sb.String()
	default:
		return keyScalarToString(key)
	}
}

// keyScalarToString renders an evaluated object key as the string Terraform
// itself would use for a map key. Object keys resolve to whatever type the key
// expression evaluates to: with variable resolution active a `{ (var.x) = ... }`
// key can be a number/bool/null, and a bareword numeric key like `{ 8080 = ... }`
// always evaluates to a number. A bare `key.(string)` assertion on any of those
// panics, and because query blocks run in goroutines that panic crashes the
// entire scan rather than one query. Stringify each scalar kind explicitly and
// treat null/unknown keys as empty.
func keyScalarToString(key any) string {
	switch k := key.(type) {
	case string:
		return k
	case bool:
		return strconv.FormatBool(k)
	case float64:
		return strconv.FormatFloat(k, 'f', -1, 64)
	case int64:
		return strconv.FormatInt(k, 10)
	case nil:
		return ""
	default:
		return fmt.Sprint(k)
	}
}

func (g *mqlTerraformBlock) blocks() ([]any, error) {
	var hclBlock *hcl.Block
	if g.block.State == plugin.StateIsSet {
		hclBlock = g.block.Data
	} else {
		if g.block.Error != nil {
			return nil, g.block.Error
		}
		return nil, errors.New("cannot get hcl block")
	}

	var hclFile *hcl.File
	if g.cachedFile.State == plugin.StateIsSet {
		hclFile = g.cachedFile.Data
	}

	if hclFile == nil {
		return nil, errors.New("cannot get hcl file")
	}

	return listHclBlocks(g.MqlRuntime, hclBlock.Body, hclFile, hclBlock.Type)
}

// listHclBlocks lists the blocks of a body. parentType is the type of the
// block that owns the body, or "" for the top level of a file; JSON-syntax
// bodies need it to know which properties are nested blocks.
func listHclBlocks(runtime *plugin.Runtime, rawBody any, file *hcl.File, parentType string) ([]any, error) {
	var mqlHclBlocks []any

	switch body := rawBody.(type) {
	case *hclsyntax.Body:
		for i := range body.Blocks {
			for _, hb := range normalizeHclSyntaxBlock(body.Blocks[i], fileEvalContext(runtime, body.Blocks[i].TypeRange.Filename)) {
				mqlBlock, err := newMqlHclBlock(runtime, hb, file)
				if err != nil {
					return nil, err
				}
				mqlHclBlocks = append(mqlHclBlocks, mqlBlock)
			}
		}
	case hcl.Body:
		// JSON-syntax bodies, and blocks merged with an override file in the
		// other syntax. Such a body only splits into blocks against a schema:
		// the one known for its owning block type, plus the nested block types
		// the native parts of a merged block declare. A JSON block type without
		// a known schema (resource, data, ...) has no nested blocks. A native
		// part can hold `dynamic` blocks, which are expanded as above.
		schema := connection.ChildBlockSchema(parentType, body)
		if schema == nil {
			return []any{}, nil
		}
		content, _, _ := body.PartialContent(schema)
		for i := range content.Blocks {
			for _, hb := range normalizeHclBlock(content.Blocks[i], fileEvalContext(runtime, content.Blocks[i].DefRange.Filename)) {
				mqlBlock, err := newMqlHclBlock(runtime, hb, file)
				if err != nil {
					return nil, err
				}
				mqlHclBlocks = append(mqlHclBlocks, mqlBlock)
			}
		}
	default:
		return nil, errors.New("unsupported hcl block type")
	}

	return mqlHclBlocks, nil
}

// expandedBlock is a block ready to surface to MQL, together with any extra
// variables its attribute expressions need in scope. iterVars is empty for an
// ordinary block and carries the `dynamic` iterator binding for a generated one.
type expandedBlock struct {
	block    *hcl.Block
	iterVars map[string]cty.Value
	// idSuffix disambiguates the elements of one expanded dynamic block, which
	// all share a source position and would otherwise share an id.
	idSuffix string
}

// fileEvalContext is the variable-resolution context for the blocks of a file:
// that of the module its directory is, like mqlTerraformBlock.evalContext.
// Block listing needs it before any block resource exists, to evaluate for_each.
func fileEvalContext(runtime *plugin.Runtime, filename string) *hcl.EvalContext {
	conn, ok := runtime.Connection.(*connection.Connection)
	if !ok || conn == nil {
		return nil
	}
	return conn.VariableEvalContextForDir(filepath.Dir(filename))
}

// withIterVars returns ctx extended with a dynamic block's iterator binding,
// leaving ctx itself untouched. It returns ctx unchanged when there is nothing
// to bind.
func withIterVars(ctx *hcl.EvalContext, iterVars map[string]cty.Value) *hcl.EvalContext {
	if len(iterVars) == 0 {
		return ctx
	}
	child := &hcl.EvalContext{Variables: map[string]cty.Value{}}
	if ctx != nil {
		child = ctx.NewChild()
		child.Variables = map[string]cty.Value{}
	}
	for k, v := range iterVars {
		child.Variables[k] = v
	}
	return child
}

// normalizeHclSyntaxBlock expands a `dynamic "X"` block into the `content { ... }`
// sub-blocks it generates, retyped as `X`, so `blocks.where(type == "X")` sees
// them the same as a statically written `X { ... }` block. A dynamic block's
// real fields live one level deeper inside `content`, and the block itself
// parses as type=="dynamic"/nameLabel=="X" — without this normalization every
// block-iterating check is blind to the (extremely common) dynamic form, so a
// violation-detection check passes vacuously and a presence check false-fails.
//
// The content is also emitted once per `for_each` element, with the iterator
// (`X.key` / `X.value`, or the name given by an `iterator` argument) bound to
// that element. Retyping the block alone is not enough: content bodies almost
// always reference the iterator, as in `cidr_blocks = [ingress.value]`, and an
// unresolved reference makes every value-matching predicate miss. A check like
// blocks.where(type == "ingress" && arguments.source == "0.0.0.0/0") then
// selects nothing and its .none()/.all() passes vacuously, so a genuinely open
// rule written in the dynamic form scores compliant.
//
// When for_each cannot be evaluated statically (an unknown var, a data source)
// the block is emitted once with no binding, which is the prior behaviour: the
// structure is still visible even though the values are not. Any non-dynamic
// block is returned unchanged, and a malformed dynamic block with no `content`
// sub-block falls back to itself rather than being dropped.
func normalizeHclSyntaxBlock(block *hclsyntax.Block, ctx *hcl.EvalContext) []expandedBlock {
	return normalizeHclBlock(block.AsHCLBlock(), ctx)
}

// normalizeHclBlock is normalizeHclSyntaxBlock for a block reached through a
// schema. Only a block with a native-syntax body can be a `dynamic` block to
// expand; any other block is returned unchanged.
func normalizeHclBlock(block *hcl.Block, ctx *hcl.EvalContext) []expandedBlock {
	body, native := block.Body.(*hclsyntax.Body)
	if !native || block.Type != "dynamic" || len(block.Labels) != 1 {
		return []expandedBlock{{block: block}}
	}

	var contents []*hcl.Block
	for _, inner := range body.Blocks {
		if inner.Type != "content" {
			continue
		}
		hb := inner.AsHCLBlock()
		hb.Type = block.Labels[0]
		hb.Labels = nil
		contents = append(contents, hb)
	}
	if len(contents) == 0 {
		return []expandedBlock{{block: block}}
	}

	bindings := dynamicIteratorBindings(body, block.Labels[0], ctx)
	if len(bindings) == 0 {
		out := make([]expandedBlock, 0, len(contents))
		for _, c := range contents {
			out = append(out, expandedBlock{block: c})
		}
		return out
	}

	out := make([]expandedBlock, 0, len(contents)*len(bindings))
	for ci, c := range contents {
		for bi, b := range bindings {
			out = append(out, expandedBlock{
				block:    c,
				iterVars: b,
				idSuffix: strconv.Itoa(ci) + "-" + strconv.Itoa(bi),
			})
		}
	}
	return out
}

// dynamicIteratorBindings evaluates a dynamic block's for_each and returns one
// iterator binding per element. It returns nil when for_each is absent or not
// statically resolvable, in which case the caller emits the content once
// unbound.
func dynamicIteratorBindings(body *hclsyntax.Body, label string, ctx *hcl.EvalContext) []map[string]cty.Value {
	forEach, ok := body.Attributes["for_each"]
	if !ok {
		return nil
	}
	val, diags := forEach.Expr.Value(ctx)
	if diags.HasErrors() || val.IsNull() || !val.IsKnown() || !val.CanIterateElements() {
		return nil
	}

	// The iterator defaults to the block's label and can be renamed with
	// `iterator = other`, which parses as a naked keyword rather than a string.
	name := label
	if it, ok := body.Attributes["iterator"]; ok {
		if kw := hcl.ExprAsKeyword(it.Expr); kw != "" {
			name = kw
		}
	}

	var out []map[string]cty.Value
	for it := val.ElementIterator(); it.Next(); {
		k, v := it.Element()
		out = append(out, map[string]cty.Value{
			name: cty.ObjectVal(map[string]cty.Value{"key": k, "value": v}),
		})
	}
	return out
}

func (g *mqlTerraformBlock) related() ([]any, error) {
	// The related-block graph is built once by the terraform singleton's
	// ensureCache; look this block up in it.
	o, err := CreateResource(g.MqlRuntime, "terraform", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}

	terraform := o.(*mqlTerraform)
	if err := terraform.ensureCache(); err != nil {
		return nil, err
	}

	terraform.lock.Lock()
	defer terraform.lock.Unlock()
	related := terraform.relatedBlocks[g.blockKey()]
	res := make([]any, len(related))
	for i := range related {
		res[i] = related[i]
	}
	return res, nil
}

func newFilePosRange(runtime *plugin.Runtime, r hcl.Range) (plugin.Resource, plugin.Resource, error) {
	path := runtime.Connection.(*connection.Connection).RepositoryPath(r.Filename)
	start, err := CreateResource(runtime, "terraform.fileposition", map[string]*llx.RawData{
		"path":   llx.StringData(path),
		"line":   llx.IntData(int64(r.Start.Line)),
		"column": llx.IntData(int64(r.Start.Column)),
		"byte":   llx.IntData(int64(r.Start.Byte)),
	})
	if err != nil {
		return nil, nil, err
	}

	end, err := CreateResource(runtime, "terraform.fileposition", map[string]*llx.RawData{
		"path":   llx.StringData(path),
		"line":   llx.IntData(int64(r.End.Line)),
		"column": llx.IntData(int64(r.End.Column)),
		"byte":   llx.IntData(int64(r.End.Byte)),
	})
	if err != nil {
		return nil, nil, err
	}

	return start, end, nil
}

func (t *mqlTerraformFileposition) id() (string, error) {
	path := t.Path.Data
	line := t.Line.Data
	column := t.Column.Data
	return "file.position/" + path + "/" + strconv.FormatInt(line, 10) + "/" + strconv.FormatInt(column, 10), nil
}

func (t *mqlTerraformFile) id() (string, error) {
	p := t.Path.Data
	return "terraform.file/" + p, nil
}

func (t *mqlTerraformFile) blocks() ([]any, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)
	p := t.Path.Data

	// plan and state assets have no HCL parser; there are no blocks to list.
	parser := conn.Parser()
	if parser == nil {
		return []any{}, nil
	}

	files := conn.ModuleFiles()
	file, ok := files[conn.SourcePath(p)]
	if !ok || file == nil {
		// The requested path isn't a configuration file of this asset (an
		// unknown path, a case mismatch). An empty list would read as a file
		// that declares nothing, which every "no block in this file does X"
		// check passes.
		return nil, llx.NotFound(fmt.Errorf("terraform.file %q is not a configuration file of this asset", p))
	}
	return listHclBlocks(t.MqlRuntime, file.Body, file, "")
}

func (t *mqlTerraformModule) id() (string, error) {
	k := t.Key.Data
	v := t.Version.Data
	return "terraform.module/key/" + k + "/version/" + v, nil
}

// moduleRecordID is the __id of the terraform.module for a modules.json
// record. A monorepo holds one manifest per root module, and two of them may
// both call a module "vpc", so a record outside the scanned directory's own
// manifest is qualified by the root module it belongs to. A record of the
// scanned directory keeps the id id() computes.
func moduleRecordID(record connection.Record) string {
	id := "terraform.module/key/" + record.Key + "/version/" + record.Version
	if record.ManifestDir == "" || record.ManifestDir == "." {
		return id
	}
	return "terraform.module/root/" + record.ManifestDir + "/key/" + record.Key + "/version/" + record.Version
}

// moduleCallDir returns the directory that holds the `module` block calling
// the module record describes, and the name of that block. Keys of nested
// module calls are dotted ("network.subnets"): the block is `module
// "subnets"` in the directory of the module "network" of the same root
// module.
func moduleCallDir(conn *connection.Connection, records []connection.Record, record connection.Record) (string, string, bool) {
	root := filepath.Join(conn.RootDir(), filepath.FromSlash(record.ManifestDir))
	parentKey, name := "", record.Key
	if i := strings.LastIndex(record.Key, "."); i >= 0 {
		parentKey, name = record.Key[:i], record.Key[i+1:]
	}
	if parentKey == "" {
		return filepath.Clean(root), name, true
	}
	for _, parent := range records {
		if parent.ManifestDir != record.ManifestDir || parent.Key != parentKey {
			continue
		}
		dir := filepath.FromSlash(parent.Dir)
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(root, dir)
		}
		return filepath.Clean(dir), name, true
	}
	return "", "", false
}

func (t *mqlTerraformModule) block() (*mqlTerraformBlock, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)

	// plan and state assets have no HCL parser; there is no backing block.
	parser := conn.Parser()
	if parser == nil {
		t.Block.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}

	// Find the manifest record this module was created from, which says which
	// root module it belongs to.
	var records []connection.Record
	if manifest := conn.ModulesManifest(); manifest != nil {
		records = manifest.Records
	}
	record := connection.Record{Key: t.Key.Data, Version: t.Version.Data, ManifestDir: "."}
	for i := range records {
		if moduleRecordID(records[i]) == t.__id {
			record = records[i]
			break
		}
	}

	dir, name, ok := moduleCallDir(conn, records, record)
	if !ok {
		t.Block.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}

	o, err := CreateResource(t.MqlRuntime, "terraform", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	tf := o.(*mqlTerraform)
	if err := tf.ensureCache(); err != nil {
		return nil, err
	}
	tf.lock.Lock()
	blocks := tf.allBlocks
	tf.lock.Unlock()

	// The block list is sorted by file, so the first match is the same block
	// on every scan.
	for i := range blocks {
		b := blocks[i].(*mqlTerraformBlock)
		if b.Type.Data != "module" || b.blockDir() != dir {
			continue
		}
		if labels := b.blockLabels(); len(labels) > 0 && labels[0] == name {
			return b, nil
		}
	}

	t.Block.State = plugin.StateIsNull | plugin.StateIsSet
	return nil, nil
}

func initTerraformSettings(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	o, err := CreateResource(runtime, "terraform", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}

	terraform := o.(*mqlTerraform)
	if err := terraform.ensureCache(); err != nil {
		return nil, nil, err
	}

	terraform.lock.Lock()
	blocks := make([]*mqlTerraformBlock, len(terraform.terraformBlocks))
	copy(blocks, terraform.terraformBlocks)
	terraform.lock.Unlock()
	if len(blocks) == 0 {
		// no terraform settings block found, this is ok for terraform and not an error
		// TODO: return modified arguments to load from recording
		return nil, &mqlTerraformSettings{
			Block:             plugin.TValue[*mqlTerraformBlock]{State: plugin.StateIsSet | plugin.StateIsNull},
			RequiredProviders: plugin.TValue[[]any]{State: plugin.StateIsSet, Data: []any{}},
			Backend:           plugin.TValue[any]{State: plugin.StateIsSet, Data: map[string]any{}},
		}, nil
	}

	// A module can split its settings over several `terraform {}` blocks, and
	// the walk also finds those of child modules and other stacks. The settings
	// block and the backend both come from the root module: the scanned
	// directory, or the first directory by path that has a terraform block when
	// the scanned directory has none. Terraform ignores the backend of a child
	// module. The blocks are sorted by file, so the choice is the same on every
	// scan. The required providers of every block are listed.
	settingsDir := blocks[0].blockDir()
	if conn, ok := runtime.Connection.(*connection.Connection); ok && conn != nil {
		rootDir := filepath.Clean(conn.RootDir())
		for _, b := range blocks {
			if b.blockDir() == rootDir {
				settingsDir = rootDir
				break
			}
		}
	}
	if err := fillSettingsArgs(runtime, blocks, settingsDir, args); err != nil {
		return nil, nil, err
	}
	return args, nil, nil
}

// fillSettingsArgs sets the block, backend and requiredProviders arguments of
// a terraform.settings from the given `terraform {}` blocks. The settings
// block and the backend come from the blocks in settingsDir; the required
// providers of every block are listed. block is left out when settingsDir has
// no terraform block.
func fillSettingsArgs(runtime *plugin.Runtime, blocks []*mqlTerraformBlock, settingsDir string, args map[string]*llx.RawData) error {
	for _, b := range blocks {
		if b.blockDir() == settingsDir {
			args["block"] = llx.ResourceData(b, "terraform.block")
			break
		}
	}
	backendSet := false
	requiredProviders := []any{}
	// The same requirement declared in several files (the root and a local
	// module both pinning hashicorp/aws "~> 5.0") would show up as identical
	// entries that nothing tells apart, so list each requirement once.
	seenProviders := map[string]struct{}{}
	args["backend"] = llx.DictData(map[string]any{})

	for _, settingsBlock := range blocks {
		if settingsBlock.block.State == plugin.StateIsSet {
			hb := settingsBlock.block.Data
			// Each required_providers block of a terraform block counts, not
			// just the first.
			for _, requireProviderBlock := range getBlocksByName(hb, "required_providers") {
				attributes, _ := requireProviderBlock.Body.JustAttributes()
				dict, err := hclResolvedAttributesToDict(attributes, settingsBlock.settingsEvalContext(requireProviderBlock))
				if err != nil {
					return err
				}
				for name, val := range dict {
					source := ""
					version := ""
					if m, ok := val.(map[string]any); ok {
						if s, ok := m["source"].(string); ok {
							source = s
						}
						if v, ok := m["version"].(string); ok {
							version = v
						}
					} else if v, ok := val.(string); ok {
						// Shorthand syntax: aws = "~> 3.74"
						version = v
					}
					seenKey := name + "\x00" + source + "\x00" + version
					if _, ok := seenProviders[seenKey]; ok {
						continue
					}
					seenProviders[seenKey] = struct{}{}
					// Qualify the cache key by the file that declares the
					// constraint. This init deliberately collects the
					// required_providers of EVERY `terraform {}` block in the
					// tree, so keying on the provider name alone made a root
					// `aws = "~> 3.0"` and a modules/vpc `aws = "~> 5.0"` hash
					// to one entry — the list then held the first one twice and
					// the module's constraint was invisible to a pin check.
					r, err := CreateResource(runtime, "terraform.settings.requiredProvider",
						map[string]*llx.RawData{
							"__id":    llx.StringData("terraform.settings.requiredProvider/" + hb.DefRange.Filename + "/" + name),
							"name":    llx.StringData(name),
							"source":  llx.StringData(source),
							"version": llx.StringData(version),
						},
					)
					if err != nil {
						return err
					}
					requiredProviders = append(requiredProviders, r)
				}
			}

			backendBlock := getBlockByName(hb, "backend")
			if backendBlock != nil && !backendSet && settingsBlock.blockDir() == settingsDir {
				backendSet = true
				attributes, _ := backendBlock.Body.JustAttributes()
				dict, err := hclResolvedAttributesToDict(attributes, settingsBlock.settingsEvalContext(backendBlock))
				if err != nil {
					return err
				}
				if len(backendBlock.Labels) != 0 {
					dict["type"] = backendBlock.Labels[0]
				}
				args["backend"] = llx.DictData(dict)
			}
		}
	}

	args["requiredProviders"] = llx.ArrayData(requiredProviders, types.Resource("terraform.settings.requiredProvider"))
	return nil
}

func (r *mqlTerraformSettingsRequiredProvider) id() (string, error) {
	return "terraform.settings.requiredProvider/" + r.Name.Data, nil
}

func getBlockByName(hb *hcl.Block, name string) *hcl.Block {
	if blocks := getBlocksByName(hb, name); len(blocks) > 0 {
		return blocks[0]
	}
	return nil
}

// getBlocksByName returns every nested block of hb with the given type, in
// declaration order.
func getBlocksByName(hb *hcl.Block, name string) []*hcl.Block {
	var res []*hcl.Block
	rawBody := hb.Body
	switch body := rawBody.(type) {
	case *hclsyntax.Body:
		for i := range body.Blocks {
			b := body.Blocks[i].AsHCLBlock()
			if b.Type == name {
				res = append(res, b)
			}
		}
	case hcl.Body:
		// Native-syntax .tf files (where `dynamic "x" {}` blocks are written)
		// always parse to *hclsyntax.Body above, so normalizeHclSyntaxBlock only
		// needs to run there. This branch handles JSON-syntax HCL and plan/state
		// bodies, which do not carry native `dynamic` blocks (JSON encodes them
		// differently and PartialContent's typed schema would not surface them),
		// so no normalization is applied here. The body must be split with
		// the schema of hb's own type: the top-level file schema has no
		// required_providers or backend block, so it found neither in a JSON
		// `terraform {}` block.
		schema := connection.ChildBlockSchema(hb.Type, body)
		if schema == nil {
			return nil
		}
		content, _, _ := body.PartialContent(schema)
		for i := range content.Blocks {
			b := content.Blocks[i]
			if b.Type == name {
				res = append(res, b)
			}
		}
	}
	return res
}

// initTerraformBlock provides initialization for terraform.block resource
// to safely handle direct queries without crashing when a block is queried
// without required parameters.
func initTerraformBlock(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// Return a direct error instead of a resource with an error
	return args, nil, errors.New("terraform.block cannot be queried directly. Use terraform.blocks(), terraform.resources(), terraform.file(path).blocks(), or other collection methods instead.")
}
