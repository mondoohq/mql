// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/rs/zerolog/log"
	"github.com/zclconf/go-cty/cty"
)

// Override files
//
// Terraform and OpenTofu read override files (override.tf, *_override.tf and
// their .tf.json forms; OpenTofu also the .tofu and .tofu.json forms) after
// every other file of a module directory, in lexical order of their names. Each
// top-level block of an override file is merged into the block of the same
// type and labels from the normal files. Reading both files side by side
// reports two blocks for one object, and the value from the normal file is one
// the tool never applies.
//
// mergeOverrideFiles builds the merged view of a module. The rules follow
// https://developer.hashicorp.com/terraform/language/files/override, which
// OpenTofu documents identically:
//
//   - An argument in the override replaces the argument of the same name.
//   - A nested block type present in the override replaces every block of
//     that type in the original. A `dynamic "X"` block counts as type X in
//     both directions.
//   - In resource and data blocks, `lifecycle` is merged argument by argument.
//     `provisioner` and `connection` follow the general rule.
//   - Locals are overridden one name at a time, whichever locals block holds
//     the original.
//   - Every override terraform block merges into the first terraform block of
//     the module. Each required_providers entry is replaced whole, and a
//     backend or cloud block replaces both the original backend and cloud.
//   - Provider blocks match by name and alias.
//
// A merged block keeps the file and position of the original block, the one
// the object is declared in. Arguments taken from the override keep their own
// positions.
//
// Terraform rejects an override block with no original to merge into ("Missing
// resource to override"). mql keeps such a block, in the override file, so the
// configuration still shows everything it declares, and logs a warning. The
// same goes for block types that cannot be overridden (moved, import, removed).
//
// What is not modeled: Terraform's validation of the merged result (a
// depends_on in an override block, a variable default that does not convert to
// an overridden type). Those are errors in Terraform, not alternative values.

// isOverrideFile reports whether path names an override file. Only files
// that classifyConfigFile accepts as configuration files can be one, so the
// .tofu forms count only where the dialect resolution kept them.
func isOverrideFile(path string) bool {
	f, ok := classifyConfigFile(path)
	if !ok || (f.class != classConfig && f.class != classConfigJSON) {
		return false
	}
	return f.stem == "override" || strings.HasSuffix(f.stem, "_override")
}

// moduleEntry is one top-level block of the merged view. native is set while
// the block and everything merged into it is native syntax; block is always
// set.
type moduleEntry struct {
	native *hclsyntax.Block
	block  *hcl.Block
}

func (e *moduleEntry) setNative(b *hclsyntax.Block) {
	e.native = b
	e.block = b.AsHCLBlock()
}

func (e *moduleEntry) setMerged(body hcl.Body) {
	b := *e.block
	b.Body = body
	e.native = nil
	e.block = &b
}

type moduleFile struct {
	file    *hcl.File
	entries []*moduleEntry
	changed bool
}

func newModuleFile(f *hcl.File) *moduleFile {
	mf := &moduleFile{file: f}
	if body, ok := f.Body.(*hclsyntax.Body); ok {
		for _, b := range body.Blocks {
			e := &moduleEntry{}
			e.setNative(b)
			mf.entries = append(mf.entries, e)
		}
		return mf
	}
	content, _, _ := f.Body.PartialContent(TerraformSchema_1)
	if content != nil {
		for _, b := range content.Blocks {
			mf.entries = append(mf.entries, &moduleEntry{block: b})
		}
	}
	return mf
}

// build returns the file with its merged blocks. A native file whose blocks
// all stayed native keeps a native body, which every consumer handles best.
func (mf *moduleFile) build() *hcl.File {
	if !mf.changed {
		return mf.file
	}
	if body, ok := mf.file.Body.(*hclsyntax.Body); ok {
		natives := make(hclsyntax.Blocks, 0, len(mf.entries))
		for _, e := range mf.entries {
			if e.native == nil {
				natives = nil
				break
			}
			natives = append(natives, e.native)
		}
		if natives != nil || len(mf.entries) == 0 {
			nb := *body
			nb.Blocks = natives
			return &hcl.File{Body: &nb, Bytes: mf.file.Bytes, Nav: mf.file.Nav}
		}
	}
	blocks := make(hcl.Blocks, 0, len(mf.entries))
	for _, e := range mf.entries {
		blocks = append(blocks, e.block)
	}
	return &hcl.File{
		Body:  &staticBody{blocks: blocks, rng: mf.file.Body.MissingItemRange()},
		Bytes: mf.file.Bytes,
		Nav:   mf.file.Nav,
	}
}

// mergeOverrideFiles returns the files of a configuration with every override
// file merged into the normal files of its directory. The result has the same
// keys as files: a normal file holds its merged blocks, an override file only
// the blocks that had nothing to merge into. Without override files, files is
// returned as is.
func mergeOverrideFiles(files map[string]*hcl.File) map[string]*hcl.File {
	type dirFiles struct{ normal, override []string }
	dirs := map[string]*dirFiles{}
	hasOverride := false
	for path, f := range files {
		if f == nil {
			continue
		}
		dir := filepath.Dir(path)
		d := dirs[dir]
		if d == nil {
			d = &dirFiles{}
			dirs[dir] = d
		}
		if isOverrideFile(path) {
			d.override = append(d.override, path)
			hasOverride = true
		} else {
			d.normal = append(d.normal, path)
		}
	}
	if !hasOverride {
		return files
	}

	out := maps.Clone(files)
	for _, d := range dirs {
		if len(d.override) == 0 {
			continue
		}
		sort.Strings(d.normal)
		sort.Slice(d.override, func(i, j int) bool {
			bi, bj := filepath.Base(d.override[i]), filepath.Base(d.override[j])
			if bi != bj {
				return bi < bj
			}
			return d.override[i] < d.override[j]
		})

		m := newModuleMerge()
		var normal []*moduleFile
		for _, path := range d.normal {
			mf := newModuleFile(files[path])
			m.index(mf)
			normal = append(normal, mf)
		}
		for _, path := range d.override {
			of := newModuleFile(files[path])
			m.apply(path, of)
			out[path] = of.build()
		}
		for i, mf := range normal {
			out[d.normal[i]] = mf.build()
		}
	}
	return out
}

type entryRef struct {
	file  *moduleFile
	entry *moduleEntry
}

// moduleMerge holds the blocks of one module's normal files that override
// blocks can merge into.
type moduleMerge struct {
	blocks    map[string]entryRef
	locals    map[string]entryRef
	terraform *entryRef
}

func newModuleMerge() *moduleMerge {
	return &moduleMerge{blocks: map[string]entryRef{}, locals: map[string]entryRef{}}
}

// overridableTypes are the top-level block types matched by type and labels.
var overridableTypes = map[string]bool{
	"resource": true,
	"data":     true,
	"variable": true,
	"output":   true,
	"module":   true,
	"provider": true,
	"check":    true,
}

// blockKey identifies the object a top-level block declares. Provider blocks
// are told apart by their alias, since `provider "aws"` and `provider "aws" {
// alias = "east" }` are two configurations.
func blockKey(b *hcl.Block) string {
	key := b.Type + "\x00" + strings.Join(b.Labels, "\x00")
	if b.Type == "provider" {
		key += "\x00" + providerAlias(b)
	}
	return key
}

func providerAlias(b *hcl.Block) string {
	attrs, _ := b.Body.JustAttributes()
	attr, ok := attrs["alias"]
	if !ok {
		return ""
	}
	v, diags := attr.Expr.Value(nil)
	if diags.HasErrors() || !v.IsKnown() || v.IsNull() || v.Type() != cty.String {
		return ""
	}
	return v.AsString()
}

func (m *moduleMerge) index(mf *moduleFile) {
	for _, e := range mf.entries {
		switch {
		case e.block.Type == "locals":
			attrs, _ := e.block.Body.JustAttributes()
			for name := range attrs {
				if _, dup := m.locals[name]; !dup {
					m.locals[name] = entryRef{mf, e}
				}
			}
		case e.block.Type == "terraform":
			if m.terraform == nil {
				m.terraform = &entryRef{mf, e}
			}
		case overridableTypes[e.block.Type]:
			key := blockKey(e.block)
			if _, dup := m.blocks[key]; !dup {
				m.blocks[key] = entryRef{mf, e}
			}
		}
	}
}

// apply merges the blocks of override file of into the indexed blocks. What
// had nothing to merge into stays in of.
func (m *moduleMerge) apply(path string, of *moduleFile) {
	var kept []*moduleEntry
	changed := false
	for _, oe := range of.entries {
		typ := oe.block.Type
		switch {
		case typ == "locals":
			rest := m.applyLocals(path, oe)
			if rest != oe {
				changed = true
			}
			if rest != nil {
				kept = append(kept, rest)
			}
		case typ == "terraform" && m.terraform != nil:
			mergeEntry(m.terraform.entry, oe, typ)
			m.terraform.file.changed = true
			changed = true
		case typ == "terraform":
			// Terraform applies the settings of an override terraform block even
			// when no normal file has one, so the block itself is the setting.
			kept = append(kept, oe)
		case overridableTypes[typ]:
			if ref, ok := m.blocks[blockKey(oe.block)]; ok {
				mergeEntry(ref.entry, oe, typ)
				ref.file.changed = true
				changed = true
				continue
			}
			log.Warn().Str("path", path).Str("block", typ+" "+strings.Join(oe.block.Labels, ".")).
				Msg("override block has no original block to merge into; Terraform and OpenTofu reject this configuration")
			kept = append(kept, oe)
		default:
			log.Debug().Str("path", path).Str("block", typ).Msg("block type cannot be overridden; keeping it as declared")
			kept = append(kept, oe)
		}
	}
	if changed {
		of.entries = kept
		of.changed = true
	}
}

// applyLocals overrides locals one name at a time. It returns the locals the
// normal files do not define, as a block of their own, or nil.
func (m *moduleMerge) applyLocals(path string, oe *moduleEntry) *moduleEntry {
	attrs, _ := oe.block.Body.JustAttributes()
	names := slices.Sorted(maps.Keys(attrs))

	var missing []string
	for _, name := range names {
		ref, ok := m.locals[name]
		if !ok {
			missing = append(missing, name)
			continue
		}
		target := ref.entry
		if target.native != nil && oe.native != nil {
			nb := cloneNativeBlock(target.native)
			nb.Body.Attributes[name] = oe.native.Body.Attributes[name]
			target.setNative(nb)
		} else {
			target.setMerged(&mergedBody{
				base: target.block.Body,
				over: &staticBody{attrs: hcl.Attributes{name: attrs[name]}, rng: oe.block.Body.MissingItemRange()},
			})
		}
		ref.file.changed = true
	}

	if len(missing) == 0 {
		return nil
	}
	log.Warn().Str("path", path).Strs("locals", missing).
		Msg("override file sets locals no normal file defines; Terraform and OpenTofu reject this configuration")
	if len(missing) == len(names) {
		return oe
	}
	rest := &moduleEntry{}
	if oe.native != nil {
		nb := cloneNativeBlock(oe.native)
		for name := range nb.Body.Attributes {
			if !slices.Contains(missing, name) {
				delete(nb.Body.Attributes, name)
			}
		}
		rest.setNative(nb)
		return rest
	}
	sub := hcl.Attributes{}
	for _, name := range missing {
		sub[name] = attrs[name]
	}
	rest.block = oe.block
	rest.setMerged(&staticBody{attrs: sub, rng: oe.block.Body.MissingItemRange()})
	return rest
}

// mergeEntry merges override block over into base. Two native blocks merge
// into a native block; anything involving JSON syntax merges through
// mergedBody.
func mergeEntry(base, over *moduleEntry, topType string) {
	if base.native != nil && over.native != nil {
		base.setNative(mergeNativeBlock(base.native, over.native, topType))
		return
	}
	base.setMerged(&mergedBody{base: base.block.Body, over: over.block.Body, topType: topType})
}

func cloneNativeBlock(b *hclsyntax.Block) *hclsyntax.Block {
	nb := *b
	body := *b.Body
	body.Attributes = maps.Clone(b.Body.Attributes)
	if body.Attributes == nil {
		body.Attributes = hclsyntax.Attributes{}
	}
	body.Blocks = slices.Clone(b.Body.Blocks)
	nb.Body = &body
	return &nb
}

func mergeNativeBlock(base, over *hclsyntax.Block, topType string) *hclsyntax.Block {
	out := cloneNativeBlock(base)
	maps.Copy(out.Body.Attributes, over.Body.Attributes)
	out.Body.Blocks = mergeNestedBlocks(out.Body.Blocks, over.Body.Blocks, topType,
		func(b *hclsyntax.Block) (string, []string) { return b.Type, b.Labels },
		func(b, o *hclsyntax.Block) *hclsyntax.Block { return mergeNativeBlock(b, o, "") })
	return out
}

// nestedKey is the block type a nested block produces: `dynamic "X"` produces
// X blocks, so it replaces and is replaced by static X blocks.
func nestedKey(typ string, labels []string) string {
	if typ == "dynamic" && len(labels) == 1 {
		return labels[0]
	}
	return typ
}

// mergeNestedBlocks applies the nested-block rules to the nested blocks of
// one top-level block. Block types the override declares replace those of
// the original, except for the types merged argument by argument (lifecycle
// in resources and data sources, required_providers in terraform blocks).
func mergeNestedBlocks[B any](base, over []B, topType string,
	header func(B) (string, []string), merge func(base, over B) B,
) []B {
	if len(over) == 0 {
		return base
	}
	mergeByArgument := map[string]bool{}
	switch topType {
	case "resource", "data":
		mergeByArgument["lifecycle"] = true
	case "terraform":
		mergeByArgument["required_providers"] = true
	}

	replaced := map[string]bool{}
	for _, o := range over {
		k := nestedKey(header(o))
		if !mergeByArgument[k] {
			replaced[k] = true
		}
		if topType == "terraform" && (k == "backend" || k == "cloud") {
			replaced["backend"] = true
			replaced["cloud"] = true
		}
	}

	out := make([]B, 0, len(base)+len(over))
	for _, b := range base {
		if !replaced[nestedKey(header(b))] {
			out = append(out, b)
		}
	}
	for _, o := range over {
		typ, labels := header(o)
		if mergeByArgument[typ] {
			if i := slices.IndexFunc(out, func(b B) bool {
				bt, bl := header(b)
				return bt == typ && slices.Equal(bl, labels)
			}); i >= 0 {
				out[i] = merge(out[i], o)
				continue
			}
		}
		out = append(out, o)
	}
	return out
}

// mergedBody is a block body with an override applied, for blocks where at
// least one side is JSON syntax and the result cannot be a native body.
type mergedBody struct {
	base, over hcl.Body
	topType    string
}

var _ hcl.Body = (*mergedBody)(nil)

func (m *mergedBody) merge(bc, oc *hcl.BodyContent) *hcl.BodyContent {
	content := &hcl.BodyContent{
		Attributes:       hcl.Attributes{},
		MissingItemRange: bc.MissingItemRange,
	}
	maps.Copy(content.Attributes, bc.Attributes)
	maps.Copy(content.Attributes, oc.Attributes)
	content.Blocks = mergeNestedBlocks(bc.Blocks, oc.Blocks, m.topType,
		func(b *hcl.Block) (string, []string) { return b.Type, b.Labels },
		func(b, o *hcl.Block) *hcl.Block {
			nb := *b
			nb.Body = &mergedBody{base: b.Body, over: o.Body}
			return &nb
		})
	return content
}

func (m *mergedBody) Content(schema *hcl.BodySchema) (*hcl.BodyContent, hcl.Diagnostics) {
	bc, bd := m.base.Content(schema)
	oc, od := m.over.Content(schema)
	return m.merge(bc, oc), append(bd, od...)
}

func (m *mergedBody) PartialContent(schema *hcl.BodySchema) (*hcl.BodyContent, hcl.Body, hcl.Diagnostics) {
	bc, br, bd := m.base.PartialContent(schema)
	oc, or, od := m.over.PartialContent(schema)
	return m.merge(bc, oc), &mergedBody{base: br, over: or, topType: m.topType}, append(bd, od...)
}

func (m *mergedBody) JustAttributes() (hcl.Attributes, hcl.Diagnostics) {
	attrs := hcl.Attributes{}
	ba, bDiags := m.base.JustAttributes()
	oa, oDiags := m.over.JustAttributes()
	maps.Copy(attrs, ba)
	maps.Copy(attrs, oa)
	return attrs, append(bDiags, oDiags...)
}

func (m *mergedBody) MissingItemRange() hcl.Range {
	return m.base.MissingItemRange()
}

// staticBody is a body made of attributes and blocks already decoded.
type staticBody struct {
	attrs  hcl.Attributes
	blocks hcl.Blocks
	rng    hcl.Range
}

var _ hcl.Body = (*staticBody)(nil)

func (s *staticBody) Content(schema *hcl.BodySchema) (*hcl.BodyContent, hcl.Diagnostics) {
	content, _, diags := s.PartialContent(schema)
	return content, diags
}

func (s *staticBody) PartialContent(schema *hcl.BodySchema) (*hcl.BodyContent, hcl.Body, hcl.Diagnostics) {
	content := &hcl.BodyContent{Attributes: hcl.Attributes{}, MissingItemRange: s.rng}
	rest := &staticBody{attrs: hcl.Attributes{}, rng: s.rng}
	wantAttr := map[string]bool{}
	for _, a := range schema.Attributes {
		wantAttr[a.Name] = true
	}
	for name, a := range s.attrs {
		if wantAttr[name] {
			content.Attributes[name] = a
		} else {
			rest.attrs[name] = a
		}
	}
	wantBlock := map[string]bool{}
	for _, b := range schema.Blocks {
		wantBlock[b.Type] = true
	}
	for _, b := range s.blocks {
		if wantBlock[b.Type] {
			content.Blocks = append(content.Blocks, b)
		} else {
			rest.blocks = append(rest.blocks, b)
		}
	}
	return content, rest, nil
}

func (s *staticBody) JustAttributes() (hcl.Attributes, hcl.Diagnostics) {
	return maps.Clone(s.attrs), nil
}

func (s *staticBody) MissingItemRange() hcl.Range {
	return s.rng
}

// ChildBlockSchema returns the schema that splits a body that is not native
// syntax into its nested blocks, or nil when none are known. That is
// JSONChildSchema for the block type, plus every nested block type a native
// part of a merged body declares: a native resource merged with a JSON
// override keeps the nested blocks of the native file, and a JSON property
// named like one of those block types is a nested block that replaces them, as
// it is in Terraform.
func ChildBlockSchema(blockType string, body hcl.Body) *hcl.BodySchema {
	var headers []hcl.BlockHeaderSchema
	seen := map[string]bool{}
	add := func(typ string, labels int) {
		if seen[typ] {
			return
		}
		seen[typ] = true
		h := hcl.BlockHeaderSchema{Type: typ}
		for i := 0; i < labels; i++ {
			h.LabelNames = append(h.LabelNames, "label"+strconv.Itoa(i))
		}
		headers = append(headers, h)
	}
	if s := JSONChildSchema(blockType); s != nil {
		for _, h := range s.Blocks {
			add(h.Type, len(h.LabelNames))
		}
	}
	var collect func(hcl.Body)
	collect = func(b hcl.Body) {
		switch body := b.(type) {
		case *hclsyntax.Body:
			for _, nb := range body.Blocks {
				add(nb.Type, len(nb.Labels))
				if nb.Type == "dynamic" && len(nb.Labels) == 1 {
					add(nb.Labels[0], 0)
				}
			}
		case *mergedBody:
			collect(body.base)
			collect(body.over)
		}
	}
	collect(body)
	if len(headers) == 0 {
		return nil
	}
	return &hcl.BodySchema{Blocks: headers}
}

// BaseBody returns the body of the original block a merged body was built
// from, which holds the block's position in its file. Any other body is
// returned as is.
func BaseBody(body hcl.Body) hcl.Body {
	for {
		m, ok := body.(*mergedBody)
		if !ok {
			return body
		}
		body = m.base
	}
}
