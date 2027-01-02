// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/terraform/connection"
)

type mqlTerraformRootModuleInternal struct {
	root *connection.RootModule

	// buildOnce guards calls and applied, which are built together because a
	// block refers to the module call that brings it in.
	buildOnce sync.Once
	buildErr  error
	calls     []any
	applied   []any
}

type mqlTerraformModuleCallInternal struct {
	call  *connection.ModuleCall
	calls []any
}

// scanRelative returns dir relative to the scanned directory, with forward
// slashes: "." for the scanned directory itself.
func scanRelative(conn *connection.Connection, dir string) string {
	if dir == "" {
		return ""
	}
	rel, err := filepath.Rel(conn.RootDir(), dir)
	if err != nil {
		return filepath.ToSlash(dir)
	}
	return filepath.ToSlash(rel)
}

func (t *mqlTerraform) rootModules() ([]any, error) {
	conn := t.MqlRuntime.Connection.(*connection.Connection)
	roots := conn.RootModules()
	if roots == nil {
		t.RootModules.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res := make([]any, 0, len(roots))
	for _, root := range roots {
		dir := scanRelative(conn, root.Dir)
		r, err := CreateResource(t.MqlRuntime, "terraform.rootModule", map[string]*llx.RawData{
			"__id": llx.StringData(connection.RootModuleResourceID(dir)),
			"dir":  llx.StringData(dir),
		})
		if err != nil {
			return nil, err
		}
		rm := r.(*mqlTerraformRootModule)
		rm.root = root
		res = append(res, rm)
	}
	return res, nil
}

func (r *mqlTerraformRootModule) id() (string, error) {
	return connection.RootModuleResourceID(r.Dir.Data), nil
}

func (r *mqlTerraformRootModule) moduleCalls() ([]any, error) {
	if err := r.build(); err != nil {
		return nil, err
	}
	return r.calls, nil
}

func (r *mqlTerraformRootModule) blocks() ([]any, error) {
	if err := r.build(); err != nil {
		return nil, err
	}
	return r.applied, nil
}

// build creates the module calls and the applied blocks of the root module.
func (r *mqlTerraformRootModule) build() error {
	r.buildOnce.Do(func() {
		r.buildErr = r.buildCallsAndBlocks()
	})
	return r.buildErr
}

func (r *mqlTerraformRootModule) buildCallsAndBlocks() error {
	if r.root == nil {
		r.calls, r.applied = []any{}, []any{}
		return nil
	}
	conn := r.MqlRuntime.Connection.(*connection.Connection)
	callsByAddress := map[string]*mqlTerraformModuleCall{}

	var newCalls func(calls []*connection.ModuleCall) ([]any, error)
	newCalls = func(calls []*connection.ModuleCall) ([]any, error) {
		res := make([]any, 0, len(calls))
		for _, call := range calls {
			address := moduleAddress(call.Path)
			mc, err := CreateResource(r.MqlRuntime, "terraform.moduleCall", map[string]*llx.RawData{
				"__id":       llx.StringData("terraform.moduleCall/" + r.Dir.Data + "/" + address),
				"address":    llx.StringData(address),
				"name":       llx.StringData(call.Name),
				"source":     llx.StringData(call.Source),
				"version":    llx.StringData(call.Version),
				"resolution": llx.StringData(string(call.Resolution)),
				"dir":        llx.StringData(scanRelative(conn, call.Dir)),
				"repeated":   llx.BoolData(call.Repeated),
				"rootModule": llx.ResourceData(r, "terraform.rootModule"),
			})
			if err != nil {
				return nil, err
			}
			m := mc.(*mqlTerraformModuleCall)
			m.call = call
			children, err := newCalls(call.Calls)
			if err != nil {
				return nil, err
			}
			m.calls = children
			callsByAddress[address] = m
			res = append(res, m)
		}
		return res, nil
	}
	calls, err := newCalls(r.root.Calls)
	if err != nil {
		return err
	}

	blocks := make([]any, 0, len(r.root.Blocks))
	for _, applied := range r.root.Blocks {
		block, err := newMqlHclBlock(r.MqlRuntime, expandedBlock{block: applied.Block}, sourceFile(conn, applied.Block.DefRange.Filename))
		if err != nil {
			return err
		}
		args := map[string]*llx.RawData{
			"__id":       llx.StringData("terraform.rootModule.block/" + r.Dir.Data + "/" + applied.Address + "/" + block.MqlID()),
			"address":    llx.StringData(applied.Address),
			"block":      llx.ResourceData(block, "terraform.block"),
			"rootModule": llx.ResourceData(r, "terraform.rootModule"),
		}
		args["moduleCall"] = llx.NilData
		if call, ok := callsByAddress[moduleAddress(applied.ModulePath)]; ok {
			args["moduleCall"] = llx.ResourceData(call, "terraform.moduleCall")
		}
		b, err := CreateResource(r.MqlRuntime, "terraform.rootModule.block", args)
		if err != nil {
			return err
		}
		blocks = append(blocks, b)
	}

	r.calls, r.applied = calls, blocks
	return nil
}

// moduleAddress is the address of a module call: `module.a.module.b`.
func moduleAddress(path []string) string {
	var sb strings.Builder
	for i, name := range path {
		if i > 0 {
			sb.WriteString(".")
		}
		sb.WriteString("module.")
		sb.WriteString(name)
	}
	return sb.String()
}

// settings builds the settings of the root module: the terraform blocks of the
// root module directory, and those of the modules in the scanned directory
// that it calls, which add their provider requirements.
func (r *mqlTerraformRootModule) settings() (*mqlTerraformSettings, error) {
	o, err := CreateResource(r.MqlRuntime, "terraform", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	tf := o.(*mqlTerraform)
	if err := tf.ensureCache(); err != nil {
		return nil, err
	}
	tf.lock.Lock()
	all := slices.Clone(tf.terraformBlocks)
	tf.lock.Unlock()

	rootDir := ""
	dirs := map[string]bool{}
	if r.root != nil {
		rootDir = r.root.Dir
		dirs[rootDir] = true
		for _, dir := range r.root.ModuleDirs() {
			dirs[dir] = true
		}
	}
	var blocks []*mqlTerraformBlock
	for _, b := range all {
		if dirs[b.blockDir()] {
			blocks = append(blocks, b)
		}
	}

	args := map[string]*llx.RawData{
		"__id": llx.StringData("terraform.settings/rootModule/" + r.Dir.Data),
	}
	if err := fillSettingsArgs(r.MqlRuntime, blocks, rootDir, args); err != nil {
		return nil, err
	}
	if _, ok := args["block"]; !ok {
		args["block"] = llx.NilData
	}
	res, err := CreateResource(r.MqlRuntime, "terraform.settings", args)
	if err != nil {
		return nil, err
	}
	return res.(*mqlTerraformSettings), nil
}

func (m *mqlTerraformModuleCall) id() (string, error) {
	return "terraform.moduleCall/" + m.RootModule.Data.Dir.Data + "/" + m.Address.Data, nil
}

func (m *mqlTerraformModuleCall) moduleCalls() ([]any, error) {
	if m.calls == nil {
		return []any{}, nil
	}
	return m.calls, nil
}

func (m *mqlTerraformModuleCall) block() (*mqlTerraformBlock, error) {
	if m.call == nil || m.call.Block == nil {
		m.Block.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	conn := m.MqlRuntime.Connection.(*connection.Connection)
	b, err := newMqlHclBlock(m.MqlRuntime, expandedBlock{block: m.call.Block}, sourceFile(conn, m.call.Block.DefRange.Filename))
	if err != nil {
		return nil, err
	}
	return b.(*mqlTerraformBlock), nil
}

func (m *mqlTerraformModuleCall) module() (*mqlTerraformModule, error) {
	if m.call == nil || m.call.Record == nil {
		m.Module.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newMqlTerraformModule(m.MqlRuntime, *m.call.Record)
}

func (b *mqlTerraformRootModuleBlock) id() (string, error) {
	return "terraform.rootModule.block/" + b.RootModule.Data.Dir.Data + "/" + b.Address.Data + "/" + b.Block.Data.MqlID(), nil
}

// applications returns the entries of every root module's blocks that apply
// this block.
func (t *mqlTerraformBlock) applications() ([]any, error) {
	byBlock, err := blockApplications(t.MqlRuntime)
	if err != nil {
		return nil, err
	}
	res := byBlock[t.__id]
	if res == nil {
		return []any{}, nil
	}
	return res, nil
}

func (t *mqlTerraformBlock) rootModules() ([]any, error) {
	applications, err := t.applications()
	if err != nil {
		return nil, err
	}
	res := []any{}
	seen := map[string]bool{}
	for _, a := range applications {
		root := a.(*mqlTerraformRootModuleBlock).RootModule.Data
		if seen[root.__id] {
			continue
		}
		seen[root.__id] = true
		res = append(res, root)
	}
	return res, nil
}

// blockApplications indexes the blocks of every root module by the id of the
// terraform.block they apply. It is built once per asset.
func blockApplications(runtime *plugin.Runtime) (map[string][]any, error) {
	o, err := CreateResource(runtime, "terraform", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	tf := o.(*mqlTerraform)
	tf.applicationsOnce.Do(func() {
		tf.applicationsByBlock, tf.applicationsErr = indexBlockApplications(tf)
	})
	return tf.applicationsByBlock, tf.applicationsErr
}

func indexBlockApplications(tf *mqlTerraform) (map[string][]any, error) {
	res := map[string][]any{}
	roots := tf.GetRootModules()
	if roots.Error != nil {
		return nil, roots.Error
	}
	for _, r := range roots.Data {
		blocks := r.(*mqlTerraformRootModule).GetBlocks()
		if blocks.Error != nil {
			return nil, blocks.Error
		}
		for _, b := range blocks.Data {
			applied := b.(*mqlTerraformRootModuleBlock)
			id := applied.Block.Data.__id
			res[id] = append(res[id], applied)
		}
	}
	return res, nil
}

// newMqlTerraformModule creates the terraform.module of a modules.json record.
func newMqlTerraformModule(runtime *plugin.Runtime, record connection.Record) (*mqlTerraformModule, error) {
	r, err := CreateResource(runtime, "terraform.module", map[string]*llx.RawData{
		"__id":    llx.StringData(moduleRecordID(record)),
		"key":     llx.StringData(record.Key),
		"source":  llx.StringData(record.SourceAddr),
		"version": llx.StringData(record.Version),
		"dir":     llx.StringData(record.Dir),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlTerraformModule), nil
}

// The states and plans of a root module are on other assets, and the
// relationships that tie them to it are stored there. Only the runtime can
// read those records, so these fields ask it for the states and plans whose
// relationship points at this root module.

func (r *mqlTerraformRootModule) states() ([]any, error) {
	return plugin.RelatedSources(&r.States, connection.StateResourceType)
}

func (r *mqlTerraformRootModule) plans() ([]any, error) {
	return plugin.RelatedSources(&r.Plans, connection.PlanResourceType)
}
