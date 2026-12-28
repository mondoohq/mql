// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
	"github.com/zclconf/go-cty/cty/function"
	"github.com/zclconf/go-cty/cty/function/stdlib"
)

// HCLEvalFunctions returns the function table used when evaluating HCL
// expressions. It is the single source of truth shared by both variable/local
// resolution here and expression evaluation in the resource layer, so the two
// can never diverge.
func HCLEvalFunctions() map[string]function.Function {
	return map[string]function.Function{
		"jsondecode": stdlib.JSONDecodeFunc,
		"jsonencode": stdlib.JSONEncodeFunc,
	}
}

// VariableEvalContext returns the evaluation context of the root module: the
// scanned directory, or the directory of the scanned file. See
// VariableEvalContextForDir.
//
// It returns nil for assets without an HCL parser (plan/state).
func (c *Connection) VariableEvalContext() *hcl.EvalContext {
	return c.VariableEvalContextForDir(c.RootDir())
}

// VariableEvalContextForDir lazily builds and caches an hcl.EvalContext that
// resolves var.* and local.* references for the module in directory dir.
//
// Each directory is its own Terraform module, with its own variables and
// locals: a root module and a child module may both declare `variable "acl"`
// with different defaults, and a .tfvars file sets the variables of the
// directory it sits in only. So the context holds the variables, locals and
// .tfvars values of dir alone.
//
// Variable values come from `variable` block defaults, overridden by values in
// .tfvars / .tfvars.json (Terraform precedence), and by the arguments of the
// `module` blocks that call dir (see applyModuleCalls). Locals are then evaluated from
// those, using a bounded multi-pass fixpoint so that locals referencing other
// locals (or variables) resolve regardless of declaration order. References
// that cannot be resolved statically (data sources, resource attributes,
// circular locals, missing values) are simply left out of the context, so the
// caller falls back to surfacing them as reference strings.
//
// It returns nil for assets without an HCL parser (plan/state).
func (c *Connection) VariableEvalContextForDir(dir string) *hcl.EvalContext {
	if c.parsed == nil {
		return nil
	}
	c.varCtxLock.Lock()
	defer c.varCtxLock.Unlock()
	return c.evalContextLocked(filepath.Clean(dir))
}

// evalContextLocked is VariableEvalContextForDir for a caller that holds
// varCtxLock. It returns nil for a directory whose context is being built,
// which happens only if modules call each other in a circle.
func (c *Connection) evalContextLocked(dir string) *hcl.EvalContext {
	if ctx, ok := c.varCtx[dir]; ok {
		return ctx
	}
	if c.varCtx == nil {
		c.varCtx = map[string]*hcl.EvalContext{}
	}
	c.varCtx[dir] = nil
	ctx := c.buildVariableEvalContext(dir)
	c.varCtx[dir] = ctx
	return ctx
}

// tfVarsForDir returns the .tfvars values that apply to the module in dir.
func (c *Connection) tfVarsForDir(dir string) map[string]*hcl.Attribute {
	if c.tfVarsByDir == nil {
		// A connection built without per-directory values (a single file).
		return c.tfVars
	}
	return c.tfVarsByDir[dir]
}

func (c *Connection) buildVariableEvalContext(dir string) *hcl.EvalContext {
	vars := map[string]cty.Value{}
	localExprs := map[string]hcl.Expression{}

	// The merged view, so a variable default or a local set in an override
	// file is the value used, as it is in Terraform. Sorted, so a variable
	// declared twice (which Terraform rejects) resolves the same way on every
	// scan.
	files := c.ModuleFiles()
	paths := make([]string, 0, len(files))
	for path := range files {
		if filepath.Dir(path) == dir {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)

	for _, path := range paths {
		blocks, native := nativeBlocks(files[path].Body)
		if !native {
			// .tf.json and .tofu.json files declare variables and locals too.
			collectJSONVariablesAndLocals(files[path].Body, vars, localExprs)
			continue
		}
		for _, block := range blocks {
			switch block.Type {
			case "variable":
				if len(block.Labels) == 0 {
					continue
				}
				vc, _, _ := block.Body.PartialContent(variableDefaultSchema)
				if vc == nil {
					continue
				}
				if attr, ok := vc.Attributes["default"]; ok {
					// Terraform decodes a default without an evaluation
					// context: it may not reference anything or call a
					// function.
					if v, diags := attr.Expr.Value(nil); !diags.HasErrors() {
						vars[block.Labels[0]] = v
					}
				}
			case "locals":
				attrs, _ := block.Body.JustAttributes()
				for name, attr := range attrs {
					localExprs[name] = attr.Expr
				}
			}
		}
	}

	defaults := maps.Clone(vars)

	// .tfvars values override variable defaults. Terraform reads them without
	// an evaluation context (LoadValuesFile), so a JSON string such as
	// "${var.x}" is the literal string, not a template.
	for name, attr := range c.tfVarsForDir(dir) {
		if v, diags := attr.Expr.Value(nil); !diags.HasErrors() {
			vars[name] = v
		}
	}

	c.applyModuleCalls(dir, vars, defaults)

	ctx := &hcl.EvalContext{
		Functions: HCLEvalFunctions(),
		Variables: map[string]cty.Value{},
	}
	if len(vars) > 0 {
		ctx.Variables["var"] = cty.ObjectVal(vars)
	}

	// Resolve locals with a bounded fixpoint: each pass evaluates the
	// not-yet-resolved locals against the context built so far, adding any that
	// now succeed. We stop early once a pass makes no progress. The pass cap
	// (number of locals) bounds even a fully chained set of locals.
	names := slices.Sorted(maps.Keys(localExprs))
	locals := map[string]cty.Value{}
	for pass := 0; pass < len(localExprs); pass++ {
		progress := false
		for _, name := range names {
			if _, done := locals[name]; done {
				continue
			}
			if v, diags := localExprs[name].Value(ctx); !diags.HasErrors() {
				locals[name] = v
				progress = true
			}
		}
		if len(locals) > 0 {
			ctx.Variables["local"] = cty.ObjectVal(locals)
		}
		if !progress {
			break
		}
	}

	return ctx
}

// nativeBlocks returns the top-level blocks of a file body. It returns false
// for a JSON-syntax body, which can only be read with a schema.
func nativeBlocks(body hcl.Body) ([]*hcl.Block, bool) {
	switch body := body.(type) {
	case *hclsyntax.Body:
		blocks := make([]*hcl.Block, 0, len(body.Blocks))
		for _, b := range body.Blocks {
			blocks = append(blocks, b.AsHCLBlock())
		}
		return blocks, true
	case *staticBody:
		// A file with a block merged from a JSON-syntax override.
		return body.blocks, true
	default:
		return nil, false
	}
}

// moduleCall is a `module` block with a local source.
type moduleCall struct {
	// dir is the directory of the calling module.
	dir  string
	args hcl.Attributes
}

// moduleCallsLocked returns the module calls of the configuration by the
// directory they call. Modules from a registry or a repository are not part
// of the scanned files. The caller holds varCtxLock.
func (c *Connection) moduleCallsLocked() map[string][]moduleCall {
	if c.moduleCalls != nil {
		return c.moduleCalls
	}
	c.moduleCalls = map[string][]moduleCall{}
	files := c.ModuleFiles()
	for _, path := range slices.Sorted(maps.Keys(files)) {
		blocks, native := nativeBlocks(files[path].Body)
		if !native {
			if content, _, _ := files[path].Body.PartialContent(TerraformSchema_1); content != nil {
				blocks = content.Blocks
			}
		}
		for _, block := range blocks {
			if block.Type != "module" {
				continue
			}
			args, _ := block.Body.JustAttributes()
			source, ok := localModuleSource(args["source"])
			if !ok {
				continue
			}
			dir := filepath.Dir(path)
			called := filepath.Join(dir, source)
			c.moduleCalls[called] = append(c.moduleCalls[called], moduleCall{dir: dir, args: args})
		}
	}
	return c.moduleCalls
}

// localModuleSource returns the relative path of a module source. Terraform
// takes only a source that starts with ./ or ../ as a directory.
func localModuleSource(attr *hcl.Attribute) (string, bool) {
	if attr == nil {
		return "", false
	}
	v, diags := attr.Expr.Value(nil)
	if diags.HasErrors() || v.IsNull() || !v.IsKnown() || v.Type() != cty.String {
		return "", false
	}
	source := v.AsString()
	if !strings.HasPrefix(source, "./") && !strings.HasPrefix(source, "../") {
		return "", false
	}
	return filepath.FromSlash(source), true
}

// moduleMetaArguments are the arguments of a `module` block that do not set a
// variable.
var moduleMetaArguments = map[string]bool{
	"source": true, "version": true, "count": true, "for_each": true,
	"providers": true, "depends_on": true,
}

// applyModuleCalls sets the variables of the module in dir to the values its
// calls give them. vars holds the defaults overridden by the module's own
// .tfvars, defaults the defaults alone, which is what a call that leaves a
// variable out gets.
//
// The resources of a module are reported once, no matter how many calls it
// has. So a variable has a value only if it is the same in every call, and is
// left out otherwise, or if a call passes a value that cannot be resolved: any
// single value would be wrong for some of the resources. A module with .tfvars
// of its own is also applied on its own, which counts as one more call.
//
// The scanned directory is the root module, even if an example below it calls
// it.
func (c *Connection) applyModuleCalls(dir string, vars, defaults map[string]cty.Value) {
	calls := c.moduleCallsLocked()[dir]
	if len(calls) == 0 || dir == filepath.Clean(c.RootDir()) {
		return
	}

	names := map[string]struct{}{}
	tfVars := c.tfVarsForDir(dir)
	for name := range tfVars {
		names[name] = struct{}{}
	}
	for _, call := range calls {
		for name := range call.args {
			if !moduleMetaArguments[name] {
				names[name] = struct{}{}
			}
		}
	}

	for name := range names {
		values := make([]cty.Value, 0, len(calls)+1)
		if len(tfVars) > 0 {
			values = append(values, valueOrUnknown(vars, name))
		}
		for _, call := range calls {
			arg, ok := call.args[name]
			if !ok {
				values = append(values, valueOrUnknown(defaults, name))
				continue
			}
			v, diags := arg.Expr.Value(c.evalContextLocked(call.dir))
			if diags.HasErrors() {
				v = cty.DynamicVal
			}
			values = append(values, v)
		}

		first := values[0]
		same := first.IsWhollyKnown() && !slices.ContainsFunc(values[1:], func(v cty.Value) bool {
			return !v.RawEquals(first)
		})
		if same {
			vars[name] = first
		} else {
			delete(vars, name)
		}
	}
}

func valueOrUnknown(values map[string]cty.Value, name string) cty.Value {
	if v, ok := values[name]; ok {
		return v
	}
	return cty.DynamicVal
}

// variableDefaultSchema reads the default of a `variable` block.
var variableDefaultSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{{Name: "default"}},
}

// collectJSONVariablesAndLocals adds the variable defaults and the local
// expressions of a JSON-syntax file body to vars and localExprs, the same way
// the native-syntax walk does.
func collectJSONVariablesAndLocals(body hcl.Body, vars map[string]cty.Value, localExprs map[string]hcl.Expression) {
	content, _, _ := body.PartialContent(TerraformSchema_1)
	if content == nil {
		return
	}
	for _, block := range content.Blocks {
		switch block.Type {
		case "variable":
			if len(block.Labels) == 0 {
				continue
			}
			vc, _, _ := block.Body.PartialContent(variableDefaultSchema)
			if vc == nil {
				continue
			}
			if attr, ok := vc.Attributes["default"]; ok {
				if v, diags := attr.Expr.Value(nil); !diags.HasErrors() {
					vars[block.Labels[0]] = v
				}
			}
		case "locals":
			attrs, _ := block.Body.JustAttributes()
			for name, attr := range attrs {
				localExprs[name] = attr.Expr
			}
		}
	}
}
