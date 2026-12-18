// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"maps"
	"path/filepath"
	"slices"
	"sort"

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
// .tfvars / .tfvars.json (Terraform precedence). Locals are then evaluated from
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
	dir = filepath.Clean(dir)
	c.varCtxLock.Lock()
	defer c.varCtxLock.Unlock()
	if ctx, ok := c.varCtx[dir]; ok {
		return ctx
	}
	if c.varCtx == nil {
		c.varCtx = map[string]*hcl.EvalContext{}
	}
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
		file := files[path]
		var blocks []*hcl.Block
		switch body := file.Body.(type) {
		case *hclsyntax.Body:
			for _, b := range body.Blocks {
				blocks = append(blocks, b.AsHCLBlock())
			}
		case *staticBody:
			// A file with a block merged from a JSON-syntax override.
			blocks = body.blocks
		default:
			// .tf.json and .tofu.json files declare variables and locals too.
			collectJSONVariablesAndLocals(file.Body, vars, localExprs)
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

	// .tfvars values override variable defaults. Terraform reads them without
	// an evaluation context (LoadValuesFile), so a JSON string such as
	// "${var.x}" is the literal string, not a template.
	for name, attr := range c.tfVarsForDir(dir) {
		if v, diags := attr.Expr.Value(nil); !diags.HasErrors() {
			vars[name] = v
		}
	}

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
