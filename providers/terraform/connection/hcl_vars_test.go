// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"path/filepath"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func tfVarsFromString(t *testing.T, src string) map[string]*hcl.Attribute {
	t.Helper()
	f, diags := hclsyntax.ParseConfig([]byte(src), "test.tfvars", hcl.Pos{Line: 1, Column: 1})
	require.False(t, diags.HasErrors(), "tfvars parse errors: %s", diags.Error())
	attrs, diags := f.Body.JustAttributes()
	require.False(t, diags.HasErrors(), "tfvars attribute errors: %s", diags.Error())
	return attrs
}

func TestVariableEvalContext(t *testing.T) {
	parser := hclparse.NewParser()
	_, diags := parser.ParseHCL([]byte(`
variable "bucket_acl" { default = "public-read" }
variable "env"        { default = "prod" }
variable "no_default" { type = string }

locals {
  acl   = var.env == "prod" ? "private" : "public-read"
  chain = local.acl
}
`), "main.tf")
	require.False(t, diags.HasErrors(), "hcl parse errors: %s", diags.Error())

	// .tfvars overrides the variable default (Terraform precedence).
	c := &Connection{
		parsed: parser,
		tfVars: tfVarsFromString(t, `bucket_acl = "log-delivery-write"`),
	}

	ctx := c.VariableEvalContext()
	require.NotNil(t, ctx)

	vars := ctx.Variables["var"]
	require.False(t, vars.IsNull())
	assert.Equal(t, "log-delivery-write", vars.GetAttr("bucket_acl").AsString(), "tfvars should override the default")
	assert.Equal(t, "prod", vars.GetAttr("env").AsString(), "default should be used when no tfvars value")
	// a variable without a default and without a tfvars value is absent.
	assert.False(t, vars.Type().HasAttribute("no_default"))

	locals := ctx.Variables["local"]
	require.False(t, locals.IsNull())
	assert.Equal(t, "private", locals.GetAttr("acl").AsString(), "local should resolve via var")
	assert.Equal(t, "private", locals.GetAttr("chain").AsString(), "local-referencing-local should resolve via fixpoint")

	// memoized: a second call returns the same context.
	assert.Same(t, ctx, c.VariableEvalContext())
}

// TestVariableEvalContext_NoParser ensures plan/state assets (no HCL parser)
// produce a nil context rather than panicking.
func TestVariableEvalContext_NoParser(t *testing.T) {
	c := &Connection{}
	assert.Nil(t, c.VariableEvalContext())
}

// Variables and locals declared in a JSON-syntax file were skipped, so every
// var.* and local.* reference to them stayed unresolved.
//
// Measured: OpenTofu 1.13.11 resolves local.prefix in this layout to
// "state-dev" (its backend path became "state-dev/dev.tfstate").
func TestVariableEvalContext_JSONFiles(t *testing.T) {
	parser := hclparse.NewParser()
	_, diags := parser.ParseJSON([]byte(`{
  "variable": {
    "env": { "type": "string", "default": "dev" },
    "no_default": { "type": "string" }
  },
  "locals": { "prefix": "state-${var.env}" }
}`), "vars.tf.json")
	require.False(t, diags.HasErrors(), "json parse errors: %s", diags.Error())

	ctx := (&Connection{parsed: parser}).VariableEvalContext()
	require.NotNil(t, ctx)
	vars := ctx.Variables["var"]
	assert.Equal(t, "dev", vars.GetAttr("env").AsString())
	assert.False(t, vars.Type().HasAttribute("no_default"))
	assert.Equal(t, "state-dev", ctx.Variables["local"].GetAttr("prefix").AsString())
}

// Synthetic: a root module and two child module directories that each declare
// `variable "acl"` with another default, one of them with a .tfvars of its
// own; no target showed this. One namespace for the whole tree gave every
// module whichever default the map iteration reached last.
func TestVariableEvalContextForDir_PerModule(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "main.tf"), `variable "acl" { default = "private" }`)
	writeFile(t, filepath.Join(root, "terraform.tfvars"), `acl = "root-tfvars"`)
	writeFile(t, filepath.Join(root, "modules", "a", "main.tf"), "variable \"acl\" { default = \"public-read\" }\nlocals { l = \"a-${var.acl}\" }\n")
	writeFile(t, filepath.Join(root, "modules", "b", "main.tf"), `variable "acl" { default = "authenticated-read" }`)
	writeFile(t, filepath.Join(root, "modules", "b", "terraform.tfvars"), `acl = "b-tfvars"`)

	for i := 0; i < 20; i++ {
		conn, err := NewHclConnection(0, hclAsset(root))
		require.NoError(t, err)
		acl := func(dir string) string {
			ctx := conn.VariableEvalContextForDir(dir)
			require.NotNil(t, ctx)
			return ctx.Variables["var"].GetAttr("acl").AsString()
		}
		require.Equal(t, "root-tfvars", acl(root), "run %d", i)
		require.Equal(t, "public-read", acl(filepath.Join(root, "modules", "a")), "run %d: a root .tfvars does not set a child module's variables", i)
		require.Equal(t, "b-tfvars", acl(filepath.Join(root, "modules", "b")), "run %d", i)
		require.Equal(t, "a-public-read", conn.VariableEvalContextForDir(filepath.Join(root, "modules", "a")).Variables["local"].GetAttr("l").AsString())
		_, hasLocal := conn.VariableEvalContextForDir(root).Variables["local"]
		require.False(t, hasLocal, "locals of a child module are not in the root module's context")
		require.Same(t, conn.VariableEvalContext(), conn.VariableEvalContextForDir(root))
	}
}

// Synthetic: values that look like templates and function calls in .tfvars
// and in a variable default; no target showed this. Terraform reads both
// without an evaluation context: a JSON string is literal, and a native
// function call is an error (the value is left out).
func TestVariableEvalContext_ValuesReadWithoutContext(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "main.tf.json"), `{"variable": {"d": {"default": "${upper(\"x\")}"}, "j": {}, "n": {"default": "keep"}}}`)
	writeFile(t, filepath.Join(root, "terraform.tfvars.json"), `{"j": "${jsonencode(\"x\")}"}`)
	writeFile(t, filepath.Join(root, "x.auto.tfvars"), `n = jsonencode("x")`)

	conn, err := NewHclConnection(0, hclAsset(root))
	require.NoError(t, err)
	vars := conn.VariableEvalContext().Variables["var"]
	assert.Equal(t, `${upper("x")}`, vars.GetAttr("d").AsString())
	assert.Equal(t, `${jsonencode("x")}`, vars.GetAttr("j").AsString())
	assert.Equal(t, "keep", vars.GetAttr("n").AsString(), "a function call in .tfvars is not a value")
}

// The variables of a module that other directories call have the values the
// calls pass, as in terraform plan.
func TestVariableEvalContextForDir_ModuleInputs(t *testing.T) {
	// value resolves var.encrypted in modules/db, or returns "unresolved".
	value := func(t *testing.T, files map[string]string) string {
		t.Helper()
		root := t.TempDir()
		for name, content := range files {
			writeFile(t, filepath.Join(root, filepath.FromSlash(name)), content)
		}
		conn, err := NewHclConnection(0, hclAsset(root))
		require.NoError(t, err)
		ctx := conn.VariableEvalContextForDir(filepath.Join(root, "modules", "db"))
		require.NotNil(t, ctx)
		vars, ok := ctx.Variables["var"]
		if !ok || !vars.Type().HasAttribute("encrypted") {
			return "unresolved"
		}
		return vars.GetAttr("encrypted").GoString()
	}
	const db = "variable \"encrypted\" { default = true }\n"

	tests := map[string]struct {
		files map[string]string
		want  string
	}{
		"the value of the call": {map[string]string{
			"main.tf":            "module \"db\" {\n  source = \"./modules/db\"\n  encrypted = false\n}\n",
			"modules/db/main.tf": db,
		}, "cty.False"},
		"the default if the call does not set it": {map[string]string{
			"main.tf":            "module \"db\" {\n  source = \"./modules/db\"\n}\n",
			"modules/db/main.tf": db,
		}, "cty.True"},
		"a variable without a default": {map[string]string{
			"main.tf":            "module \"db\" {\n  source = \"./modules/db\"\n  encrypted = false\n}\n",
			"modules/db/main.tf": "variable \"encrypted\" {}\n",
		}, "cty.False"},
		"an expression of the caller": {map[string]string{
			"main.tf":            "variable \"enc\" { default = true }\nlocals { e = var.enc }\nmodule \"db\" {\n  source = \"./modules/db\"\n  encrypted = local.e\n}\n",
			"terraform.tfvars":   "enc = false\n",
			"modules/db/main.tf": db,
		}, "cty.False"},
		"through a module in between": {map[string]string{
			"main.tf":             "module \"app\" {\n  source = \"./modules/app\"\n  enc = false\n}\n",
			"modules/app/main.tf": "variable \"enc\" { default = true }\nmodule \"db\" {\n  source = \"../db\"\n  encrypted = var.enc\n}\n",
			"modules/db/main.tf":  db,
		}, "cty.False"},
		"JSON syntax": {map[string]string{
			"main.tf.json":       `{"module": {"db": {"source": "./modules/db", "encrypted": false}}}`,
			"modules/db/main.tf": db,
		}, "cty.False"},
		"calls that agree": {map[string]string{
			"main.tf":            "module \"a\" {\n  source = \"./modules/db\"\n  encrypted = false\n}\nmodule \"b\" {\n  source = \"./modules/db/\"\n  encrypted = false\n}\n",
			"modules/db/main.tf": db,
		}, "cty.False"},
		"calls that differ": {map[string]string{
			"main.tf":            "module \"a\" {\n  source = \"./modules/db\"\n  encrypted = false\n}\nmodule \"b\" {\n  source = \"./modules/db\"\n}\n",
			"modules/db/main.tf": db,
		}, "unresolved"},
		"a value that is not known": {map[string]string{
			"main.tf":            "module \"db\" {\n  source = \"./modules/db\"\n  encrypted = aws_kms_key.k.is_enabled\n}\n",
			"modules/db/main.tf": db,
		}, "unresolved"},
		"the module's own .tfvars differ from the call": {map[string]string{
			"main.tf":                     "module \"db\" {\n  source = \"./modules/db\"\n  encrypted = false\n}\n",
			"modules/db/main.tf":          db,
			"modules/db/terraform.tfvars": "encrypted = true\n",
		}, "unresolved"},
		"a registry module of the same name": {map[string]string{
			"main.tf":            "module \"db\" {\n  source = \"modules/db\"\n  encrypted = false\n}\n",
			"modules/db/main.tf": db,
		}, "cty.True"},
		"modules that call each other": {map[string]string{
			"main.tf":            "locals {}\n",
			"modules/db/main.tf": db + "module \"x\" {\n  source = \"../x\"\n  v = var.encrypted\n}\n",
			"modules/x/main.tf":  "variable \"v\" {}\nmodule \"db\" {\n  source = \"../db\"\n  encrypted = var.v\n}\n",
		}, "unresolved"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tt.want, value(t, tt.files))
		})
	}
}

// Scanning a module repository: the scanned directory is the root module, even
// though the module's own example calls it.
func TestVariableEvalContext_RootCalledByExample(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "main.tf"), `variable "encrypted" { default = true }`)
	writeFile(t, filepath.Join(root, "examples", "basic", "main.tf"), "module \"db\" {\n  source = \"../../\"\n  encrypted = false\n}\n")
	conn, err := NewHclConnection(0, hclAsset(root))
	require.NoError(t, err)
	assert.True(t, conn.VariableEvalContext().Variables["var"].GetAttr("encrypted").True())
}
