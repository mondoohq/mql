// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/zclconf/go-cty/cty"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// parseOverrideFixture parses files (path -> source) the way the HCL
// connection does, by extension.
func parseOverrideFixture(t *testing.T, files map[string]string) map[string]*hcl.File {
	t.Helper()
	p := hclparse.NewParser()
	for path, src := range files {
		var diags hcl.Diagnostics
		if strings.HasSuffix(path, ".json") {
			_, diags = p.ParseJSON([]byte(src), path)
		} else {
			_, diags = p.ParseHCL([]byte(src), path)
		}
		require.False(t, diags.HasErrors(), diags.Error())
	}
	return p.Files()
}

// topBlocks lists the top-level blocks of the merged view, ordered by path.
func topBlocks(t *testing.T, files map[string]*hcl.File) []*hcl.Block {
	t.Helper()
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var out []*hcl.Block
	for _, p := range paths {
		switch body := files[p].Body.(type) {
		case *hclsyntax.Body:
			for _, b := range body.Blocks {
				out = append(out, b.AsHCLBlock())
			}
		default:
			content, _, diags := body.PartialContent(TerraformSchema_1)
			require.False(t, diags.HasErrors(), diags.Error())
			out = append(out, content.Blocks...)
		}
	}
	return out
}

func findBlocks(blocks []*hcl.Block, typ string, labels ...string) []*hcl.Block {
	var out []*hcl.Block
	for _, b := range blocks {
		if b.Type == typ && strings.Join(b.Labels, ".") == strings.Join(labels, ".") {
			out = append(out, b)
		}
	}
	return out
}

func attrValue(t *testing.T, body hcl.Body, name string) cty.Value {
	t.Helper()
	attrs, _ := body.JustAttributes()
	attr, ok := attrs[name]
	if !ok {
		return cty.NilVal
	}
	v, diags := attr.Expr.Value(nil)
	require.False(t, diags.HasErrors(), diags.Error())
	return v
}

// nestedBlocks returns the nested blocks of body with type typ, in order.
func nestedBlocks(t *testing.T, body hcl.Body, typ string, labels ...string) []*hcl.Block {
	t.Helper()
	content, _, _ := body.PartialContent(&hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: typ, LabelNames: labels}}})
	return content.Blocks
}

// singleBlock merges files and returns the one block of the given type and
// labels left in the merged view.
func singleBlock(t *testing.T, files map[string]string, typ string, labels ...string) *hcl.Block {
	t.Helper()
	merged := mergeOverrideFiles(parseOverrideFixture(t, files))
	found := findBlocks(topBlocks(t, merged), typ, labels...)
	require.Len(t, found, 1)
	return found[0]
}

func TestIsOverrideFile(t *testing.T) {
	// Synthetic: file names from the Terraform and OpenTofu override docs.
	cases := map[string]bool{
		"override.tf":              true,
		"override.tf.json":         true,
		"main_override.tf":         true,
		"main_override.tf.json":    true,
		"override.tofu":            true,
		"main_override.tofu":       true,
		"main_override.tofu.json":  true,
		"dir/sub/a_override.tf":    true,
		"main.tf":                  false,
		"overrides.tf":             false,
		"myoverride.tf":            false,
		"main_override.tfvars":     false,
		"override.tfvars.json":     false,
		"main_override.tofuvars":   false,
		"main-override.tf":         false,
		"main_override.tf.backup":  false,
		"main_override_old.tf":     false,
		"override.tf.json.example": false,
	}
	for name, want := range cases {
		assert.Equal(t, want, isOverrideFile(name), name)
	}
}

func TestMergeOverrideFiles_NoOverridesReturnsInput(t *testing.T) {
	// Synthetic: a configuration without override files is returned untouched.
	files := parseOverrideFixture(t, map[string]string{
		"m/main.tf": `resource "terraform_data" "x" { input = "base" }`,
	})
	merged := mergeOverrideFiles(files)
	assert.Same(t, files["m/main.tf"], merged["m/main.tf"])
}

func TestMergeOverrideFiles_Arguments(t *testing.T) {
	// Measured: terraform 1.17.3 and tofu 1.13.11, `plan` on these files,
	// 2026-12-10. Both planned input = "json-override" and kept
	// triggers_replace = ["base-t"].
	t.Run("json override into native block", func(t *testing.T) {
		b := singleBlock(t, map[string]string{
			"m/main.tf": `resource "terraform_data" "x" {
  input            = "base"
  triggers_replace = ["base-t"]
}`,
			"m/main_override.tf.json": `{"resource": {"terraform_data": {"x": {"input": "json-override"}}}}`,
		}, "resource", "terraform_data", "x")
		assert.Equal(t, cty.StringVal("json-override"), attrValue(t, b.Body, "input"))
		assert.Equal(t, cty.TupleVal([]cty.Value{cty.StringVal("base-t")}), attrValue(t, b.Body, "triggers_replace"))
		assert.Equal(t, "m/main.tf", b.DefRange.Filename, "the merged block is reported where the object is declared")
	})

	// Synthetic: native override; the original's other arguments survive and
	// the override argument keeps its own position.
	t.Run("native override", func(t *testing.T) {
		b := singleBlock(t, map[string]string{
			"m/main.tf": `resource "aws_instance" "web" {
  instance_type = "t2.micro"
  ami           = "ami-408c7f28"
}`,
			"m/override.tf": `resource "aws_instance" "web" {
  ami = "foo"
}`,
		}, "resource", "aws_instance", "web")
		assert.Equal(t, cty.StringVal("foo"), attrValue(t, b.Body, "ami"))
		assert.Equal(t, cty.StringVal("t2.micro"), attrValue(t, b.Body, "instance_type"))
		_, native := b.Body.(*hclsyntax.Body)
		assert.True(t, native, "two native blocks merge into a native body")
		attrs, _ := b.Body.JustAttributes()
		assert.Equal(t, "m/override.tf", attrs["ami"].Range.Filename)
		assert.Equal(t, "m/main.tf", b.DefRange.Filename)
	})

	// Synthetic: native override into a JSON-syntax original.
	t.Run("native override into json block", func(t *testing.T) {
		b := singleBlock(t, map[string]string{
			"m/main.tf.json":     `{"resource": {"aws_s3_bucket": {"b": {"bucket": "base", "acl": "private"}}}}`,
			"m/main_override.tf": `resource "aws_s3_bucket" "b" { acl = "public-read" }`,
		}, "resource", "aws_s3_bucket", "b")
		assert.Equal(t, cty.StringVal("public-read"), attrValue(t, b.Body, "acl"))
		assert.Equal(t, cty.StringVal("base"), attrValue(t, b.Body, "bucket"))
	})

	// Synthetic: two override files apply in lexical order of their names, so
	// the later one wins.
	t.Run("later override file wins", func(t *testing.T) {
		b := singleBlock(t, map[string]string{
			"m/main.tf":       `resource "terraform_data" "x" { input = "base" }`,
			"m/b_override.tf": `resource "terraform_data" "x" { input = "b" }`,
			"m/a_override.tf": `resource "terraform_data" "x" { input = "a" }`,
		}, "resource", "terraform_data", "x")
		assert.Equal(t, cty.StringVal("b"), attrValue(t, b.Body, "input"))
	})

	// Synthetic: an override file only merges into its own module directory.
	t.Run("other directory is a different module", func(t *testing.T) {
		merged := mergeOverrideFiles(parseOverrideFixture(t, map[string]string{
			"a/main.tf":     `resource "terraform_data" "x" { input = "a" }`,
			"b/main.tf":     `resource "terraform_data" "x" { input = "b" }`,
			"b/override.tf": `resource "terraform_data" "x" { input = "b-override" }`,
		}))
		found := findBlocks(topBlocks(t, merged), "resource", "terraform_data", "x")
		require.Len(t, found, 2)
		assert.Equal(t, cty.StringVal("a"), attrValue(t, found[0].Body, "input"))
		assert.Equal(t, cty.StringVal("b-override"), attrValue(t, found[1].Body, "input"))
	})

	// Synthetic: variable, output and module blocks follow the general rule.
	t.Run("variable output module", func(t *testing.T) {
		files := map[string]string{
			"m/main.tf": `
variable "v" {
  type    = string
  default = "base"
}
output "o" {
  value     = "base"
  sensitive = true
}
module "m" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "5.0.0"
}`,
			"m/override.tf": `
variable "v" { default = "override" }
output "o" { value = "override" }
module "m" { version = "6.0.0" }`,
		}
		v := singleBlock(t, files, "variable", "v")
		assert.Equal(t, cty.StringVal("override"), attrValue(t, v.Body, "default"))
		o := singleBlock(t, files, "output", "o")
		assert.Equal(t, cty.StringVal("override"), attrValue(t, o.Body, "value"))
		assert.Equal(t, cty.True, attrValue(t, o.Body, "sensitive"))
		m := singleBlock(t, files, "module", "m")
		assert.Equal(t, cty.StringVal("6.0.0"), attrValue(t, m.Body, "version"))
		assert.Equal(t, cty.StringVal("terraform-aws-modules/vpc/aws"), attrValue(t, m.Body, "source"))
	})

	// Synthetic: provider configurations match by name and alias.
	t.Run("provider alias", func(t *testing.T) {
		merged := mergeOverrideFiles(parseOverrideFixture(t, map[string]string{
			"m/main.tf": `
provider "aws" { region = "us-east-1" }
provider "aws" {
  alias  = "west"
  region = "us-west-1"
}`,
			"m/override.tf": `
provider "aws" {
  alias  = "west"
  region = "us-west-2"
}`,
		}))
		found := findBlocks(topBlocks(t, merged), "provider", "aws")
		require.Len(t, found, 2)
		assert.Equal(t, cty.StringVal("us-east-1"), attrValue(t, found[0].Body, "region"))
		assert.Equal(t, cty.StringVal("us-west-2"), attrValue(t, found[1].Body, "region"))
	})
}

func TestMergeOverrideFiles_NestedBlocks(t *testing.T) {
	// Measured: terraform 1.17.3 and tofu 1.13.11, `apply` on these files,
	// 2026-12-10. Each ran only "echo ovr"; both original provisioners were
	// dropped.
	t.Run("provisioners replaced wholesale", func(t *testing.T) {
		b := singleBlock(t, map[string]string{
			"m/main.tf": `resource "terraform_data" "x" {
  input = "base"
  provisioner "local-exec" { command = "echo base" }
  provisioner "local-exec" { command = "echo base2" }
}`,
			"m/main_override.tf": `resource "terraform_data" "x" {
  provisioner "local-exec" { command = "echo ovr" }
}`,
		}, "resource", "terraform_data", "x")
		prov := nestedBlocks(t, b.Body, "provisioner", "type")
		require.Len(t, prov, 1)
		assert.Equal(t, cty.StringVal("echo ovr"), attrValue(t, prov[0].Body, "command"))
		assert.Equal(t, cty.StringVal("base"), attrValue(t, b.Body, "input"))
	})

	// Synthetic: the override's block types replace all blocks of that type;
	// other types are kept.
	t.Run("general rule", func(t *testing.T) {
		b := singleBlock(t, map[string]string{
			"m/main.tf": `resource "aws_security_group" "sg" {
  ingress { from_port = 22 }
  ingress { from_port = 80 }
  egress  { from_port = 0 }
}`,
			"m/override.tf": `resource "aws_security_group" "sg" {
  ingress { from_port = 443 }
}`,
		}, "resource", "aws_security_group", "sg")
		ingress := nestedBlocks(t, b.Body, "ingress")
		require.Len(t, ingress, 1)
		assert.True(t, cty.NumberIntVal(443).Equals(attrValue(t, ingress[0].Body, "from_port")).True())
		assert.Len(t, nestedBlocks(t, b.Body, "egress"), 1)
	})

	// Synthetic: lifecycle merges argument by argument (documented example:
	// overriding create_before_destroy keeps ignore_changes).
	t.Run("lifecycle by argument", func(t *testing.T) {
		b := singleBlock(t, map[string]string{
			"m/main.tf": `resource "terraform_data" "x" {
  lifecycle {
    ignore_changes        = [input]
    create_before_destroy = false
  }
}`,
			"m/main_override.tf": `resource "terraform_data" "x" {
  lifecycle {
    create_before_destroy = true
  }
}`,
		}, "resource", "terraform_data", "x")
		lc := nestedBlocks(t, b.Body, "lifecycle")
		require.Len(t, lc, 1)
		assert.Equal(t, cty.True, attrValue(t, lc[0].Body, "create_before_destroy"))
		attrs, _ := lc[0].Body.JustAttributes()
		assert.Contains(t, attrs, "ignore_changes")
	})

	// Synthetic: lifecycle merges by argument from a JSON override too.
	t.Run("lifecycle by argument from json", func(t *testing.T) {
		b := singleBlock(t, map[string]string{
			"m/main.tf": `resource "terraform_data" "x" {
  lifecycle {
    prevent_destroy = false
    ignore_changes  = [input]
  }
}`,
			"m/override.tf.json": `{"resource": {"terraform_data": {"x": {"lifecycle": {"prevent_destroy": true}}}}}`,
		}, "resource", "terraform_data", "x")
		lc := nestedBlocks(t, b.Body, "lifecycle")
		require.Len(t, lc, 1)
		assert.Equal(t, cty.True, attrValue(t, lc[0].Body, "prevent_destroy"))
		attrs, _ := lc[0].Body.JustAttributes()
		assert.Contains(t, attrs, "ignore_changes")
	})

	// Synthetic: a connection block is replaced, not merged.
	t.Run("connection replaced", func(t *testing.T) {
		b := singleBlock(t, map[string]string{
			"m/main.tf": `resource "aws_instance" "web" {
  connection {
    type = "ssh"
    user = "root"
  }
}`,
			"m/override.tf": `resource "aws_instance" "web" {
  connection { host = "10.0.0.1" }
}`,
		}, "resource", "aws_instance", "web")
		conn := nestedBlocks(t, b.Body, "connection")
		require.Len(t, conn, 1)
		attrs, _ := conn[0].Body.JustAttributes()
		assert.Len(t, attrs, 1)
		assert.Contains(t, attrs, "host")
	})

	// Synthetic: a dynamic block generating X counts as X, both ways.
	t.Run("dynamic blocks", func(t *testing.T) {
		b := singleBlock(t, map[string]string{
			"m/main.tf": `resource "aws_security_group" "sg" {
  dynamic "ingress" {
    for_each = [22]
    content { from_port = ingress.value }
  }
  egress { from_port = 0 }
}`,
			"m/override.tf": `resource "aws_security_group" "sg" {
  ingress { from_port = 443 }
  dynamic "egress" {
    for_each = [1]
    content { from_port = 1 }
  }
}`,
		}, "resource", "aws_security_group", "sg")
		body := b.Body.(*hclsyntax.Body)
		var types []string
		for _, nb := range body.Blocks {
			types = append(types, nb.Type+"/"+strings.Join(nb.Labels, ","))
		}
		assert.ElementsMatch(t, []string{"ingress/", "dynamic/egress"}, types)
	})
}

func TestMergeOverrideFiles_TerraformBlock(t *testing.T) {
	// Measured: terraform 1.17.3 and tofu 1.13.11, `providers` on these files,
	// 2026-12-10. Both reported hashicorp/foo ~> 6.0: the override entry
	// replaced the whole original entry, source included.
	t.Run("required_providers entry replaced whole", func(t *testing.T) {
		b := singleBlock(t, map[string]string{
			"m/main.tf": `terraform {
  required_version = ">= 1.0"
  required_providers {
    foo = {
      source  = "acme/foo"
      version = "~> 5.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "3.6.0"
    }
  }
}`,
			"m/override.tf": `terraform {
  required_providers {
    foo = {
      version = "~> 6.0"
    }
  }
}`,
		}, "terraform")
		rp := nestedBlocks(t, b.Body, "required_providers")
		require.Len(t, rp, 1)
		assert.Equal(t, cty.ObjectVal(map[string]cty.Value{"version": cty.StringVal("~> 6.0")}), attrValue(t, rp[0].Body, "foo"))
		assert.Equal(t, cty.StringVal("3.6.0"), attrValue(t, rp[0].Body, "random").GetAttr("version"))
		assert.Equal(t, cty.StringVal(">= 1.0"), attrValue(t, b.Body, "required_version"))
	})

	// Measured: terraform 1.17.3 and tofu 1.13.11, 2026-12-10. With
	// `backend "local" {}` in main.tf and `cloud {}` in override.tf, both
	// tools asked for cloud initialization: the cloud block replaced the
	// backend.
	t.Run("cloud replaces backend", func(t *testing.T) {
		b := singleBlock(t, map[string]string{
			"m/main.tf": `terraform {
  backend "local" {}
}`,
			"m/override.tf": `terraform {
  cloud {}
}`,
		}, "terraform")
		assert.Empty(t, nestedBlocks(t, b.Body, "backend", "type"))
		assert.Len(t, nestedBlocks(t, b.Body, "cloud"), 1)
	})

	// Synthetic: a backend in the override replaces the original's.
	t.Run("backend replaces backend", func(t *testing.T) {
		b := singleBlock(t, map[string]string{
			"m/main.tf": `terraform {
  backend "local" {}
}`,
			"m/override.tf": `terraform {
  backend "s3" {
    bucket = "b"
  }
}`,
		}, "terraform")
		backends := nestedBlocks(t, b.Body, "backend", "type")
		require.Len(t, backends, 1)
		assert.Equal(t, []string{"s3"}, backends[0].Labels)
	})

	// Synthetic: with no terraform block in the normal files, the override's
	// terraform block is kept as declared.
	t.Run("no original terraform block", func(t *testing.T) {
		b := singleBlock(t, map[string]string{
			"m/main.tf":     `resource "terraform_data" "x" {}`,
			"m/override.tf": `terraform { required_version = ">= 1.5" }`,
		}, "terraform")
		assert.Equal(t, "m/override.tf", b.DefRange.Filename)
	})
}

func TestMergeOverrideFiles_Locals(t *testing.T) {
	// Measured: terraform 1.17.3 and tofu 1.13.11, `plan` on these files,
	// 2026-12-10. Both planned [base-a, ovr-b, z-c]: locals are overridden per
	// name across locals blocks, z_override.tf after override.tf.
	files := map[string]string{
		"m/main.tf": `
locals {
  a = "base-a"
  b = "base-b"
}
locals {
  c = "base-c"
}`,
		"m/override.tf": `
locals {
  b = "ovr-b"
  c = "ovr-c"
}`,
		"m/z_override.tf": `
locals {
  c = "z-c"
}`,
	}
	merged := mergeOverrideFiles(parseOverrideFixture(t, files))
	got := map[string]cty.Value{}
	for _, b := range findBlocks(topBlocks(t, merged), "locals") {
		assert.Equal(t, "m/main.tf", b.DefRange.Filename)
		attrs, _ := b.Body.JustAttributes()
		for name := range attrs {
			got[name] = attrValue(t, b.Body, name)
		}
	}
	assert.Equal(t, map[string]cty.Value{
		"a": cty.StringVal("base-a"),
		"b": cty.StringVal("ovr-b"),
		"c": cty.StringVal("z-c"),
	}, got)

	// Synthetic: a local no normal file defines stays in the override file;
	// its siblings merge.
	t.Run("missing local kept", func(t *testing.T) {
		merged := mergeOverrideFiles(parseOverrideFixture(t, map[string]string{
			"m/main.tf": `locals { a = "base" }`,
			"m/override.tf": `locals {
  a   = "ovr"
  new = "x"
}`,
		}))
		blocks := findBlocks(topBlocks(t, merged), "locals")
		require.Len(t, blocks, 2)
		assert.Equal(t, cty.StringVal("ovr"), attrValue(t, blocks[0].Body, "a"))
		attrs, _ := blocks[1].Body.JustAttributes()
		assert.Equal(t, []string{"new"}, keysOf(attrs))
		assert.Equal(t, "m/override.tf", blocks[1].DefRange.Filename)
	})

	// Synthetic: a JSON override local into a native locals block.
	t.Run("json local", func(t *testing.T) {
		merged := mergeOverrideFiles(parseOverrideFixture(t, map[string]string{
			"m/main.tf":          `locals { a = "base" }`,
			"m/override.tf.json": `{"locals": {"a": "json"}}`,
		}))
		blocks := findBlocks(topBlocks(t, merged), "locals")
		require.Len(t, blocks, 1)
		assert.Equal(t, cty.StringVal("json"), attrValue(t, blocks[0].Body, "a"))
	})
}

func TestMergeOverrideFiles_Unmatched(t *testing.T) {
	// Measured: terraform 1.17.3 and tofu 1.13.11 reject this configuration
	// with "Missing resource to override", 2026-12-10. mql keeps the block in
	// the override file instead of dropping what the file declares.
	merged := mergeOverrideFiles(parseOverrideFixture(t, map[string]string{
		"m/main.tf":          `resource "terraform_data" "x" { input = "base" }`,
		"m/main_override.tf": `resource "terraform_data" "y" { input = "ovr" }`,
	}))
	blocks := topBlocks(t, merged)
	x := findBlocks(blocks, "resource", "terraform_data", "x")
	y := findBlocks(blocks, "resource", "terraform_data", "y")
	require.Len(t, x, 1)
	require.Len(t, y, 1)
	assert.Equal(t, cty.StringVal("base"), attrValue(t, x[0].Body, "input"))
	assert.Equal(t, "m/main_override.tf", y[0].DefRange.Filename)

	// Synthetic: the override file holds no blocks once all of them merged.
	t.Run("fully merged override file is empty", func(t *testing.T) {
		merged := mergeOverrideFiles(parseOverrideFixture(t, map[string]string{
			"m/main.tf":          `resource "terraform_data" "x" { input = "base" }`,
			"m/main_override.tf": `resource "terraform_data" "x" { input = "ovr" }`,
		}))
		body := merged["m/main_override.tf"].Body.(*hclsyntax.Body)
		assert.Empty(t, body.Blocks)
		assert.NotNil(t, merged["m/main_override.tf"].Bytes, "the source text stays for snippets")
	})
}

// writeOverrideDir writes the configuration of the h audit directory: one
// terraform_data resource set by main.tf, main_override.tf and
// main_override.tofu.
func writeOverrideDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, src := range map[string]string{
		"main.tf":            "resource \"terraform_data\" \"x\" {\n  input = \"base\"\n}\n",
		"main_override.tf":   "resource \"terraform_data\" \"x\" {\n  input = \"tf-override\"\n}\n",
		"main_override.tofu": "resource \"terraform_data\" \"x\" {\n  input = \"tofu-override\"\n}\n",
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600))
	}
	return dir
}

func TestModuleFiles_Dialects(t *testing.T) {
	// Measured: `plan` on these three files, 2026-12-10. terraform 1.17.3
	// planned input = "tf-override"; tofu 1.13.11 planned "tofu-override",
	// since main_override.tofu shadows main_override.tf.
	for dialect, want := range map[Dialect]string{
		DialectTerraform: "tf-override",
		DialectOpenTofu:  "tofu-override",
	} {
		t.Run(string(dialect), func(t *testing.T) {
			dir := writeOverrideDir(t)
			conn, err := NewHclConnection(0, &inventory.Asset{
				Connections: []*inventory.Config{{
					Type:    "hcl",
					Options: map[string]string{"path": dir, OptionDialect: string(dialect)},
				}},
			})
			require.NoError(t, err)
			found := findBlocks(topBlocks(t, conn.ModuleFiles()), "resource", "terraform_data", "x")
			require.Len(t, found, 1)
			assert.Equal(t, cty.StringVal(want), attrValue(t, found[0].Body, "input"))
			assert.Equal(t, filepath.Join(dir, "main.tf"), found[0].DefRange.Filename)
		})
	}
}

func TestVariableEvalContext_Overrides(t *testing.T) {
	// Measured: terraform 1.17.3 and tofu 1.13.11, `plan` on these files,
	// 2026-12-10. Both resolved var.v to "ovr-v" and local.a to "ovr-a".
	dir := t.TempDir()
	for name, src := range map[string]string{
		"main.tf": `variable "v" { default = "base-v" }
locals { a = "base-a" }
resource "terraform_data" "x" { input = [var.v, local.a] }
`,
		"override.tf": `variable "v" { default = "ovr-v" }
locals { a = "ovr-a" }
`,
	} {
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600))
	}
	conn, err := NewHclConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Type: "hcl", Options: map[string]string{"path": dir}}},
	})
	require.NoError(t, err)
	ctx := conn.VariableEvalContext()
	require.NotNil(t, ctx)
	assert.Equal(t, cty.StringVal("ovr-v"), ctx.Variables["var"].GetAttr("v"))
	assert.Equal(t, cty.StringVal("ovr-a"), ctx.Variables["local"].GetAttr("a"))
}
