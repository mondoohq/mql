// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

func TestTerraform(t *testing.T) {
	p, err := NewHclConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{
			{
				Options: map[string]string{
					"path": "./testdata/hcl",
				},
				Type: "hcl",
			},
		},
	})
	require.NoError(t, err)

	files := p.Parser().Files()
	assert.Equal(t, len(files), 2)
}

func TestModuleManifestIssue676(t *testing.T) {
	// See https://github.com/mondoohq/mql/issues/676
	t.Run("issue#676", func(t *testing.T) {
		p, err := NewHclConnection(0, &inventory.Asset{
			Connections: []*inventory.Config{
				{
					Options: map[string]string{
						"path": "./testdata/issue676",
					},
					Type: "hcl",
				},
			},
		})
		require.NoError(t, err)

		moduleManifest := p.ModulesManifest()
		require.NotNil(t, moduleManifest)
		require.Len(t, moduleManifest.Records, 3)
	})

	// https://github.com/mondoohq/cnspec/issues/605
	t.Run("issue#676", func(t *testing.T) {
		p, err := NewHclConnection(0, &inventory.Asset{
			Connections: []*inventory.Config{
				{
					Options: map[string]string{
						"path":                 "./testdata/issue676",
						"ignore-dot-terraform": "true",
					},
					Type: "hcl",
				},
			},
		})
		require.NoError(t, err)

		moduleManifest := p.ModulesManifest()
		require.Nil(t, moduleManifest)
	})
}

// TestDotTerraformSubdir pins which directories under a vendored .terraform
// cache the walk descends into. Only the module manifest is read from there, so
// everything except .terraform itself and .terraform/modules can be skipped
// whole — notably .terraform/providers, which holds the vendored provider
// binaries and is routinely hundreds of megabytes.
func TestDotTerraformSubdir(t *testing.T) {
	tests := []struct {
		name        string
		rel         string
		wantSub     string
		wantUnder   bool
		wantDescend bool
	}{
		{name: "outside the cache", rel: "modules/vpc", wantSub: "", wantUnder: false, wantDescend: false},
		{name: "the cache itself", rel: ".terraform", wantSub: "", wantUnder: true, wantDescend: true},
		{name: "the modules dir", rel: ".terraform/modules", wantSub: "modules", wantUnder: true, wantDescend: true},
		{name: "a vendored module", rel: ".terraform/modules/vpc", wantSub: "modules/vpc", wantUnder: true, wantDescend: false},
		{name: "the provider cache", rel: ".terraform/providers", wantSub: "providers", wantUnder: true, wantDescend: false},
		{
			name:    "deep inside the provider cache",
			rel:     ".terraform/providers/registry.terraform.io/hashicorp/aws/5.0.0/linux_amd64",
			wantSub: "providers/registry.terraform.io/hashicorp/aws/5.0.0/linux_amd64", wantUnder: true, wantDescend: false,
		},
		// A monorepo has one cache per stack, so the match must be on the path
		// segment rather than on depth.
		{name: "nested cache in a monorepo", rel: "stacks/prod/.terraform", wantSub: "", wantUnder: true, wantDescend: true},
		{name: "nested cache modules dir", rel: "stacks/prod/.terraform/modules", wantSub: "modules", wantUnder: true, wantDescend: true},
		{name: "nested cache providers", rel: "stacks/prod/.terraform/providers", wantSub: "providers", wantUnder: true, wantDescend: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sub, under := dotTerraformSubdir(tt.rel)
			assert.Equal(t, tt.wantUnder, under, "under .terraform")
			assert.Equal(t, tt.wantSub, sub, "subdir")

			// This mirrors the walk's descend decision.
			descend := under && (sub == "" || sub == modulesDir)
			assert.Equal(t, tt.wantDescend, descend, "descend")
		})
	}
}

// hclAsset builds the single-connection asset every HCL connection expects.
func hclAsset(path string) *inventory.Asset {
	return &inventory.Asset{
		Connections: []*inventory.Config{
			{
				Options: map[string]string{"path": path},
				Type:    "hcl",
			},
		},
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

// A scan root whose own path contains ".terraform" as a substring must still be
// scanned. The skip is meant for the vendored `.terraform/` module cache, but a
// substring match over the full walk path also swallows directories like
// `.terraform-configs/`, silently reporting an empty configuration.
func TestScanRootContainingDotTerraformSubstring(t *testing.T) {
	root := filepath.Join(t.TempDir(), ".terraform-configs")
	writeFile(t, filepath.Join(root, "main.tf"), `resource "aws_s3_bucket" "b" {}`)

	conn, err := NewHclConnection(0, hclAsset(root))
	require.NoError(t, err)
	assert.Len(t, conn.Parser().Files(), 1, "a directory merely containing '.terraform' in its name must still be scanned")
}

// A file named `foo.terraform.tf` is a normal configuration file, not part of
// the vendored module cache.
func TestFileWithDotTerraformInNameIsParsed(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "main.terraform.tf"), `resource "aws_s3_bucket" "b" {}`)

	conn, err := NewHclConnection(0, hclAsset(root))
	require.NoError(t, err)
	assert.Len(t, conn.Parser().Files(), 1)
}

// The vendored module cache must still be skipped — the fix must not widen the
// scan to `.terraform/`.
func TestVendoredDotTerraformIsStillSkipped(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "main.tf"), `resource "aws_s3_bucket" "b" {}`)
	writeFile(t, filepath.Join(root, ".terraform", "modules", "vpc", "main.tf"), `resource "aws_s3_bucket" "vendored" {}`)

	conn, err := NewHclConnection(0, hclAsset(root))
	require.NoError(t, err)
	assert.Len(t, conn.Parser().Files(), 1, "files under .terraform/ must not be parsed")
}

// A single unparseable .tf file must not silently truncate the walk. Before the
// fix the walk aborted at the broken file and its error was discarded, so every
// file ordered after it vanished from a scan that reported success.
func TestBrokenFileDoesNotTruncateScan(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "a_first.tf"), `resource "aws_s3_bucket" "a" {}`)
	writeFile(t, filepath.Join(root, "m_broken.tf"), `resource "aws_s3_bucket" {{{`)
	writeFile(t, filepath.Join(root, "z_last.tf"), `resource "aws_s3_bucket" "z" {}`)

	conn, err := NewHclConnection(0, hclAsset(root))
	require.NoError(t, err)

	var names []string
	for name := range conn.Parser().Files() {
		names = append(names, filepath.Base(name))
	}
	assert.Contains(t, names, "a_first.tf")
	assert.Contains(t, names, "z_last.tf", "files ordered after a broken file must still be parsed")
}

// hclparse.Parser.ParseJSONFile stores its result in the parser's file map even
// when that result is nil (an unreadable file yields (nil, diags)). A nil entry
// then panics every consumer that ranges over Files() and touches file.Body.
func TestUnreadableJSONFileDoesNotPoisonParser(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "a.tf"), `variable "acl" { default = "private" }`)
	// A dangling symlink is reported by WalkDir as a non-directory entry, so it
	// reaches ParseHclFile and fails to open.
	require.NoError(t, os.Symlink(filepath.Join(root, "does-not-exist"), filepath.Join(root, "b.tf.json")))

	conn, err := NewHclConnection(0, hclAsset(root))
	require.NoError(t, err)

	for name, f := range conn.Parser().Files() {
		require.NotNil(t, f, "parser holds a nil *hcl.File for %s; every Files() consumer will nil-deref", name)
	}

	// The panic surfaces here in production: buildVariableEvalContext ranges
	// over Files() and asserts file.Body.
	require.NotPanics(t, func() { conn.VariableEvalContext() })
}

// The security-relevant consequence of the above: a JSON tfvars override of a
// variable default must win, exactly as it does for a native .tfvars file.
func TestJSONTfVarsOverridesVariableDefault(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "main.tf"), `variable "acl" { default = "private" }`)
	writeFile(t, filepath.Join(root, "terraform.tfvars.json"), `{"acl":"public-read"}`)

	conn, err := NewHclConnection(0, hclAsset(root))
	require.NoError(t, err)

	ctx := conn.VariableEvalContext()
	require.NotNil(t, ctx)
	v, ok := ctx.Variables["var"]
	require.True(t, ok, "no var scope built")
	assert.Equal(t, "public-read", v.GetAttr("acl").AsString(),
		"a terraform.tfvars.json override must beat the variable default")
}

// os.Stat fails with more than ENOENT. A path whose ancestor is a regular file
// returns ENOTDIR with a nil FileInfo, which the ENOENT-only guard let through
// into a nil dereference.
func TestNonExistErrorFromStatIsNotAPanic(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "main.tf")
	writeFile(t, file, `resource "aws_s3_bucket" "b" {}`)

	// ENOTDIR: `main.tf` is a file, so `main.tf/sub` cannot be stat'd.
	require.NotPanics(t, func() {
		_, err := NewHclConnection(0, hclAsset(filepath.Join(file, "sub")))
		assert.Error(t, err)
	})
}

// `modules/<name>/examples/<case>/` is the canonical layout of a first-party
// Terraform module repository. Only examples vendored under `.terraform/` are
// meant to be skipped.
func TestFirstPartyModuleExamplesAreScanned(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "main.tf"), `resource "aws_s3_bucket" "root" {}`)
	writeFile(t, filepath.Join(root, "modules", "vpc", "examples", "complete", "main.tf"),
		`resource "aws_s3_bucket" "ex" { acl = "public-read" }`)

	conn, err := NewHclConnection(0, hclAsset(root))
	require.NoError(t, err)
	assert.Len(t, conn.Parser().Files(), 2, "a repository's own modules/*/examples/* is first-party code")
}

// Examples inside the vendored module cache stay skipped.
func TestVendoredModuleExamplesAreSkipped(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "main.tf"), `resource "aws_s3_bucket" "root" {}`)
	writeFile(t, filepath.Join(root, ".terraform", "modules", "vpc", "examples", "complete", "main.tf"),
		`resource "aws_s3_bucket" "ex" {}`)

	conn, err := NewHclConnection(0, hclAsset(root))
	require.NoError(t, err)
	assert.Len(t, conn.Parser().Files(), 1)
}

// A monorepo with one module cache per stack must not report only the last
// manifest the walk happened to reach.
func TestMultipleModuleManifestsAreMerged(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "main.tf"), `resource "aws_s3_bucket" "b" {}`)
	writeFile(t, filepath.Join(root, "stacks", "a", ".terraform", "modules", "modules.json"),
		`{"Modules":[{"Key":"a-vpc","Source":"./mods/vpc","Dir":"mods/vpc"}]}`)
	writeFile(t, filepath.Join(root, "stacks", "b", ".terraform", "modules", "modules.json"),
		`{"Modules":[{"Key":"b-vpc","Source":"./mods/vpc","Dir":"mods/vpc"}]}`)

	conn, err := NewHclConnection(0, hclAsset(root))
	require.NoError(t, err)

	manifest := conn.ModulesManifest()
	require.NotNil(t, manifest)
	var keys []string
	for _, r := range manifest.Records {
		keys = append(keys, r.Key)
	}
	assert.ElementsMatch(t, []string{"a-vpc", "b-vpc"}, keys,
		"every stack's module manifest must be reported, not just the last one walked")
}

// When no configuration file parses, the connection fails, and a syntax error
// is reported as malformed data (ADR 046) so a consumer can tell it apart from
// a scan that was never allowed to read the files.
func TestAllFilesUnparseableIsMalformedData(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "broken.tf"), `resource "aws_s3_bucket" {{{`)

	_, err := NewHclConnection(0, hclAsset(root))
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrMalformedData)
}

func TestClassifyHclLoadError(t *testing.T) {
	assert.ErrorIs(t, classifyHclLoadError(&os.PathError{Op: "open", Path: "x.tf", Err: os.ErrPermission}), llx.ErrForbidden)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED,
		llx.KindOf(classifyHclLoadError(&os.PathError{Op: "open", Path: "x.tf", Err: os.ErrNotExist})),
		"a missing or dangling file is neither malformed nor forbidden")
}

func TestHclConnectionDetectsOpenTofuWorkingDir(t *testing.T) {
	tofuLock, err := os.ReadFile("testdata/dialect/tofu.lock.hcl")
	require.NoError(t, err)
	terraformLock, err := os.ReadFile("testdata/dialect/terraform.lock.hcl")
	require.NoError(t, err)

	// Measured: the lock files written by `tofu init` (OpenTofu 1.13.11) and
	// `terraform init` (Terraform 1.17.3), 2026-12-10, beside plain .tf files.
	t.Run("a tofu lock file makes a .tf configuration opentofu", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"main.tf": validResource, LockFileName: string(tofuLock)})
		conn, err := hclConnectionFor(dir)
		require.NoError(t, err)
		assert.Equal(t, DialectOpenTofu, conn.Dialect())

		// The lock file read for detection is the one the resources get.
		lf, err := conn.LockFile()
		require.NoError(t, err)
		require.NotNil(t, lf)
		assert.Equal(t, DialectOpenTofu, lf.WrittenBy)
	})

	t.Run("a terraform lock file keeps terraform", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"main.tf": validResource, LockFileName: string(terraformLock)})
		conn, err := hclConnectionFor(dir)
		require.NoError(t, err)
		assert.Equal(t, DialectTerraform, conn.Dialect())
	})

	t.Run("a terraform lock file outranks an encryption block", func(t *testing.T) {
		// Synthetic: the lock file is the stronger signal.
		dir := writeFiles(t, map[string]string{"main.tf": measuredEncryptionConfig, LockFileName: string(terraformLock)})
		conn, err := hclConnectionFor(dir)
		require.NoError(t, err)
		assert.Equal(t, DialectTerraform, conn.Dialect())
	})

	t.Run("the terraform connector stays authoritative", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"main.tf": validResource, LockFileName: string(tofuLock)})
		conn, err := hclConnectionAs(dir, DialectTerraform)
		require.NoError(t, err)
		assert.Equal(t, DialectTerraform, conn.Dialect())
	})

	t.Run("an encryption block makes it opentofu", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"main.tf": measuredEncryptionConfig})
		conn, err := hclConnectionFor(dir)
		require.NoError(t, err)
		assert.Equal(t, DialectOpenTofu, conn.Dialect())
	})

	t.Run("the opentofu provider cache makes it opentofu", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"main.tf": validResource})
		require.NoError(t, os.MkdirAll(filepath.Join(dir, ".terraform/providers/registry.opentofu.org/hashicorp"), 0o755))
		conn, err := hclConnectionFor(dir)
		require.NoError(t, err)
		assert.Equal(t, DialectOpenTofu, conn.Dialect())
	})

	t.Run("ignore-dot-terraform skips the provider cache", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"main.tf": validResource})
		require.NoError(t, os.MkdirAll(filepath.Join(dir, ".terraform/providers/registry.opentofu.org/hashicorp"), 0o755))
		conn, err := NewHclConnection(0, &inventory.Asset{
			Connections: []*inventory.Config{{Options: map[string]string{"path": dir, "ignore-dot-terraform": "true"}}},
		})
		require.NoError(t, err)
		assert.Equal(t, DialectTerraform, conn.Dialect())
	})

	t.Run("a single file reads the lock file beside it", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"main.tf": validResource, LockFileName: string(tofuLock)})
		conn, err := hclConnectionFor(filepath.Join(dir, "main.tf"))
		require.NoError(t, err)
		assert.Equal(t, DialectOpenTofu, conn.Dialect())
	})
}

func TestHclConnectionIgnoresTofuvars(t *testing.T) {
	// Measured: OpenTofu 1.13.11, 2026-12-10. With terraform.tfvars and
	// terraform.tofuvars side by side, `tofu plan` used terraform.tfvars; with
	// only terraform.tofuvars it used the variable's default.
	dir := writeFiles(t, map[string]string{
		"main.tf":            `variable "env" { default = "dev" }`,
		"terraform.tfvars":   `env = "fromtfvars"`,
		"terraform.tofuvars": `env = "fromtofuvars"`,
	})
	conn, err := hclConnectionFor(dir)
	require.NoError(t, err)
	assert.Equal(t, DialectTerraform, conn.Dialect())

	attr := conn.TfVars()["env"]
	require.NotNil(t, attr)
	v, diags := attr.Expr.Value(nil)
	require.False(t, diags.HasErrors())
	assert.Equal(t, "fromtfvars", v.AsString())
}

// Synthetic: two stacks whose manifests both record the key "vpc", at
// different versions; no target showed this. Deduplicating on the key alone
// dropped the second stack's module.
func TestModuleManifestsKeepSameKeyInEachStack(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "main.tf"), `resource "aws_s3_bucket" "b" {}`)
	writeFile(t, filepath.Join(root, "stacks", "a", ".terraform", "modules", "modules.json"),
		`{"Modules":[{"Key":"vpc","Source":"registry.terraform.io/x/vpc/aws","Version":"1.0.0","Dir":".terraform/modules/vpc"}]}`)
	writeFile(t, filepath.Join(root, "stacks", "b", ".terraform", "modules", "modules.json"),
		`{"Modules":[{"Key":"vpc","Source":"registry.terraform.io/x/vpc/aws","Version":"2.0.0","Dir":".terraform/modules/vpc"},{"Key":"vpc","Version":"9.9.9"}]}`)
	writeFile(t, filepath.Join(root, ".terraform", "modules", "modules.json"),
		`{"Modules":[{"Key":"","Source":"","Dir":"."}]}`)

	conn, err := NewHclConnection(0, hclAsset(root))
	require.NoError(t, err)
	var got []string
	for _, r := range conn.ModulesManifest().Records {
		got = append(got, r.ManifestDir+" "+r.Key+" "+r.Version)
	}
	assert.ElementsMatch(t, []string{".  ", "stacks/a vpc 1.0.0", "stacks/b vpc 2.0.0"}, got)
}

// Synthetic: the scan root is a symlink to the configuration directory; no
// target showed this. WalkDir does not follow a symlinked root, so the scan
// found no configuration at all.
func TestSymlinkedScanRootIsWalked(t *testing.T) {
	real := t.TempDir()
	writeFile(t, filepath.Join(real, "main.tf"), `resource "aws_s3_bucket" "b" {}`)
	writeFile(t, filepath.Join(real, "terraform.tfvars"), `acl = "x"`)
	link := filepath.Join(t.TempDir(), "link")
	require.NoError(t, os.Symlink(real, link))

	conn, err := NewHclConnection(0, hclAsset(link))
	require.NoError(t, err)
	var paths []string
	for p := range conn.Parser().Files() {
		paths = append(paths, p)
	}
	assert.Equal(t, []string{filepath.Join(link, "main.tf")}, paths, "paths stay under the root the user gave")
	assert.Equal(t, "x", conn.VariableEvalContext().Variables["var"].GetAttr("acl").AsString())
}
