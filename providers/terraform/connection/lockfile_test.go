// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Measured: `terraform init` against a local filesystem mirror holding
// hashicorp/google 8.12.0, Terraform 1.17.3, 2026-12-10. `tofu init` (OpenTofu
// 1.13.11) wrote the same block under its own header comment. A mirror only
// yields the h1: hash of the platform init ran on.
const measuredMirrorLockFile = `# This file is maintained automatically by "terraform init".
# Manual edits may be lost in future updates.

provider "registry.terraform.io/hashicorp/google" {
  version     = "8.12.0"
  constraints = ">= 7.0.0, < 9.0.0"
  hashes = [
    "h1:9d+FdGigXECjhHgs8RcW5JhsTTXVNga0X1Pd4O4QHjY=",
  ]
}
`

func TestParseLockFile_MeasuredMirror(t *testing.T) {
	lf, err := ParseLockFile([]byte(measuredMirrorLockFile), LockFileName)
	require.NoError(t, err)
	require.Len(t, lf.Providers, 1)

	p := lf.Providers[0]
	assert.Equal(t, "registry.terraform.io/hashicorp/google", p.Source)
	assert.Equal(t, "8.12.0", p.Version)
	require.NotNil(t, p.Constraints)
	assert.Equal(t, ">= 7.0.0, < 9.0.0", *p.Constraints)
	assert.Equal(t, []string{"h1:9d+FdGigXECjhHgs8RcW5JhsTTXVNga0X1Pd4O4QHjY="}, p.Hashes)
}

// Measured: the lock file `terraform init` wrote for testdata/issue676, with
// zh: hashes from the registry and a provider block without constraints.
func TestReadLockFile_RegistryHashesAndMissingConstraints(t *testing.T) {
	lf, err := readLockFile("testdata/issue676")
	require.NoError(t, err)
	require.NotNil(t, lf)
	assert.Equal(t, filepath.Join("testdata/issue676", LockFileName), lf.Path)

	bySource := map[string]LockedProvider{}
	for _, p := range lf.Providers {
		bySource[p.Source] = p
	}

	google := bySource["registry.terraform.io/hashicorp/google"]
	assert.Equal(t, "4.47.0", google.Version)
	require.NotNil(t, google.Constraints)
	assert.Equal(t, ">= 3.53.0, < 5.0.0", *google.Constraints)
	assert.Len(t, google.Hashes, 13)
	assert.Equal(t, "h1:JXAoKJbm79Uo19YVObJCJcKPtNYBGVF+tQ91PtVIvt0=", google.Hashes[0])

	null := bySource["registry.terraform.io/hashicorp/null"]
	assert.Equal(t, "3.2.1", null.Version)
	assert.Nil(t, null.Constraints, "no constraints attribute is null, not an empty string")
}

// Synthetic: a lock file that is not HCL; no target showed this.
func TestParseLockFile_InvalidHCL(t *testing.T) {
	_, err := ParseLockFile([]byte(`provider "x" {`), LockFileName)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}

// Synthetic: one entry with a non-literal version and unknown attributes and
// blocks; no target showed this. The bad attribute is dropped, the entry and
// its neighbour stay.
func TestParseLockFile_MalformedEntryKeepsOthers(t *testing.T) {
	lf, err := ParseLockFile([]byte(`
unknown_block {}
provider "registry.terraform.io/hashicorp/aws" {
  version = upper("5.0.0")
  future  = "x"
  hashes  = ["zh:aa", 3]
}
provider "registry.terraform.io/hashicorp/null" {
  version = "3.2.1"
}
`), LockFileName)
	require.NoError(t, err)
	require.Len(t, lf.Providers, 2)
	assert.Equal(t, "", lf.Providers[0].Version)
	assert.Equal(t, []string{"zh:aa"}, lf.Providers[0].Hashes)
	assert.Equal(t, "3.2.1", lf.Providers[1].Version)
	assert.Empty(t, lf.Providers[1].Hashes)
}

func TestReadLockFile_Absent(t *testing.T) {
	lf, err := readLockFile(t.TempDir())
	require.NoError(t, err)
	assert.Nil(t, lf)
}

// A symlinked lock file can point anywhere on the scanning host, so it is
// not read.
func TestReadLockFile_SymlinkNotFollowed(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "elsewhere.hcl")
	require.NoError(t, os.WriteFile(outside, []byte(measuredMirrorLockFile), 0o600))
	dir := t.TempDir()
	require.NoError(t, os.Symlink(outside, filepath.Join(dir, LockFileName)))

	lf, err := readLockFile(dir)
	require.NoError(t, err)
	assert.Nil(t, lf)
}

func TestReadLockFile_TooLarge(t *testing.T) {
	dir := t.TempDir()
	big := "# " + strings.Repeat("x", maxLockFileSize) + "\n"
	require.NoError(t, os.WriteFile(filepath.Join(dir, LockFileName), []byte(big), 0o600))

	_, err := readLockFile(dir)
	require.Error(t, err)
}

func TestFindLockedProvider(t *testing.T) {
	lf := &LockFile{Providers: []LockedProvider{
		{Source: "registry.terraform.io/hashicorp/aws", Version: "5.31.0"},
		{Source: "registry.opentofu.org/hashicorp/aws", Version: "5.30.0"},
		{Source: "registry.opentofu.org/hashicorp/random", Version: "3.6.0"},
		{Source: "artifactory.example.com/tf/docker", Version: "1.4.2"},
	}}

	tests := []struct {
		name, reqName, source string
		dialect               Dialect
		want                  string
	}{
		{"short source prefers the terraform registry", "aws", "hashicorp/aws", DialectTerraform, "5.31.0"},
		{"short source prefers the opentofu registry", "aws", "hashicorp/aws", DialectOpenTofu, "5.30.0"},
		{"short source falls back to the other registry", "random", "hashicorp/random", DialectTerraform, "3.6.0"},
		{"empty source is the implied hashicorp provider", "aws", "", DialectTerraform, "5.31.0"},
		{"addresses compare case-insensitively", "aws", "HashiCorp/AWS", DialectTerraform, "5.31.0"},
		{"full address must match its host", "aws", "registry.opentofu.org/hashicorp/aws", DialectTerraform, "5.30.0"},
		{"private registry", "docker", "artifactory.example.com/tf/docker", DialectTerraform, "1.4.2"},
		{"no entry", "google", "hashicorp/google", DialectTerraform, ""},
		{"malformed source", "aws", "aws", DialectTerraform, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := lf.FindLockedProvider(tc.reqName, tc.source, tc.dialect)
			if tc.want == "" {
				assert.Nil(t, p)
				return
			}
			require.NotNil(t, p)
			assert.Equal(t, tc.want, p.Version)
		})
	}

	var none *LockFile
	assert.Nil(t, none.FindLockedProvider("aws", "hashicorp/aws", DialectTerraform))
}
