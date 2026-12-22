// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/terraform/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// Measured: `terraform init` against a local filesystem mirror holding
// hashicorp/google 8.12.0, Terraform 1.17.3, 2026-12-10.
const measuredGoogleLockFile = `# This file is maintained automatically by "terraform init".
# Manual edits may be lost in future updates.

provider "registry.terraform.io/hashicorp/google" {
  version     = "8.12.0"
  constraints = ">= 7.0.0, < 9.0.0"
  hashes = [
    "h1:9d+FdGigXECjhHgs8RcW5JhsTTXVNga0X1Pd4O4QHjY=",
  ]
}
`

const lockFileTestConfig = `terraform {
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 7.0, < 9.0"
    }
    random = {
      source = "hashicorp/random"
    }
  }
}
`

func newLockFile(t *testing.T, rt *plugin.Runtime) *mqlTerraformLockFile {
	t.Helper()
	obj, err := NewResource(rt, "terraform.lockFile", map[string]*llx.RawData{})
	require.NoError(t, err)
	return obj.(*mqlTerraformLockFile)
}

func requiredProvidersByName(t *testing.T, rt *plugin.Runtime) map[string]*mqlTerraformSettingsRequiredProvider {
	t.Helper()
	args, _, err := initTerraformSettings(rt, map[string]*llx.RawData{})
	require.NoError(t, err)
	res := map[string]*mqlTerraformSettingsRequiredProvider{}
	for _, r := range args["requiredProviders"].Value.([]any) {
		rp := r.(*mqlTerraformSettingsRequiredProvider)
		res[rp.Name.Data] = rp
	}
	return res
}

func TestTerraformLockFile(t *testing.T) {
	dir := writeTfDir(t, map[string]string{
		"main.tf":               lockFileTestConfig,
		connection.LockFileName: measuredGoogleLockFile,
	})
	rt := newRuntimeForDir(t, dir)

	lf := newLockFile(t, rt)
	assert.Equal(t, filepath.Join(dir, connection.LockFileName), lf.Path.Data)
	require.Len(t, lf.Providers.Data, 1)
	p := lf.Providers.Data[0].(*mqlTerraformLockFileProvider)
	assert.Equal(t, "registry.terraform.io/hashicorp/google", p.Source.Data)
	assert.Equal(t, "8.12.0", p.Version.Data)
	assert.Equal(t, ">= 7.0.0, < 9.0.0", p.Constraints.Data)
	assert.Equal(t, []any{"h1:9d+FdGigXECjhHgs8RcW5JhsTTXVNga0X1Pd4O4QHjY="}, p.Hashes.Data)

	byName := requiredProvidersByName(t, rt)
	locked, err := byName["google"].locked()
	require.NoError(t, err)
	require.NotNil(t, locked)
	assert.Equal(t, "8.12.0", locked.Version.Data)
	assert.Same(t, p, locked, "the accessor returns the lock file's own entry")

	// random is required but has no lock entry.
	locked, err = byName["random"].locked()
	require.NoError(t, err)
	assert.Nil(t, locked)
	assert.True(t, byName["random"].Locked.IsNull())
}

func TestTerraformLockFile_Absent(t *testing.T) {
	rt := newRuntimeForDir(t, writeTfDir(t, map[string]string{"main.tf": lockFileTestConfig}))

	lf := newLockFile(t, rt)
	assert.True(t, lf.Path.IsNull(), "no lock file: path is null")
	assert.True(t, lf.Providers.IsNull(), "no lock file: providers is null, not an empty list")

	locked, err := requiredProvidersByName(t, rt)["google"].locked()
	require.NoError(t, err)
	assert.Nil(t, locked)
}

// A plan connection has no lock file.
func TestTerraformLockFile_PlanConnection(t *testing.T) {
	lf := newLockFile(t, newRuntimeForPlanJSON(t, measuredTerraformEmptyPlan))
	assert.True(t, lf.Path.IsNull())
	assert.True(t, lf.Providers.IsNull())

	lf = newLockFile(t, &plugin.Runtime{Connection: &connection.Connection{}, Resources: &syncx.Map[plugin.Resource]{}})
	assert.True(t, lf.Providers.IsNull())
}

// Synthetic: a repository with two configurations that lock the same provider
// at different versions, a shared module without a lock file, an example
// whose lock file does not parse, and a lock file in a folder that holds no
// configuration.
func TestTerraformLockFiles(t *testing.T) {
	lock := func(version string) string {
		return "provider \"registry.terraform.io/hashicorp/aws\" {\n  version = \"" + version + "\"\n}\n"
	}
	dir := writeTfDir(t, map[string]string{
		"modules/vpc/main.tf":                    "resource \"aws_vpc\" \"a\" {}\n",
		"stacks/prod/main.tf":                    "resource \"aws_vpc\" \"a\" {}\n",
		"stacks/prod/" + connection.LockFileName: lock("5.31.0"),
		"stacks/test/main.tf":                    "resource \"aws_vpc\" \"a\" {}\n",
		"stacks/test/" + connection.LockFileName: lock("6.2.0"),
		"stacks/bad/main.tf":                     "resource \"aws_vpc\" \"a\" {}\n",
		"stacks/bad/" + connection.LockFileName:  "provider \"x\" {",
		"docs/" + connection.LockFileName:        lock("1.0.0"),
	})
	rt := newRuntimeForDir(t, dir)

	files, err := newTerraformSingleton(t, rt).lockFiles()
	require.NoError(t, err)
	require.Len(t, files, 3)

	bad := files[0].(*mqlTerraformLockFile)
	assert.Equal(t, filepath.Join(dir, "stacks/bad", connection.LockFileName), bad.Path.Data)
	assert.ErrorIs(t, bad.Providers.Error, llx.ErrMalformedData, "a lock file that does not parse is not an empty one")

	version := func(i int) string {
		lf := files[i].(*mqlTerraformLockFile)
		require.NoError(t, lf.Providers.Error)
		require.Len(t, lf.Providers.Data, 1)
		return lf.Providers.Data[0].(*mqlTerraformLockFileProvider).Version.Data
	}
	assert.Equal(t, filepath.Join(dir, "stacks/prod", connection.LockFileName), files[1].(*mqlTerraformLockFile).Path.Data)
	assert.Equal(t, "5.31.0", version(1))
	assert.Equal(t, filepath.Join(dir, "stacks/test", connection.LockFileName), files[2].(*mqlTerraformLockFile).Path.Data)
	assert.Equal(t, "6.2.0", version(2))

	assert.True(t, newLockFile(t, rt).Path.IsNull(), "the scanned folder itself has no lock file")
}

func TestTerraformLockFiles_NoneAndPlan(t *testing.T) {
	files, err := newTerraformSingleton(t, newRuntimeForDir(t, writeTfDir(t, map[string]string{"main.tf": lockFileTestConfig}))).lockFiles()
	require.NoError(t, err)
	assert.Equal(t, []any{}, files)

	plan := newTerraformSingleton(t, newRuntimeForPlanJSON(t, measuredTerraformEmptyPlan))
	_, err = plan.lockFiles()
	require.NoError(t, err)
	assert.True(t, plan.LockFiles.IsNull(), "a plan has no folders to look in")
}
