// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// The equality of each form's platform id and root module id with what a
// configuration scan gives is tested against the scan in the provider
// package; these cases are the parsing and the refusals.
func TestParseHclSource(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "live", "prod"), 0o755))
	file := filepath.Join(dir, "main.tf")
	require.NoError(t, os.WriteFile(file, []byte("terraform {}\n"), 0o644))
	const mrn = "//assets.api.mondoo.app/spaces/test-space/assets/2fP8ePJQrB4vVyPUgA1ZbAkXnZl"

	t.Run("MRN", func(t *testing.T) {
		src, err := ParseHclSource(mrn, "")
		require.NoError(t, err)
		assert.Equal(t, HclSourceMrn, src.Form)
		assert.Equal(t, mrn, src.Mrn)
		assert.Equal(t, ".", src.RootModuleDir)
		assert.Empty(t, src.PlatformID)
		assert.Equal(t, &inventory.Asset{Mrn: mrn}, src.TargetStub())
		assert.Nil(t, src.Asset(DialectTerraform), "an MRN carries no connection")

		src, err = ParseHclSource(mrn, "live/prod/")
		require.NoError(t, err)
		assert.Equal(t, "live/prod", src.RootModuleDir)
	})

	t.Run("directory", func(t *testing.T) {
		src, err := ParseHclSource(filepath.Join(dir, "live"), "prod")
		require.NoError(t, err)
		assert.Equal(t, HclSourcePath, src.Form)
		a := src.Asset(DialectOpenTofu)
		require.NotNil(t, a)
		assert.Equal(t, []string{src.PlatformID}, a.PlatformIds)
		assert.Equal(t, HclConnectionType, a.Connections[0].Type)
		assert.Equal(t, filepath.Join(dir, "live"), a.Connections[0].Options["path"])
		assert.Equal(t, string(DialectOpenTofu), a.Connections[0].Options[OptionDialect])
	})

	t.Run("git URL", func(t *testing.T) {
		src, err := ParseHclSource("https://gitlab.example.com/exampleorg/group/example-repo.git//envs/./prod", "")
		require.NoError(t, err)
		assert.Equal(t, "//platformid.api.mondoo.app/runtime/terraform/domain/gitlab.example.com/org/exampleorg/repo/example-repo", src.PlatformID)
		assert.Equal(t, "envs/prod", src.RootModuleDir)
		assert.Nil(t, src.Asset(DialectTerraform), "a git URL has no connection")
	})

	for name, tc := range map[string]struct{ value, rootModule string }{
		"empty":                {"", ""},
		"missing directory":    {filepath.Join(dir, "nope"), ""},
		"relative missing":     {"./nope/infra", ""},
		"a file":               {file, ""},
		"MRN of no asset":      {"//captain.api.mondoo.app/spaces/test-space", ""},
		"platform id":          {"//platformid.api.mondoo.app/runtime/terraform/hash/abc", ""},
		"MRN with //":          {mrn + "//live/prod", ""},
		"browser page":         {"https://github.com/exampleorg/example-repo/tree/main/infra", ""},
		"outside the repo":     {"https://github.com/exampleorg/example-repo//../other", ""},
		"URL without a repo":   {"https://github.com/exampleorg", ""},
		"unsupported scheme":   {"s3::https://s3.amazonaws.com/bucket/infra", ""},
		"missing root module":  {dir, "live/nope"},
		"root module is file":  {dir, "main.tf"},
		"root module list":     {dir, "live/prod,live"},
		"absolute root module": {dir, "/live/prod"},
		"leaving root module":  {dir, "live/../.."},
		"leaving after //":     {dir + "//../x", ""},
		"both forms":           {dir + "//live/prod", "live/prod"},
		"both forms on a URL":  {"git@github.com:exampleorg/example-repo.git//live", "live"},
	} {
		t.Run("refuses "+name, func(t *testing.T) {
			_, err := ParseHclSource(tc.value, tc.rootModule)
			require.Error(t, err)
		})
	}
}

func TestValidateWorkspace(t *testing.T) {
	// Measured: Terraform v1.17.3 and OpenTofu v1.13.11 create "staging" and
	// refuse "a/b" in `workspace new`.
	require.NoError(t, ValidateWorkspace("staging"))
	require.NoError(t, ValidateWorkspace(DefaultWorkspace))
	require.Error(t, ValidateWorkspace("a/b"))
	// Synthetic: an empty name and a space; no tool run showed these.
	require.Error(t, ValidateWorkspace(""))
	require.Error(t, ValidateWorkspace("my workspace"))
}

func TestReadHclSourceOptions(t *testing.T) {
	src, ws, err := readHclSourceOptions(&inventory.Config{Options: map[string]string{}})
	require.NoError(t, err)
	assert.Nil(t, src, "no option, not tied")
	assert.Equal(t, DefaultWorkspace, ws)

	_, _, err = readHclSourceOptions(&inventory.Config{Options: map[string]string{OptionHclSource: "./nope"}})
	require.ErrorIs(t, err, ErrInvalidHclSource)

	_, _, err = readHclSourceOptions(&inventory.Config{Options: map[string]string{OptionRootModule: "live/prod"}})
	require.ErrorIs(t, err, ErrInvalidRootModule)

	_, _, err = readHclSourceOptions(&inventory.Config{Options: map[string]string{OptionWorkspace: "a/b"}})
	require.Error(t, err)
}

func TestRootModuleResourceID(t *testing.T) {
	assert.Equal(t, "terraform.rootModule/.", RootModuleResourceID("."))
	assert.Equal(t, "terraform.rootModule/live/prod", RootModuleResourceID("live/prod"))
}
