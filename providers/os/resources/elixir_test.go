// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/fs"
	"go.mondoo.com/mql/utils/syncx"
)

// mix.lock is a flat map of every resolved package. It does not separate the
// :dev and :test environments and does not say which packages mix.exs names, so
// elixir.package answers an empty scope and a null direct. Null matters: false
// would claim every package is transitive.
func TestElixirPackageHasNoScopeOrDirect(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("languages", "elixir", "mixlock", "testdata", "simple.mix.lock"))
	require.NoError(t, err)
	mockFS := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(mockFS, "/srv/app/mix.lock", data, 0o644))
	conn, err := fs.NewFileSystemConnectionWithFs(0, &inventory.Config{}, &inventory.Asset{}, "", nil, mockFS)
	require.NoError(t, err)
	r := &plugin.Runtime{
		Resources:  &syncx.Map[plugin.Resource]{},
		Connection: conn,
		Callback:   &providerCallbacks{},
	}
	raw, err := CreateResource(r, "elixir.packages", map[string]*llx.RawData{
		"path": llx.StringData("/srv/app"),
	})
	require.NoError(t, err)
	pkgs := raw.(*mqlElixirPackages)
	require.NoError(t, pkgs.gatherData())
	require.Len(t, pkgs.List.Data, 5)

	for _, p := range pkgs.List.Data {
		pkg := p.(*mqlElixirPackage)
		require.True(t, pkg.Scope.IsSet(), pkg.Name.Data)
		require.Empty(t, pkg.Scope.Data, pkg.Name.Data)
		require.True(t, pkg.Direct.IsSet(), pkg.Name.Data)
		require.True(t, pkg.Direct.IsNull(), pkg.Name.Data)
	}
}
