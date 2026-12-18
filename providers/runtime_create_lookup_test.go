// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/recording"
)

// Every create call leaves an entry in the recording that says which resource
// its arguments produced, also when an earlier call recorded the resource.
func TestRuntimeCreateResourceRecordsItsArguments(t *testing.T) {
	// The provider resolves a call without arguments to its default instance,
	// and a call with a path to the instance of that path.
	provider := &queryContextProvider{
		read: func(_ context.Context, req *plugin.DataReq) (*plugin.DataRes, error) {
			id := "/default"
			if path, ok := req.Args["path"]; ok {
				id = string(path.Value)
			}
			return &plugin.DataRes{Data: llx.ResourceData(&llx.MockResource{Name: "probe", ID: id}, "probe").Result().Data}, nil
		},
	}
	runtime := runtimeWithContextProvider(t, provider)
	asset := &inventory.Asset{Mrn: "asset-1", Platform: &inventory.Platform{Name: "probe"}, Connections: []*inventory.Config{{Type: "local", Id: 1}}}
	rec := recording.NewWithAsset(asset)
	rec.EnsureAsset(asset, BuiltinCoreID, 1, asset.Connections[0])
	require.NoError(t, runtime.SetRecording(rec))

	create := func(args map[string]*llx.Primitive) string {
		res, err := runtime.CreateResource("probe", args)
		require.NoError(t, err)
		return res.MqlID()
	}
	require.Equal(t, "/default", create(nil))
	require.Equal(t, "/other", create(map[string]*llx.Primitive{"path": llx.StringPrimitive("/other")}))
	// The same resource as the first call, named by its path: the resource is
	// recorded already, and the call still gets its entry.
	require.Equal(t, "/default", create(map[string]*llx.Primitive{"path": llx.StringPrimitive("/default")}))

	const sep = "\x1e"
	lookups := rec.GetAssetRecordings()[0].IdsLookup
	assert.Equal(t, "/default", lookups["probe"+sep+sep])
	assert.Equal(t, "/other", lookups["probe"+sep+sep+"path=s6:/other"])
	assert.Equal(t, "/default", lookups["probe"+sep+sep+"path=s8:/default"])
	// The lookup by requested id is as before: written when a resource is
	// new, for a request without an id.
	assert.Equal(t, "/other", lookups["probe"+sep])
}
