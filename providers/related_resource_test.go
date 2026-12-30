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
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/types"
	"go.uber.org/mock/gomock"
)

// A state asset tied to the configuration it was applied from: the relationship
// starts from the state resource and points at a root module on the
// configuration asset, as the terraform provider stores it.
var (
	configStub  = &inventory.Asset{PlatformIds: []string{"//platformid/config"}}
	stateAsset  = &inventory.Asset{Name: "state", PlatformIds: []string{"//platformid/state"}}
	rootModule  = &llx.MockResource{Name: "terraform.rootModule", ID: "terraform.rootModule/live/prod"}
	stateToRoot = &inventory.AssetRelationship{
		Asset:            configStub,
		ResourceType:     "terraform.rootModule",
		ResourceId:       "terraform.rootModule/live/prod",
		FromResourceType: "terraform.state",
		FromResourceId:   "terraform.state",
	}
)

func tiedState(rels ...*inventory.AssetRelationship) *inventory.Asset {
	a := &inventory.Asset{Name: stateAsset.Name, PlatformIds: stateAsset.PlatformIds}
	a.Relationships = rels
	return a
}

func relatedOf(t *testing.T, value any) *relatedRuntime {
	t.Helper()
	bound, ok := value.(llx.RuntimeBoundResource)
	require.True(t, ok, "the resource has to name the runtime that answers it")
	related, ok := bound.MqlRuntime().(*relatedRuntime)
	require.True(t, ok)
	return related
}

// The provider answers the field with the resource the relationship names;
// the relationship says it lives on another asset. Only that resource, read
// off the resource the relationship starts from, is bound there.
func TestBindRelatedResources(t *testing.T) {
	ctx := context.Background()
	r := runtimeWith(tiedState(stateToRoot))

	t.Run("the resource the relationship points at", func(t *testing.T) {
		got := r.bindRelatedResources(ctx, "terraform.state", "terraform.state", rootModule)
		related := relatedOf(t, got)
		assert.Same(t, stateToRoot, related.edge)
		assert.Equal(t, rootModule.Name, got.(llx.Resource).MqlName())
		assert.Equal(t, rootModule.ID, got.(llx.Resource).MqlID())
	})

	t.Run("in a list", func(t *testing.T) {
		other := &llx.MockResource{Name: "terraform.rootModule", ID: "terraform.rootModule/live/dev"}
		got := r.bindRelatedResources(ctx, "terraform.state", "terraform.state", []any{other, rootModule})
		list := got.([]any)
		assert.Same(t, other, list[0], "a root module no relationship points at stays on this asset")
		relatedOf(t, list[1])
	})

	t.Run("read off another resource", func(t *testing.T) {
		got := r.bindRelatedResources(ctx, "terraform.plan", "terraform.plan", rootModule)
		assert.Same(t, rootModule, got)
	})

	t.Run("another resource of the same type", func(t *testing.T) {
		other := &llx.MockResource{Name: "terraform.rootModule", ID: "terraform.rootModule/."}
		got := r.bindRelatedResources(ctx, "terraform.state", "terraform.state", other)
		assert.Same(t, other, got)
	})

	t.Run("values that are not resources", func(t *testing.T) {
		assert.Equal(t, "live/prod", r.bindRelatedResources(ctx, "terraform.state", "terraform.state", "live/prod"))
		assert.Nil(t, r.bindRelatedResources(ctx, "terraform.state", "terraform.state", nil))
	})

	// Synthetic: a relationship of another kind can name the same resources;
	// it says something else and is not followed.
	t.Run("a relationship that is not traversable", func(t *testing.T) {
		declared := &inventory.AssetRelationship{
			Asset: configStub, ResourceType: stateToRoot.ResourceType, ResourceId: stateToRoot.ResourceId,
			FromResourceType: stateToRoot.FromResourceType, FromResourceId: stateToRoot.FromResourceId,
			Kind: inventory.RelationshipKindDeclares,
		}
		r := runtimeWith(tiedState(declared))
		got := r.bindRelatedResources(ctx, "terraform.state", "terraform.state", rootModule)
		assert.Same(t, rootModule, got)
	})

	// The record on a discovered asset (ADR 030, until v15) has no from
	// resource and points at the asset it hangs off. It is not a source edge.
	t.Run("a record without a from resource", func(t *testing.T) {
		r := runtimeWith(tiedState(anchoredOn(configStub, stateToRoot.ResourceType, stateToRoot.ResourceId)))
		got := r.bindRelatedResources(ctx, "", "", rootModule)
		assert.Same(t, rootModule, got)
		got = r.bindRelatedResources(ctx, "terraform.state", "terraform.state", rootModule)
		assert.Same(t, rootModule, got)
	})

	t.Run("no connected asset", func(t *testing.T) {
		r := &Runtime{recording: recording.Null{}}
		got := r.bindRelatedResources(ctx, "terraform.state", "terraform.state", rootModule)
		assert.Same(t, rootModule, got)
	})
}

// Binding connects nothing. Comparing the value with null, or not reading it
// at all, must not open the other asset.
func TestBindRelatedResourcesConnectsNothing(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockC := NewMockProvidersCoordinator(ctrl)
	mockC.EXPECT().RuntimeFor(gomock.Any(), gomock.Any()).Times(0)

	r := runtimeWith(tiedState(stateToRoot))
	r.coordinator = mockC
	got := r.bindRelatedResources(context.Background(), "terraform.state", "terraform.state", rootModule)
	relatedOf(t, got)
	assert.Empty(t, r.subRuntimes)
}

func TestTargetAssetForEdge(t *testing.T) {
	t.Run("from the recording, by the identity the relationship names", func(t *testing.T) {
		r := runtimeWith(tiedState(stateToRoot),
			recordedAsset("other"),
			recordedAsset("config"),
		)
		target, err := r.targetAssetForEdge(stateToRoot)
		require.NoError(t, err)
		require.NotNil(t, target)
		assert.Equal(t, "config", target.Name)
		assert.Equal(t, []string{"//platformid/config"}, target.PlatformIds)
		require.Len(t, target.Connections, 1)
		assert.Equal(t, "mock", target.Connections[0].Type)
	})

	t.Run("by MRN", func(t *testing.T) {
		const mrn = "//assets.api.mondoo.app/spaces/s/assets/config"
		edge := &inventory.AssetRelationship{
			Asset:        &inventory.Asset{Mrn: mrn},
			ResourceType: stateToRoot.ResourceType, ResourceId: stateToRoot.ResourceId,
			FromResourceType: stateToRoot.FromResourceType, FromResourceId: stateToRoot.FromResourceId,
		}
		recorded := recordedAsset("config")
		recorded.Asset.Mrn = mrn
		recorded.Asset.PlatformIds = nil
		r := runtimeWith(tiedState(edge), recorded)

		target, err := r.targetAssetForEdge(edge)
		require.NoError(t, err)
		assert.Equal(t, mrn, target.Mrn)
	})

	t.Run("two recorded assets with the identity", func(t *testing.T) {
		edge := &inventory.AssetRelationship{
			Asset:        &inventory.Asset{PlatformIds: []string{"//platformid/config", "//platformid/config-again"}},
			ResourceType: stateToRoot.ResourceType, ResourceId: stateToRoot.ResourceId,
			FromResourceType: stateToRoot.FromResourceType, FromResourceId: stateToRoot.FromResourceId,
		}
		r := runtimeWith(tiedState(edge), recordedAsset("config"), recordedAsset("config-again"))

		_, err := r.targetAssetForEdge(edge)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "several recorded assets carry its identity")
	})

	// Not recorded: the provider that owns the resource the relationship
	// starts from is asked how to reach the asset, as for an `asset<root>`
	// value anchored on that resource.
	t.Run("live, from the provider of the from resource", func(t *testing.T) {
		r, mockPlugin := liveRuntime(t, stateToRoot.FromResourceType)
		r.Provider.Connection.Asset = tiedState(stateToRoot)
		mockPlugin.EXPECT().ResolveAsset(gomock.Any()).Times(1).
			DoAndReturn(func(req *plugin.ResolveAssetReq) (*plugin.ResolveAssetRes, error) {
				assert.Equal(t, stateToRoot.FromResourceType, req.ResourceType)
				assert.Equal(t, stateToRoot.FromResourceId, req.ResourceId)
				return &plugin.ResolveAssetRes{Asset: &inventory.Asset{
					PlatformIds: configStub.PlatformIds,
					Connections: []*inventory.Config{{Type: "terraform-hcl"}},
				}}, nil
			})

		target, err := r.targetAssetForEdge(stateToRoot)
		require.NoError(t, err)
		assert.Equal(t, "terraform-hcl", target.Connections[0].Type)
	})

	// A git URL or an MRN names the configuration without a way to reach it.
	t.Run("neither recorded nor reachable", func(t *testing.T) {
		r, mockPlugin := liveRuntime(t, stateToRoot.FromResourceType)
		r.Provider.Connection.Asset = tiedState(stateToRoot)
		mockPlugin.EXPECT().ResolveAsset(gomock.Any()).Times(1).Return(&plugin.ResolveAssetRes{}, nil)

		_, err := r.targetAssetForEdge(stateToRoot)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "cannot reach asset //platformid/config, which is not in the recording")
	})
}

// The fields of the bound resource are answered by the runtime of the other
// asset, which is connected on the first read and then reused. A field typed
// `asset<root>` on the resource the relationship starts from reaches the same
// runtime, because a reader takes the source's edge when there is one.
func TestRelatedRuntimeAnswersOnTheOtherAsset(t *testing.T) {
	ctrl := gomock.NewController(t)
	mockC := NewMockProvidersCoordinator(ctrl)
	mockSchema := NewMockResourcesSchema(ctrl)
	mockPlugin := NewMockProviderPlugin(ctrl)

	r := runtimeWith(tiedState(stateToRoot), recordedAsset("config"))
	r.coordinator = mockC

	const providerID = "go.mondoo.com/mql/providers/terraform"
	connected := &ConnectedProvider{
		Instance:   &RunningProvider{ID: providerID, Name: "terraform", Plugin: mockPlugin},
		Connection: &plugin.ConnectRes{Id: 3, Asset: &inventory.Asset{Name: "config", PlatformIds: configStub.PlatformIds}},
	}
	sub := &Runtime{
		coordinator: mockC,
		recording:   recording.Null{},
		Provider:    connected,
		providers:   map[string]*ConnectedProvider{providerID: connected},
	}

	var connectedTo *inventory.Asset
	mockC.EXPECT().RuntimeFor(gomock.Any(), r).Times(1).
		DoAndReturn(func(asset *inventory.Asset, parent *Runtime) (*Runtime, error) {
			connectedTo = asset
			return sub, nil
		})
	mockC.EXPECT().Schema().AnyTimes().Return(mockSchema)
	mockSchema.EXPECT().Lookup("terraform.rootModule").AnyTimes().Return(&resources.ResourceInfo{
		Id: "terraform.rootModule", Name: "terraform.rootModule", Provider: providerID,
		Fields: map[string]*resources.Field{
			"dir": {Name: "dir", Type: string(types.String), Provider: providerID},
		},
	})
	mockPlugin.EXPECT().GetData(gomock.Any()).Times(1).
		DoAndReturn(func(req *plugin.DataReq) (*plugin.DataRes, error) {
			assert.Equal(t, uint32(3), req.Connection, "asked on the other asset's connection")
			assert.Equal(t, rootModule.Name, req.Resource)
			assert.Equal(t, rootModule.ID, req.ResourceId)
			assert.Equal(t, "dir", req.Field)
			return &plugin.DataRes{Data: llx.StringPrimitive("live/prod")}, nil
		})

	bound := r.bindRelatedResources(context.Background(), "terraform.state", "terraform.state", rootModule).(llx.RuntimeBoundResource)
	var got any
	require.NoError(t, bound.MqlRuntime().WatchAndUpdate(bound, "dir", "w", func(res any, err error) {
		require.NoError(t, err)
		got = res
	}))
	assert.Equal(t, "live/prod", got)
	assert.Equal(t, "config", connectedTo.Name)
	assert.Equal(t, "mock", connectedTo.Connections[0].Type, "connected from the recording")
	assert.Equal(t, []*Runtime{sub}, r.subRuntimes, "the parent owns the runtime it opened")

	anchored, err := r.runtimeForAnchor(&llx.AssetValue{ResourceType: "terraform.state", ResourceId: "terraform.state"})
	require.NoError(t, err)
	assert.Same(t, sub, anchored, "hclSource reaches the asset through the same relationship")
}

// The record on the source asset wins over the record on the discovered
// asset, which is kept only for recordings and clients from before it.
func TestSourceEdge(t *testing.T) {
	t.Run("one relationship", func(t *testing.T) {
		r := runtimeWith(tiedState(stateToRoot))
		assert.Same(t, stateToRoot, r.sourceEdge("terraform.state", "terraform.state"))
		assert.Nil(t, r.sourceEdge("terraform.plan", "terraform.plan"))
	})

	t.Run("several to different assets", func(t *testing.T) {
		other := &inventory.AssetRelationship{
			Asset:        &inventory.Asset{PlatformIds: []string{"//platformid/elsewhere"}},
			ResourceType: "terraform.rootModule", ResourceId: "terraform.rootModule/.",
			FromResourceType: "terraform.state", FromResourceId: "terraform.state",
		}
		r := runtimeWith(tiedState(stateToRoot, other))
		assert.Nil(t, r.sourceEdge("terraform.state", "terraform.state"), "ambiguous, so the record on the other asset decides")
	})
}
