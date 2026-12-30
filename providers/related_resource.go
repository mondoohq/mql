// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"context"
	"strings"

	"github.com/cockroachdb/errors"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/recording"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
)

// A resource on another asset (ADR 030, ADR 031).
//
// A relationship stored on an asset can name a resource at each end: the
// resource on this asset it starts from (from_resource_type, from_resource_id)
// and the resource on the other asset it points at (resource_type,
// resource_id). A field of the resource it starts from can return the resource
// it points at. Its type in the schema is that resource's type, and nothing in
// the schema says it lives elsewhere: the provider answers the field with a
// reference to the target resource, by the type and id the relationship
// stores, and the runtime reads the relationship to learn that the resource is
// on another asset. The resource is then bound to the runtime of that asset,
// so every field read off it is answered there.
//
// The relationship is the only place this is stored. A value that names a
// resource no relationship of this asset points at is an ordinary value of
// this asset.

// relatedEdges returns the relationships of the connected asset that start
// from the given resource and point at a resource on another asset.
func (r *Runtime) relatedEdges(resourceType string, resourceID string) []*inventory.AssetRelationship {
	asset := r.asset()
	if asset == nil || len(asset.Relationships) == 0 {
		return nil
	}
	var res []*inventory.AssetRelationship
	for _, rel := range asset.Relationships {
		if rel == nil || !rel.Traversable() || rel.Asset == nil || rel.ResourceType == "" || rel.FromResourceType == "" ||
			rel.FromResourceType != resourceType || rel.FromResourceId != resourceID {
			continue
		}
		res = append(res, rel)
	}
	return res
}

// bindRelatedResources binds every resource in value that a relationship of
// this asset points at, starting from the resource the value was read on, to
// the runtime of the asset that holds it. Anything else is returned as it is.
func (r *Runtime) bindRelatedResources(ctx context.Context, resourceType string, resourceID string, value any) any {
	switch value.(type) {
	case llx.Resource, []any:
	default:
		return value
	}
	edges := r.relatedEdges(resourceType, resourceID)
	if len(edges) == 0 {
		return value
	}
	return r.bindToEdges(ctx, edges, value)
}

func (r *Runtime) bindToEdges(ctx context.Context, edges []*inventory.AssetRelationship, value any) any {
	switch v := value.(type) {
	case llx.Resource:
		if _, ok := v.(llx.RuntimeBoundResource); ok {
			return v
		}
		for _, edge := range edges {
			if v.MqlName() == edge.ResourceType && v.MqlID() == edge.ResourceId {
				return llx.BindResource(v, &relatedRuntime{parent: r, ctx: ctx, edge: edge})
			}
		}
		return v
	case []any:
		res := make([]any, len(v))
		for i := range v {
			res[i] = r.bindToEdges(ctx, edges, v[i])
		}
		return res
	default:
		return v
	}
}

// sourceEdge returns the one relationship of the connected asset that starts
// from the given resource, or nil when there is none or when several point at
// different assets. A reader takes the source's edge when there is one (ADR
// 030), and falls back to the record on the other asset.
func (r *Runtime) sourceEdge(resourceType string, resourceID string) *inventory.AssetRelationship {
	edges := r.relatedEdges(resourceType, resourceID)
	if len(edges) == 0 {
		return nil
	}
	for _, edge := range edges[1:] {
		if !sameAsset(edge.Asset, edges[0].Asset) {
			return nil
		}
	}
	return edges[0]
}

// runtimeForEdge returns the runtime of the asset a relationship points at,
// connecting it on first use. Every relationship to the same asset from the
// same resource shares it.
func (r *Runtime) runtimeForEdge(edge *inventory.AssetRelationship) (*Runtime, error) {
	key := edge.FromResourceType + "\x00" + edge.FromResourceId + "\x00" + assetIdentity(edge.Asset)
	return r.connectedRuntime(key, assetLabel(edge.Asset), func() (*inventory.Asset, error) {
		return r.targetAssetForEdge(edge)
	})
}

// targetAssetForEdge finds the asset a relationship points at: in the
// recording first, by the identity the relationship names it with, and
// otherwise by asking the provider that owns the resource the relationship
// starts from how to reach it.
func (r *Runtime) targetAssetForEdge(edge *inventory.AssetRelationship) (*inventory.Asset, error) {
	target, err := r.recordedAsset(edge.Asset)
	if err != nil || target != nil {
		return target, err
	}

	target, err = r.liveTargetForAnchor(&llx.AssetValue{ResourceType: edge.FromResourceType, ResourceId: edge.FromResourceId})
	if err != nil {
		return nil, errors.Wrap(err, "cannot reach asset "+assetLabel(edge.Asset)+", which is not in the recording")
	}
	return target, nil
}

// recordedAsset finds the asset a stub names in the recording and returns it
// with a mock connection, which connects it to its recorded data. Returns nil
// and no error when the recording does not hold it.
func (r *Runtime) recordedAsset(stub *inventory.Asset) (*inventory.Asset, error) {
	multi, ok := r.Recording().(recording.MultiAsset)
	if !ok || stub == nil {
		return nil, nil
	}
	var found *inventory.Asset
	for _, candidate := range multi.GetAssetRecordings() {
		if candidate == nil || candidate.Asset == nil || !sameAsset(stub, candidate.Asset) {
			continue
		}
		if found != nil && !sameAsset(found, candidate.Asset) {
			return nil, errors.New("cannot resolve asset " + assetLabel(stub) + ": several recorded assets carry its identity")
		}
		found = candidate.Asset
	}
	if found == nil {
		return nil, nil
	}
	return mockConnected(found), nil
}

// mockConnected is a recorded asset with a mock connection. The mock provider
// looks the asset up in the recording the parent already holds and mock-
// connects the provider that owns it.
func mockConnected(target *inventory.Asset) *inventory.Asset {
	return &inventory.Asset{
		Name:        target.Name,
		Mrn:         target.Mrn,
		PlatformIds: target.PlatformIds,
		Connections: []*inventory.Config{{
			Type: "mock",
		}},
	}
}

// assetIdentity is what a stub is identified by, for a cache key.
func assetIdentity(a *inventory.Asset) string {
	if a == nil {
		return ""
	}
	if a.Mrn != "" {
		return a.Mrn
	}
	return strings.Join(a.PlatformIds, "\x00")
}

// relatedRuntime answers the fields of a resource on another asset. It
// connects that asset the first time a field is read, not when the field that
// returned the resource was read: comparing the value with null, or not
// reading it at all, connects nothing, and a relationship to an asset that
// cannot be reached fails when something is read from it. The runtime it
// connects is owned and cached by the parent, like every runtime reached
// through an `asset<root>` value.
type relatedRuntime struct {
	parent *Runtime
	ctx    context.Context
	edge   *inventory.AssetRelationship
}

var (
	_ llx.Runtime        = (*relatedRuntime)(nil)
	_ llx.AssetResolver  = (*relatedRuntime)(nil)
	_ llx.ContextRuntime = (*relatedRuntime)(nil)
)

func (p *relatedRuntime) target() (llx.Runtime, error) {
	sub, err := p.parent.runtimeForEdge(p.edge)
	if err != nil {
		return nil, err
	}
	if p.ctx != nil {
		return sub.WithContext(p.ctx), nil
	}
	return sub, nil
}

func (p *relatedRuntime) AssetMRN() string {
	rt, err := p.target()
	if err != nil {
		return ""
	}
	return rt.AssetMRN()
}

func (p *relatedRuntime) Unregister(watcherUID string) error {
	return nil
}

func (p *relatedRuntime) CreateResource(name string, args map[string]*llx.Primitive) (llx.Resource, error) {
	rt, err := p.target()
	if err != nil {
		return nil, err
	}
	return rt.CreateResource(name, args)
}

func (p *relatedRuntime) CloneResource(src llx.Resource, id string, fields []string, args map[string]*llx.Primitive) (llx.Resource, error) {
	rt, err := p.target()
	if err != nil {
		return nil, err
	}
	return rt.CloneResource(src, id, fields, args)
}

func (p *relatedRuntime) WatchAndUpdate(resource llx.Resource, field string, watcherUID string, callback func(res any, err error)) error {
	rt, err := p.target()
	if err != nil {
		return err
	}
	return rt.WatchAndUpdate(resource, field, watcherUID, callback)
}

// Schema is the coordinator's, which holds every installed provider's
// resources, so it needs no connection.
func (p *relatedRuntime) Schema() resources.ResourcesSchema {
	return p.parent.Schema()
}

// Close does nothing: the parent owns the runtime this one connects.
func (p *relatedRuntime) Close() {}

func (p *relatedRuntime) Recording() llx.Recording {
	return p.parent.Recording()
}

func (p *relatedRuntime) SetRecording(recording llx.Recording) error {
	return errors.New("cannot set the recording of a runtime reached through a relationship")
}

func (p *relatedRuntime) AssetUpdated(asset *inventory.Asset) {}

func (p *relatedRuntime) ResolveAssetRoot(v *llx.AssetValue, root string) (llx.Resource, error) {
	rt, err := p.target()
	if err != nil {
		return nil, err
	}
	resolver, ok := rt.(llx.AssetResolver)
	if !ok {
		return nil, errors.New("cannot resolve into asset " + anchorLabel(v) + ": this runtime cannot reach other assets")
	}
	return resolver.ResolveAssetRoot(v, root)
}

func (p *relatedRuntime) WithContext(ctx context.Context) llx.Runtime {
	return &relatedRuntime{parent: p.parent, ctx: ctx, edge: p.edge}
}
