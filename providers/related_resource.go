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
	"go.mondoo.com/mql/types"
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
				return llx.BindResource(v, r.edgeRuntime(ctx, edge))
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

// edgeRuntime is the runtime that answers the resource a relationship points
// at, connected on first use.
func (r *Runtime) edgeRuntime(ctx context.Context, edge *inventory.AssetRelationship) *relatedRuntime {
	return &relatedRuntime{parent: r, ctx: ctx, edge: edge, connect: func() (*Runtime, error) {
		return r.runtimeForEdge(edge)
	}}
}

// relatedRuntime answers the fields of a resource on another asset. It
// connects that asset the first time a field is read, not when the field that
// returned the resource was read: comparing the value with null, or not
// reading it at all, connects nothing, and a relationship to an asset that
// cannot be reached fails when something is read from it. The runtime it
// connects is owned and cached by the parent, like every runtime reached
// through an `asset<root>` value.
type relatedRuntime struct {
	parent  *Runtime
	ctx     context.Context
	edge    *inventory.AssetRelationship
	connect func() (*Runtime, error)
}

var (
	_ llx.Runtime        = (*relatedRuntime)(nil)
	_ llx.AssetResolver  = (*relatedRuntime)(nil)
	_ llx.ContextRuntime = (*relatedRuntime)(nil)
)

func (p *relatedRuntime) target() (llx.Runtime, error) {
	sub, err := p.connect()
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
	return &relatedRuntime{parent: p.parent, ctx: ctx, edge: p.edge, connect: p.connect}
}

// The other end of a relationship.
//
// Each pair of resource types carries at most one relationship, so the pair
// identifies it. A field of the resource a relationship points at, typed as a
// list of the resource type the relationship starts from, is that
// relationship read from the other end: the resources of that type, on other
// assets, whose stored relationship points at this resource. Nothing is
// stored for it, and nothing in the schema ties it to the forward field.
//
// Only the runtime can answer it, because the records are on the other
// assets, and only where those records are reachable:
//
//   - the assets that reached this one, through the chain of runtimes that
//     resolved into it;
//   - the assets of the recording.
//
// Where no record that points at this resource is reachable, the field is
// left to this asset's provider.

// relatedSource is one resource on another asset whose relationship points at
// a resource of this asset.
type relatedSource struct {
	asset   *inventory.Asset
	id      string
	runtime *relatedRuntime
}

// relatedSources answers a field typed as a list of resources with the
// resources of that type on other assets whose stored relationship points at
// the resource the field is read on. It reports false when the field is not
// such a list, or when no reachable record points at the resource.
func (r *Runtime) relatedSources(ctx context.Context, resource llx.Resource, field string) (any, bool) {
	// Most field reads happen where no other asset is reachable at all, and
	// those pay for nothing but this check.
	if !r.reachesOtherAssets() {
		return nil, false
	}
	schema := r.Schema()
	if schema == nil {
		return nil, false
	}
	info := schema.Lookup(resource.MqlName())
	if info == nil {
		return nil, false
	}
	f := info.Fields[field]
	if f == nil {
		return nil, false
	}
	typ := types.Type(f.Type)
	if len(typ) < 2 || !typ.IsArray() || !typ.Child().IsResource() {
		return nil, false
	}
	self := r.asset()
	if self == nil {
		return nil, false
	}

	sources := r.sourcesPointingAt(ctx, typ.Child().ResourceName(), resource.MqlName(), resource.MqlID(), self)
	if len(sources) == 0 {
		return nil, false
	}
	res := make([]any, len(sources))
	for i, src := range sources {
		res[i] = llx.BindResource(&llx.MockResource{Name: typ.Child().ResourceName(), ID: src.id}, src.runtime)
	}
	return res, true
}

// reachesOtherAssets reports whether the records of any other asset can be
// read from this runtime: it was reached from another asset, or its recording
// holds more than one asset.
func (r *Runtime) reachesOtherAssets() bool {
	r.mu.Lock()
	from := r.resolvedFrom
	r.mu.Unlock()
	if from != nil {
		return true
	}
	multi, ok := r.Recording().(recording.MultiAsset)
	return ok && len(multi.GetAssetRecordings()) > 1
}

// sourcesPointingAt finds the resources of type source, on the assets whose
// records are reachable from this runtime, whose relationship points at the
// resource (targetType, targetID) of self.
func (r *Runtime) sourcesPointingAt(ctx context.Context, source string, targetType string, targetID string, self *inventory.Asset) []relatedSource {
	var res []relatedSource
	seen := func(a *inventory.Asset) bool {
		for _, src := range res {
			if sameAsset(src.asset, a) {
				return true
			}
		}
		return false
	}
	pointsHere := func(a *inventory.Asset) []string {
		var ids []string
		for _, rel := range a.GetRelationships() {
			if rel == nil || !rel.Traversable() || rel.FromResourceType != source || rel.FromResourceId == "" ||
				rel.ResourceType != targetType || rel.ResourceId != targetID || !sameAsset(rel.Asset, self) {
				continue
			}
			ids = append(ids, rel.FromResourceId)
		}
		return ids
	}

	// The assets that reached this one. Their runtimes are connected already.
	r.mu.Lock()
	from := r.resolvedFrom
	r.mu.Unlock()
	for depth := 0; from != nil && depth < maxAssetResolveDepth; depth++ {
		if a := from.asset(); a != nil && !sameAsset(a, self) && !seen(a) {
			rt := from
			for _, id := range pointsHere(a) {
				res = append(res, relatedSource{asset: a, id: id, runtime: &relatedRuntime{
					parent: r, ctx: ctx, connect: func() (*Runtime, error) { return rt, nil },
				}})
			}
		}
		from.mu.Lock()
		next := from.resolvedFrom
		from.mu.Unlock()
		from = next
	}

	// The assets of the recording, connected to their recorded data on first
	// use.
	if multi, ok := r.Recording().(recording.MultiAsset); ok {
		for _, candidate := range multi.GetAssetRecordings() {
			if candidate == nil || candidate.Asset == nil || sameAsset(candidate.Asset, self) || seen(candidate.Asset) {
				continue
			}
			a := candidate.Asset
			for _, id := range pointsHere(a) {
				res = append(res, relatedSource{asset: a, id: id, runtime: &relatedRuntime{
					parent: r, ctx: ctx, connect: func() (*Runtime, error) {
						return r.connectedRuntime("\x00source\x00"+assetIdentity(a), assetLabel(a), func() (*inventory.Asset, error) {
							return mockConnected(a), nil
						})
					},
				}})
			}
		}
	}
	return res
}
