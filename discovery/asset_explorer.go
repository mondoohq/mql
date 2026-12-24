// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package discovery

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/cli/execruntime"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers"
	inventory "go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/inventory/manager"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/utils/slicesx"
)

// ErrDuplicateAsset is returned by Connect when the asset is a duplicate
// of an already-connected asset (detected via platform ID dedup or by the
// coordinator's connection tracking).
var ErrDuplicateAsset = errors.New("duplicate asset")

// ErrNoMatch is returned by Connect when the provider reported that the target
// is not its own (plugin.ErrNoMatch, ADR 045). Like ErrDuplicateAsset it is not
// a failure to report when it happens to a *child*: whatever emitted the child
// already decided, and recording it would attribute that judgement to the user.
//
// A distinct sentinel rather than reusing ErrDuplicateAsset, because "the
// folder holds no Terraform" and "we already connected this asset" are
// different things to say. A no-match on a *root* asset stays a reported error:
// there the user named that connector for that path, and swallowing it would
// produce a scan that succeeded having connected to nothing.
var ErrNoMatch = errors.New("target does not match the connector")

// AssetState represents the lifecycle state of a tracked asset.
type AssetState int

const (
	// AssetDiscovered means the asset is known but has no active connection.
	AssetDiscovered AssetState = iota
	// AssetConnected means the asset has a live runtime/connection.
	AssetConnected
	// AssetClosed means the asset's connection has been explicitly closed.
	// This is a terminal state — closed assets cannot be reconnected.
	AssetClosed
	// AssetConnecting means Connect is creating the asset's runtime. It is
	// neither Discovered nor Connected: no one else connects it, and no one
	// closes a runtime it does not have yet.
	AssetConnecting
)

// TrackedAsset holds a discovered asset along with its lifecycle state and
// tree relationships. Callers receive pointers to TrackedAsset and pass them
// back to AssetExplorer methods.
type TrackedAsset struct {
	Asset    *inventory.Asset
	Runtime  *providers.Runtime // nil when Discovered or Closed
	State    AssetState
	Parent   *TrackedAsset   // nil for root assets
	Children []*TrackedAsset // populated when this asset is Connected
}

// Display implements the SelectableItem interface from cli/components,
// allowing TrackedAsset to be used directly with components.Select.
func (t *TrackedAsset) Display() string {
	return t.Asset.HumanName()
}

// AssetExplorerConfig holds configuration for creating a new AssetExplorer.
type AssetExplorerConfig struct {
	Inventory *inventory.Inventory
	Upstream  *upstream.UpstreamConfig
	Recording llx.Recording
}

// AssetExplorer provides lazy, caller-driven asset discovery. It discovers
// one level at a time and lets the caller control which assets to connect
// to and when to release connections.
type AssetExplorer struct {
	mu sync.Mutex

	// closeRuntime closes the runtime of an asset. It is only set by tests,
	// to stand in for a provider that is slow to disconnect.
	closeRuntime func(*providers.Runtime)
	// createRuntime creates and connects the runtime of an asset. It is only
	// set by tests, to stand in for a provider that is slow to connect.
	createRuntime func(*inventory.Asset) (*AssetWithRuntime, error)

	allAssets []*TrackedAsset

	// seenPlatformIDs records every platform ID encountered during discovery
	// and connection. Enables O(1) child-dedup checks without scanning allAssets,
	// and remains valid after closed assets have their data released.
	seenPlatformIDs map[string]struct{}

	upstream      *upstream.UpstreamConfig
	recording     llx.Recording
	features      []byte
	runtimeLabels map[string]string
	// discoveredCategory is the category discovered assets get; see
	// discoveredAssetCategory.
	discoveredCategory inventory.AssetCategory
	rootAssets         []*inventory.Asset // original root assets, for prepareAsset
	errors             []*AssetWithError
}

// NewAssetExplorer creates an AssetExplorer, connects to the root asset(s) in
// the inventory, and discovers their immediate children. It does NOT recurse
// beyond the first level. Root assets with platform IDs are returned as
// Connected; their children are added as Discovered.
func NewAssetExplorer(ctx context.Context, cfg AssetExplorerConfig) (*AssetExplorer, error) {
	im, err := manager.NewManager(manager.WithInventory(cfg.Inventory, providers.DefaultRuntime()))
	if err != nil {
		return nil, errors.New("failed to resolve inventory for connection: " + err.Error())
	}
	invAssets := im.GetAssets()
	if len(invAssets) == 0 {
		return nil, errors.New("could not find an asset that we can connect to")
	}

	runtimeEnv := execruntime.Detect()
	runtimeLabels := discoveredRuntimeLabels(runtimeEnv, cfg.Inventory.Spec.Assets[0])
	discoveredCategory := discoveredAssetCategory(runtimeEnv, cfg.Inventory.Spec.Assets[0].Category)

	e := &AssetExplorer{
		upstream:  cfg.Upstream,
		recording: cfg.Recording,
		// Carry the context's mql features (which include platform/server-activated
		// ones) into every asset connection, unioned with the local
		// cli/config.Features global. Without this, connection-level features
		// present only on the context never reach the provider.
		features:           []byte(mql.GetFeatures(ctx)),
		runtimeLabels:      runtimeLabels,
		discoveredCategory: discoveredCategory,
		seenPlatformIDs:    make(map[string]struct{}),
	}

	for _, rootAsset := range invAssets {
		resolvedRootAsset, err := im.ResolveAsset(rootAsset)
		if err != nil {
			return nil, err
		}

		awr, err := createRuntimeForAsset(resolvedRootAsset, cfg.Upstream, cfg.Recording, e.features)
		if err != nil {
			log.Error().Err(err).Str("asset", resolvedRootAsset.Name).Msg("unable to create runtime for asset")
			e.errors = append(e.errors, &AssetWithError{Asset: resolvedRootAsset, Err: err})
			continue
		}
		// createRuntimeForAsset returns nil when an earlier asset is connected
		// under the MRN or one of the platform IDs of this one. Unlike a
		// duplicate child, this asset was asked for, so it is reported.
		if awr == nil {
			log.Warn().Str("asset", resolvedRootAsset.Name).Msg("skipping asset, it is already connected")
			e.errors = append(e.errors, &AssetWithError{Asset: resolvedRootAsset, Err: ErrDuplicateAsset})
			continue
		}

		resolvedRootAsset = awr.Asset

		tracked := &TrackedAsset{
			Asset:   resolvedRootAsset,
			Runtime: awr.Runtime,
			State:   AssetConnected,
		}

		if len(resolvedRootAsset.PlatformIds) > 0 {
			prepareAsset(resolvedRootAsset, resolvedRootAsset, runtimeLabels, resolvedRootAsset.Category)
		}

		e.allAssets = append(e.allAssets, tracked)
		e.rootAssets = append(e.rootAssets, resolvedRootAsset)
		for _, id := range resolvedRootAsset.PlatformIds {
			e.seenPlatformIDs[id] = struct{}{}
		}

		// Discover immediate children from the root's connection inventory
		e.discoverChildren(tracked)
	}

	return e, nil
}

// Discovered returns all assets in the Discovered state.
func (e *AssetExplorer) Discovered() []*TrackedAsset {
	e.mu.Lock()
	defer e.mu.Unlock()

	var result []*TrackedAsset
	for _, a := range e.allAssets {
		if a.State == AssetDiscovered {
			result = append(result, a)
		}
	}
	return result
}

// Connected returns all assets with live connections.
func (e *AssetExplorer) Connected() []*TrackedAsset {
	e.mu.Lock()
	defer e.mu.Unlock()

	var result []*TrackedAsset
	for _, a := range e.allAssets {
		if a.State == AssetConnected {
			result = append(result, a)
		}
	}
	return result
}

// Connect connects to a tracked asset, creating its runtime and discovering
// its immediate children. Returns the connected asset (whose Children field
// is populated with any newly discovered children).
//
// If the asset is already Connected, this is a no-op returning existing state.
// Closed assets cannot be reconnected — Connect returns an error.
//
// Returns ErrDuplicateAsset if the asset is a duplicate of an already-connected
// asset (either detected by the coordinator or by platform ID dedup). In this
// case the asset's runtime is closed and its state is set to AssetClosed.
func (e *AssetExplorer) Connect(asset *TrackedAsset) (*TrackedAsset, error) {
	// The runtimes dedup evicts are closed after the lock is released, as in
	// CloseAsset. Deferred before the unlock, this runs after it.
	var evicted []*providers.Runtime
	defer func() {
		for _, runtime := range evicted {
			e.close(runtime)
		}
	}()

	e.mu.Lock()
	if !e.isKnown(asset) {
		e.mu.Unlock()
		return nil, fmt.Errorf("asset %q is not tracked by this explorer", asset.Asset.GetName())
	}

	switch asset.State {
	case AssetConnected:
		e.mu.Unlock()
		return asset, nil
	case AssetClosed:
		e.mu.Unlock()
		return nil, fmt.Errorf("asset %q has been closed and cannot be reconnected", asset.Asset.GetName())
	case AssetConnecting:
		e.mu.Unlock()
		return nil, fmt.Errorf("asset %q is already being connected", asset.Asset.GetName())
	}
	asset.State = AssetConnecting
	e.mu.Unlock()

	// Connecting waits for the provider, so it is done without the lock:
	// meanwhile assets that finished scanning close, and the explorer
	// answers. The asset is Connecting, which keeps everyone else off it.
	awr, err := e.create(asset.Asset)

	e.mu.Lock()
	defer e.mu.Unlock()

	// Shutdown closed the asset while it connected. What it connected to is
	// closed as well, after the lock is released.
	if asset.State == AssetClosed {
		if awr != nil && awr.Runtime != nil {
			evicted = append(evicted, awr.Runtime)
		}
		return nil, fmt.Errorf("asset %q was closed while it connected", asset.Asset.GetName())
	}
	asset.State = AssetDiscovered

	if err != nil {
		// A child a peer provider does not want is not an error the user needs
		// to see; every other failure is.
		if !errors.Is(err, ErrNoMatch) {
			e.errors = append(e.errors, &AssetWithError{Asset: asset.Asset, Err: err})
		}
		return nil, err
	}

	// createRuntimeForAsset returns nil when the coordinator detects a duplicate connection
	if awr == nil {
		return nil, fmt.Errorf("asset %q: %w", asset.Asset.GetName(), ErrDuplicateAsset)
	}

	asset.Asset = awr.Asset
	asset.Runtime = awr.Runtime
	asset.State = AssetConnected

	// Run dedup: if this newly connected asset's platform IDs conflict with
	// an already-connected asset, handle subset/superset logic.
	if len(asset.Asset.PlatformIds) > 0 {
		rootAsset := e.findRootAsset(asset)
		prepareAsset(asset.Asset, rootAsset, e.runtimeLabels, e.discoveredCategory)
		var duplicate bool
		duplicate, evicted = e.dedup(asset)
		if duplicate {
			return nil, fmt.Errorf("asset %q: %w", asset.Asset.GetName(), ErrDuplicateAsset)
		}
		for _, id := range asset.Asset.PlatformIds {
			e.seenPlatformIDs[id] = struct{}{}
		}
	}

	e.discoverChildren(asset)

	return asset, nil
}

// CloseAsset disposes the connection for a specific asset and breaks
// inter-asset reference chains so the GC can reclaim memory from completed
// subtrees. The caller is responsible for closing all connections, including
// gateway assets that were connected just to discover children.
func (e *AssetExplorer) CloseAsset(asset *TrackedAsset) error {
	e.mu.Lock()

	if !e.isKnown(asset) {
		e.mu.Unlock()
		return fmt.Errorf("asset %q is not tracked by this explorer", asset.Asset.GetName())
	}

	if asset.State != AssetConnected {
		e.mu.Unlock()
		return fmt.Errorf("asset %q is not connected (state: %d)", asset.Asset.GetName(), asset.State)
	}

	runtime := asset.Runtime
	asset.Runtime = nil
	asset.State = AssetClosed

	// Break bidirectional reference chains between TrackedAsset nodes so
	// completed subtrees become GC-eligible without waiting for the entire
	// scan to finish. seenPlatformIDs preserves dedup state independently.
	asset.Children = nil
	asset.Parent = nil
	e.mu.Unlock()

	// Closing the runtime waits for its provider, so it is done after the
	// lock is released: the asset is already closed as far as the explorer is
	// concerned. Under the lock, every asset that finished scanning waited
	// for the one before it to disconnect, and so did the next Connect.
	e.close(runtime)

	return nil
}

// create creates and connects the runtime of an asset.
func (e *AssetExplorer) create(asset *inventory.Asset) (*AssetWithRuntime, error) {
	if e.createRuntime != nil {
		return e.createRuntime(asset)
	}
	return createRuntimeForAsset(asset, e.upstream, e.recording, e.features)
}

// close closes a runtime, if there is one. It must not be called with e.mu
// held: closing waits for the provider.
func (e *AssetExplorer) close(runtime *providers.Runtime) {
	switch {
	case runtime == nil:
	case e.closeRuntime != nil:
		e.closeRuntime(runtime)
	default:
		runtime.Close()
	}
}

// Errors returns all connection/discovery errors encountered so far.
func (e *AssetExplorer) Errors() []*AssetWithError {
	e.mu.Lock()
	defer e.mu.Unlock()

	result := make([]*AssetWithError, len(e.errors))
	copy(result, e.errors)
	return result
}

// Shutdown closes all connected assets and releases all resources.
// After Shutdown the AssetExplorer should not be used.
func (e *AssetExplorer) Shutdown() {
	e.mu.Lock()
	var runtimes []*providers.Runtime
	for _, a := range e.allAssets {
		switch a.State {
		case AssetConnected:
			if a.Runtime != nil {
				runtimes = append(runtimes, a.Runtime)
			}
			a.Runtime = nil
			a.State = AssetClosed
		case AssetConnecting:
			// Connect closes what it connected to when it finds the asset
			// closed.
			a.State = AssetClosed
		}
	}
	e.mu.Unlock()

	// As in CloseAsset: the runtimes are closed outside the lock.
	for _, runtime := range runtimes {
		e.close(runtime)
	}
}

// discoverChildren extracts child assets from a connected asset's inventory
// and adds them as Discovered. Must be called with e.mu held.
func (e *AssetExplorer) discoverChildren(parent *TrackedAsset) {
	if parent.Runtime == nil || parent.Runtime.Provider.Connection == nil {
		return
	}
	inv := parent.Runtime.Provider.Connection.Inventory
	if inv == nil || inv.Spec == nil {
		return
	}

	for _, childAsset := range inv.Spec.Assets {
		// Skip children whose platform IDs are already tracked (simple dedup)
		if len(childAsset.PlatformIds) > 0 && e.hasPlatformID(childAsset.PlatformIds) {
			continue
		}

		// What an asset discovers lies within the root the asset was scanned
		// from, so a child the provider gave no context config of its own is
		// governed by its parent's, at the parent's path (cnspec ADR-0006).
		if childAsset.ContextConfig == nil && parent.Asset.GetContextConfig() != nil {
			childAsset.ContextConfig = parent.Asset.ContextConfig.CloneVT()
		}

		child := &TrackedAsset{
			Asset:  childAsset,
			State:  AssetDiscovered,
			Parent: parent,
		}
		e.allAssets = append(e.allAssets, child)
		parent.Children = append(parent.Children, child)
		for _, id := range childAsset.PlatformIds {
			e.seenPlatformIDs[id] = struct{}{}
		}
	}
}

// dedup checks if the given asset's platform IDs conflict with any other
// connected asset. Applies subset/superset eviction logic.
// Returns true if the given asset was evicted (closed as a duplicate).
// Must be called with e.mu held.
//
// The runtimes of the assets it closes are returned, not closed: closing
// waits for the provider, and the caller closes them once e.mu is released.
func (e *AssetExplorer) dedup(asset *TrackedAsset) (duplicate bool, evicted []*providers.Runtime) {
	if len(asset.Asset.PlatformIds) == 0 {
		return false, nil
	}

	// Check if the new asset is a subset of an existing asset → evict new
	for _, existing := range e.allAssets {
		if existing == asset || existing.State != AssetConnected {
			continue
		}
		if len(existing.Asset.PlatformIds) == 0 {
			continue
		}
		if slicesx.IsSubsetOf(asset.Asset.PlatformIds, existing.Asset.PlatformIds) {
			log.Debug().Str("asset", asset.Asset.Name).Strs("platform-ids", asset.Asset.PlatformIds).
				Msg("asset-explorer> closing duplicate asset (subset of existing)")
			if asset.Runtime != nil {
				evicted = append(evicted, asset.Runtime)
			}
			asset.Runtime = nil
			asset.State = AssetClosed
			return true, evicted
		}
	}

	// Evict existing connected assets that are subsets of the new asset
	for _, existing := range e.allAssets {
		if existing == asset || existing.State != AssetConnected {
			continue
		}
		if existing.Asset == nil || len(existing.Asset.PlatformIds) == 0 {
			continue
		}
		if slicesx.IsSubsetOf(existing.Asset.PlatformIds, asset.Asset.PlatformIds) {
			log.Debug().Str("asset", existing.Asset.Name).Strs("platform-ids", existing.Asset.PlatformIds).
				Msg("asset-explorer> evicting asset (subset of new asset)")
			if existing.Runtime != nil {
				evicted = append(evicted, existing.Runtime)
			}
			existing.Runtime = nil
			existing.State = AssetClosed
			existing.Children = nil
			existing.Parent = nil
		}
	}
	return false, evicted
}

// isKnown returns true if the given TrackedAsset pointer is tracked by this explorer.
// Must be called with e.mu held.
func (e *AssetExplorer) isKnown(asset *TrackedAsset) bool {
	return slices.Contains(e.allAssets, asset)
}

// hasPlatformID returns true if any of the given platform IDs have already
// been seen (discovered or connected). Uses the seenPlatformIDs index for
// O(1) lookups instead of scanning allAssets. Must be called with e.mu held.
func (e *AssetExplorer) hasPlatformID(ids []string) bool {
	for _, id := range ids {
		if _, ok := e.seenPlatformIDs[id]; ok {
			return true
		}
	}
	return false
}

// findRootAsset walks up the parent chain to find the root asset for
// prepareAsset labeling. Must be called with e.mu held.
func (e *AssetExplorer) findRootAsset(asset *TrackedAsset) *inventory.Asset {
	current := asset
	for current.Parent != nil {
		current = current.Parent
	}
	return current.Asset
}
