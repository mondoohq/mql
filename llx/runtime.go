// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package llx

import (
	"context"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
)

type Runtime interface {
	AssetMRN() string
	Unregister(watcherUID string) error
	CreateResource(name string, args map[string]*Primitive) (Resource, error)
	CloneResource(src Resource, id string, fields []string, args map[string]*Primitive) (Resource, error)
	WatchAndUpdate(resource Resource, field string, watcherUID string, callback func(res any, err error)) error
	Schema() resources.ResourcesSchema
	Close()

	// Recording handlers
	Recording() Recording
	SetRecording(recording Recording) error
	AssetUpdated(asset *inventory.Asset)
}

// ContextRuntime binds provider calls to one query's lifetime without changing
// the shared runtime or requiring existing embedders to implement cancellation.
type ContextRuntime interface {
	WithContext(context.Context) Runtime
}

// AssetRootSource reports the resource that roots the connected asset's tree
// (ADR 031). It is an optional interface, checked by mqlc.NewConfigFrom, so a
// runtime that has no notion of a connection - a mock, an embedder's own - is
// unaffected.
//
// It is read at compile time, which is why the root is a static declaration on
// the provider rather than something the connection answers after connecting:
// content compiled where nothing is connected (a policy bundle built upstream)
// still has to compile, and there `_` degrades to the error it always was.
type AssetRootSource interface {
	// AssetRoot returns the root resource name the query should be bounded by,
	// or "" when the connected provider declares none. This is what the
	// connection reported, so on a Linux host it is the Linux root and not the
	// provider's catch-all.
	AssetRoot() string
	// DeclaredAssetRoot returns the root the provider declares statically. For a
	// provider serving several platforms that is the union of its roots, which
	// is a compile-time receiver rather than a platform, so it is worth telling
	// apart from the effective root: a diagnostic that offers the union as an
	// alternative platform is offering nothing.
	DeclaredAssetRoot() string
}

// AssetResolver resolves a typed asset reference into the root resource of the
// asset it points at (ADR 031). It is an optional interface, type-asserted at
// exec time - the same pattern as TranslationSource - because llx itself can
// never do this: a builtin reaches only its runtime, which has no coordinator
// and cannot connect. Only the host-side runtime that owns the coordinator and
// the recording layer implements it.
type AssetResolver interface {
	// ResolveAssetRoot returns the named root resource of the asset v points
	// at, bound to the runtime that answers it. The returned resource is
	// ordinary in every other way.
	ResolveAssetRoot(v *AssetValue, root string) (Resource, error)
}

// Allows looking up data for assets, based on different asset identifiers.
// If set, Mrn is preferred, followed by PlatformIds, and lastly ConnectionId.
type AssetRecordingLookup struct {
	ConnectionId uint32
	Mrn          string
	PlatformIds  []string
}

type AddDataReq struct {
	// the id of the connection that was used to fetch the data
	ConnectionID uint32
	// optionally identifies the asset this data belongs to. Preferred over
	// ConnectionID when it carries an Mrn or platform ids, because connection
	// ids in a recording that was loaded from disk are not guaranteed to be
	// unique across its assets.
	Lookup AssetRecordingLookup
	// the resource type name
	Resource string
	// the id of the resource as returned by the connection
	ResourceID string
	// the resource field, if specified
	Field string
	// the resource data
	Data *RawData
	// the id of the resource as requested towards the connection
	RequestResourceId string
	// Create marks a request that created the resource from arguments (a
	// query such as `file("/etc/hosts")` or `sshd.config`) rather than one
	// that asked for it by id. The recording then keeps which resource these
	// arguments produced, so a reader that holds only the recording can
	// resolve the same call again.
	Create bool
	// CreateArgs are the arguments of a Create request. Nil or empty for a
	// resource created without arguments.
	CreateArgs map[string]*Primitive
	// CreateOnly limits a Create request to noting what the arguments
	// produced: the resource itself is recorded already.
	CreateOnly bool
}

type Recording interface {
	Save() error
	EnsureAsset(asset *inventory.Asset, provider string, connectionID uint32, conf *inventory.Config)
	AddData(req AddDataReq)
	GetData(lookup AssetRecordingLookup, resource string, resourceId string, field string) (*RawData, bool)
	GetResource(lookup AssetRecordingLookup, resource string, resourceId string) (map[string]*RawData, bool)
	GetAssetData(assetMrn string) (map[string]*ResourceRecording, bool)
	GetAssets() []*inventory.Asset
}
