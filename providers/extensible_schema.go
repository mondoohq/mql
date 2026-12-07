// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"maps"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
)

type ExtensibleSchema interface {
	Add(name string, schema resources.ResourcesSchema)
}

type extensibleSchema struct {
	// Note: this object is re-created every time we refresh. It is treated
	// as unsafe and may be returned to concurrent processes for reading.
	// Thus, its contents are read-only and may only be replaced entirely.
	roAggregate resources.Schema
	// These are all individual schemas that have been added (not their aggregate)
	loaded map[string]resources.ResourcesSchema
	// The schemas that go into the aggregate first, in this order. Every
	// other schema follows, sorted by its name (see unsafeAggregationOrder).
	prioritization []string
	lastRefreshed  int64
	// checkedInstall is the LastProviderInstall generation at which the loaded
	// schemas were last compared with the installed provider versions.
	checkedInstall int64
	coordinator    ProvidersCoordinator
	sync           sync.Mutex
	// version counts how often the aggregate was replaced. Two reads with the
	// same version saw the same schema.
	version atomic.Uint64
}

// SchemaVersion identifies the schema's current content: the object, and how
// often its aggregate was replaced. A compile of the same query against the
// same version gives the same code, which is what mqlc's compile cache uses.
func (x *extensibleSchema) SchemaVersion() (uintptr, uint64) {
	return reflect.ValueOf(x).Pointer(), x.version.Load()
}

func newExtensibleSchema() extensibleSchema {
	return extensibleSchema{
		roAggregate: resources.Schema{
			Resources:        map[string]*resources.ResourceInfo{},
			ProviderVersions: map[string]string{},
		},
		loaded: map[string]resources.ResourcesSchema{},
		// Core first, then the os provider: it is the provider that most
		// assets have, so a name that os and another provider both define
		// resolves to os.
		prioritization: append([]string{BuiltinCoreID}, DefaultOsIDs...),
		checkedInstall: LastProviderInstall,
	}
}

func (x *extensibleSchema) Add(name string, schema resources.ResourcesSchema) {
	x.sync.Lock()
	defer x.sync.Unlock()

	// Adding the schema that is already there under that name changes
	// nothing, and rebuilding the aggregate for it is not free: it is every
	// resource of every loaded provider, copied. A builtin provider is
	// "started" again for every runtime that asks for it, with the same schema
	// object each time, so a scan of many assets rebuilt the aggregate once
	// per asset.
	if sameSchemaObject(x.loaded[name], schema) && len(x.roAggregate.Resources) != 0 {
		return
	}
	x.unsafeAdd(name, schema)
	x.unsafeRefresh()
}

// sameSchemaObject says whether two schemas are one object in memory. Two
// schemas with the same content are not the same object.
func sameSchemaObject(a, b resources.ResourcesSchema) bool {
	if a == nil || b == nil {
		return false
	}
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	return va.Kind() == reflect.Pointer && vb.Kind() == reflect.Pointer && va.Pointer() == vb.Pointer()
}

func (x *extensibleSchema) Schema() *resources.Schema {
	x.sync.Lock()
	defer x.sync.Unlock()

	if x.roAggregate.Resources == nil {
		x.unsafeRefresh()
	}

	return &x.roAggregate
}

func (x *extensibleSchema) AllResources() map[string]*resources.ResourceInfo {
	x.sync.Lock()
	defer x.sync.Unlock()

	if x.lastRefreshed < LastProviderInstall {
		x.unsafeLoadAll()
		x.unsafeRefresh()
	} else if x.roAggregate.Resources == nil {
		x.unsafeRefresh()
	}

	return x.roAggregate.Resources
}

func (x *extensibleSchema) AllDependencies() map[string]*resources.ProviderInfo {
	x.sync.Lock()
	defer x.sync.Unlock()

	if x.lastRefreshed < LastProviderInstall {
		x.unsafeLoadAll()
		x.unsafeRefresh()
	}

	return x.roAggregate.Dependencies
}

func (x *extensibleSchema) AllProviderVersions() map[string]string {
	x.sync.Lock()
	defer x.sync.Unlock()

	if x.lastRefreshed < LastProviderInstall {
		x.unsafeLoadAll()
		x.unsafeRefresh()
	}

	return x.roAggregate.ProviderVersions
}

func (x *extensibleSchema) AllProviderRoots() map[string]string {
	x.sync.Lock()
	defer x.sync.Unlock()

	if x.lastRefreshed < LastProviderInstall {
		x.unsafeLoadAll()
		x.unsafeRefresh()
	}

	return x.roAggregate.ProviderRoots
}

func (x *extensibleSchema) Close() {
	x.sync.Lock()
	// Under the lock: a compile that sees the new version has to wait for
	// the lock to read the schema, so it reads what is left after Close.
	x.version.Add(1)
	x.loaded = map[string]resources.ResourcesSchema{}
	x.roAggregate = resources.Schema{
		Resources:        map[string]*resources.ResourceInfo{},
		ProviderVersions: map[string]string{},
	}
	x.sync.Unlock()
}

func (x *extensibleSchema) Lookup(name string) *resources.ResourceInfo {
	x.sync.Lock()
	defer x.sync.Unlock()

	x.unsafeReloadUpgraded()
	if found, ok := x.roAggregate.Resources[name]; ok {
		return found
	}
	if x.lastRefreshed >= LastProviderInstall {
		return nil
	}

	x.unsafeLoadAll()
	x.unsafeRefresh()

	return x.roAggregate.Resources[name]
}

func (x *extensibleSchema) LookupField(resource string, field string) (*resources.ResourceInfo, *resources.Field) {
	x.sync.Lock()
	defer x.sync.Unlock()

	x.unsafeReloadUpgraded()
	res, f := x.roAggregate.LookupField(resource, field)
	if res != nil && f != nil {
		return res, f
	}

	if x.lastRefreshed >= LastProviderInstall {
		return res, f
	}

	x.unsafeLoadAll()
	x.unsafeRefresh()

	return x.roAggregate.LookupField(resource, field)
}

func (x *extensibleSchema) FindField(resource *resources.ResourceInfo, field string) (resources.FieldPath, []*resources.Field, bool) {
	x.sync.Lock()
	defer x.sync.Unlock()

	x.unsafeReloadUpgraded()
	filePath, fieldinfos, found := x.roAggregate.FindField(resource, field)
	if found {
		return filePath, fieldinfos, found
	}

	if x.lastRefreshed >= LastProviderInstall {
		return filePath, fieldinfos, found
	}

	x.unsafeLoadAll()
	x.unsafeRefresh()

	return x.roAggregate.FindField(resource, field)
}

// ---------------------------- unsafe methods ----------------------------
// |  Only use these calls inside of a lock.                              |
// |  Do NOT lock the object during these calls.                          |
// V  Do NOT call to locking methods (~ everything above this line).      V
// ------------------------------------------------------------------------

func (x *extensibleSchema) unsafeLoadAll() {
	// If another goroutine started to load this before us, it will be locked until
	// we complete to load everything and then it will be dumped into this
	// position. At this point, if it has been loaded we can return safely, since
	// we don't unlock until we are finished loading.
	if x.lastRefreshed >= LastProviderInstall {
		return
	}
	x.lastRefreshed = LastProviderInstall
	// Everything listed is loaded below, so every loaded schema is current.
	x.checkedInstall = LastProviderInstall

	providers, err := ListActive()
	if err != nil {
		log.Error().Err(err).Msg("failed to list all providers, can't load additional schemas")
		return
	}

	for name := range providers {
		schema, err := x.coordinator.LoadSchema(name)
		if err != nil {
			log.Error().Err(err).Msg("load schema failed")
		} else {
			x.unsafeAdd(name, schema)
		}
	}
}

// unsafeReloadUpgraded replaces every loaded schema whose provider is now
// installed at another version. Lookups that find what they asked for never
// reach unsafeLoadAll, so without this an upgraded provider kept answering
// with the fields of the version that was loaded first. A provider that is
// still installed at the version that was loaded is not read again.
func (x *extensibleSchema) unsafeReloadUpgraded() {
	if x.checkedInstall >= LastProviderInstall {
		return
	}
	x.checkedInstall = LastProviderInstall

	installed, err := ListActive()
	if err != nil {
		log.Error().Err(err).Msg("failed to list all providers, can't check for upgraded schemas")
		return
	}

	changed := false
	for id, schema := range x.loaded {
		provider, ok := installed[id]
		if !ok || provider.Version == schema.AllProviderVersions()[id] {
			continue
		}
		fresh, err := x.coordinator.LoadSchema(id)
		if err != nil {
			log.Error().Err(err).Str("provider", id).Msg("load schema failed")
			continue
		}
		x.unsafeAdd(id, fresh)
		changed = true
	}
	if changed {
		x.unsafeRefresh()
	}
}

func (x *extensibleSchema) unsafeAdd(name string, schema resources.ResourcesSchema) {
	if schema == nil {
		return
	}
	if name == "" {
		log.Error().Msg("tried to add a schema with no name")
		return
	}

	x.loaded[name] = schema
}

func (x *extensibleSchema) unsafeRefresh() {
	x.version.Add(1)
	res := resources.Schema{
		Resources:        map[string]*resources.ResourceInfo{},
		Dependencies:     map[string]*resources.ProviderInfo{},
		ProviderVersions: map[string]string{},
		ProviderRoots:    map[string]string{},
	}

	for _, name := range x.unsafeAggregationOrder() {
		res.Add(x.loaded[name])
	}

	// Note: This object is read-only and thus must be re-created to
	// prevent concurrency issues with access outside this struct
	x.roAggregate = resources.Schema{
		Resources:        res.Resources,
		Dependencies:     res.Dependencies,
		ProviderVersions: res.ProviderVersions,
		// Each provider's declared asset root, so a compile that reads the
		// aggregate can tell what hangs off an asset's tree (ADR 031).
		ProviderRoots: res.ProviderRoots,
	}
}

// unsafeAggregationOrder returns the names of the loaded schemas in the order
// in which they go into the aggregate: the prioritized ones first, then the
// others sorted by name.
//
// The order decides which provider owns a name that several providers define.
// resources.Schema.Add makes the first provider the primary of such a resource
// or field and keeps the later ones as its others. The loaded schemas are a
// map, so without a fixed order the primary changed from run to run. That
// showed in everything that reads the primary: the provider that a compiled
// code bundle records for the name, and the provider that runs the name on an
// asset whose own provider does not define it.
func (x *extensibleSchema) unsafeAggregationOrder() []string {
	order := make([]string, 0, len(x.loaded))
	for _, name := range x.prioritization {
		if _, ok := x.loaded[name]; ok {
			order = append(order, name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(x.loaded)) {
		if !slices.Contains(x.prioritization, name) {
			order = append(order, name)
		}
	}
	return order
}
