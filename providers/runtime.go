// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"context"
	"errors"
	"io"
	"net"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/recording"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers/core/resources/versions/semver"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/multierr"
	"go.mondoo.com/mql/utils/stringx"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const defaultShutdownTimeout = time.Duration(time.Second * 120)

// Can be used to infer that detecting a provider has failed because there were no available connection options.
var ErrNoConnections = errors.New("asset has no connections, can't detect provider")

// Runtimes are associated with one asset and carry all providers
// and open connections for that asset.
type Runtime struct {
	Provider       *ConnectedProvider
	UpstreamConfig *upstream.UpstreamConfig
	AutoUpdate     UpdateProvidersConfig

	recording llx.Recording
	// fields keeps every field answer, so a field many queries read crosses
	// the plugin boundary once. See fieldCache.
	fields   *fieldCache
	features []byte
	// coordinator is used to grab providers
	coordinator ProvidersCoordinator
	// providers for with open connections
	providers map[string]*ConnectedProvider
	// onlyConnected keeps queries from starting another provider, see
	// UseOnlyConnectedProviders.
	onlyConnected bool
	isClosed      bool
	close         sync.Once
	// translations is the downgrade catalog, built on first use so a compile
	// that needs no fallbacks never starts a provider to ask.
	translations     llx.TranslationSource
	translationsOnce sync.Once
	shutdownTimeout  time.Duration

	// criticalErrors collects serious errors (e.g. recovered provider panics)
	// that should be reported to an error tracker even though execution continues.
	criticalErrors []error

	// resolvedAssets caches the runtime opened for each asset anchor this
	// runtime resolved into, and subRuntimes owns them so they are torn down
	// with this runtime rather than left for the coordinator. resolveChain is
	// the path of anchors that led here, which is what bounds a cycle across
	// runtimes. See asset_resolver.go and ADR 031.
	resolvedAssets map[string]*Runtime
	subRuntimes    []*Runtime
	resolveChain   []string
	// resolvedFrom is the runtime that first reached this one through another
	// asset, nil for a runtime that was connected directly. A relationship
	// stored on that asset can be read from this end (related_resource.go).
	resolvedFrom *Runtime
	// assetReachTimeoutOverride bounds each step of reaching another asset when
	// the default does not fit. Zero means the default.
	assetReachTimeoutOverride time.Duration

	// findings is the finding stream bookkeeping (ADR-202612141344). It lives
	// on the runtime, not on a provider connection, so a sink installed for the
	// asset covers every provider connected under it.
	findings findingsState

	// used to lock unsafe tasks
	mu sync.Mutex
}

type ConnectedProvider struct {
	Instance        *RunningProvider
	Connection      *plugin.ConnectRes
	ConnectionError error

	// assetFailure is the first ASSET-scoped error this connection reported.
	// An ASSET-scoped failure, such as a 401, means every remaining call on
	// the asset fails the same way, so the runtime answers them with it
	// instead of asking the provider again (ADR 046 phase 8). It belongs to
	// the connection, not the asset: another provider on the same runtime
	// holds its own credentials and may still succeed.
	assetFailure atomic.Pointer[llx.Error]
}

// failedAsset returns the ASSET-scoped error this connection already reported,
// or nil.
func (c *ConnectedProvider) failedAsset() *llx.Error {
	return c.assetFailure.Load()
}

// noteAssetFailure remembers err if it is an ASSET-scoped classified error. The
// first one wins, so every short-circuited call repeats the same error. It
// reports whether err was the one stored.
func (c *ConnectedProvider) noteAssetFailure(err error) bool {
	var classified *llx.Error
	if !errors.As(err, &classified) || classified.Scope != llx.ErrorScope_ERROR_SCOPE_ASSET {
		return false
	}
	return c.assetFailure.CompareAndSwap(nil, classified)
}

func (c *coordinator) RuntimeWithShutdownTimeout(timeout time.Duration) *Runtime {
	runtime := c.NewRuntime()
	runtime.shutdownTimeout = timeout
	return runtime
}

type shutdownResult struct {
	Response *plugin.ShutdownRes
	Error    error
}

func (r *Runtime) tryShutdown() shutdownResult {
	for _, provider := range r.providers {
		if provider.Connection == nil {
			continue
		}
		_, err := provider.Instance.Plugin.Disconnect(&plugin.DisconnectReq{Connection: provider.Connection.Id})
		if err != nil {
			if status, ok := status.FromError(err); ok {
				if status.Code() == 12 {
					log.Warn().Msg("please update the provider plugin for " + provider.Instance.Name)
					continue
				}
			}
			log.Error().Err(err).Msg("failed to disconnect from provider " + provider.Instance.Name)
		}
	}
	return shutdownResult{}
}

func (r *Runtime) Close() {
	r.isClosed = true
	r.close.Do(func() {
		// Runtimes opened for other assets are owned by this one (ADR 031).
		r.closeSubRuntimes()
		r.fields.clear()

		if err := r.Recording().Save(); err != nil {
			log.Error().Err(err).Msg("failed to save recording")
		}

		response := make(chan shutdownResult, 1)
		go func() {
			response <- r.tryShutdown()
		}()
		select {
		case <-time.After(r.shutdownTimeout):
			log.Error().Str("provider", r.Provider.Instance.Name).Msg("timed out shutting down the provider")
		case result := <-response:
			if result.Error != nil {
				log.Error().Err(result.Error).Msg("failed to shutdown the provider")
			}
		}
		r.coordinator.RemoveRuntime(r)
	})
}

// CriticalErrors returns serious errors (e.g. recovered provider panics) that
// occurred during execution. These errors were handled gracefully (execution
// continued), but they should still be reported to an error tracker like Sentry.
func (r *Runtime) CriticalErrors() []error {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]error, len(r.criticalErrors))
	copy(out, r.criticalErrors)
	return out
}

func (r *Runtime) addCriticalError(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	const maxCriticalErrors = 100
	if len(r.criticalErrors) < maxCriticalErrors {
		r.criticalErrors = append(r.criticalErrors, err)
	}
}

func (r *Runtime) Recording() llx.Recording {
	return r.recording
}

func (r *Runtime) AssetMRN() string {
	if r.Provider != nil && r.Provider.Connection != nil && r.Provider.Connection.Asset != nil {
		return r.Provider.Connection.Asset.Mrn
	}
	return ""
}

// UseProvider sets the main provider for this runtime.
func (r *Runtime) UseProvider(id string) error {
	res, err := r.addProvider(id)
	if err != nil {
		return err
	}

	r.mu.Lock()
	r.Provider = res
	r.mu.Unlock()
	return nil
}

// UseBuiltinProvider sets a builtin (in-process) provider as the runtime's
// main provider and connects it, so its resources resolve without spawning a
// subprocess and without any real connection. Unlike a bare UseProvider +
// plugin.Connect, the connection is backed by the runtime's callbacks, so the
// provider can create or resolve resources through the runtime — matching how
// Connect wires every other provider. Used for the core provider when running
// MQL as a pure expression engine.
func (r *Runtime) UseBuiltinProvider(id string, features []byte) error {
	if err := r.UseProvider(id); err != nil {
		return err
	}
	r.features = features
	plugin.ReadFeatures(features)

	callbacks := &providerCallbacks{runtime: r, provider: r.Provider.Instance}
	conn, err := r.Provider.Instance.Plugin.Connect(&plugin.ConnectReq{
		Asset: &inventory.Asset{
			Connections: []*inventory.Config{{Type: "in-process"}},
		},
		Features:       features,
		FindingStreams: true,
	}, callbacks)
	if err != nil {
		return errors.New("failed to connect builtin provider '" + id + "': " + err.Error())
	}

	r.Provider.Connection = conn
	r.AddConnectedProvider(r.Provider)
	return nil
}

func (r *Runtime) AddConnectedProvider(c *ConnectedProvider) {
	r.mu.Lock()
	r.providers[c.Instance.ID] = c
	r.mu.Unlock()
}

// UseInProcessProvider registers a caller-supplied, in-process provider plugin
// with this runtime and connects it, so its resources can be created and their
// fields resolved on demand without spawning a provider subprocess. The
// connection is backed by the runtime's callbacks, so a custom resource's
// field resolvers may reference other resources just like any built-in
// provider.
//
// The provider's schema is what queries compile against; register it with the
// coordinator (e.g. via the ExtensibleSchema interface) before compiling. The
// config ID must match the provider ID recorded on that schema's resources.
func (r *Runtime) UseInProcessProvider(config plugin.Provider, schema resources.ResourcesSchema, plug plugin.ProviderPlugin, features []byte) error {
	if plug == nil {
		return errors.New("cannot register in-process provider '" + config.Name + "': no plugin provided")
	}

	if r.features == nil {
		r.features = features
	}
	plugin.ReadFeatures(features)

	running := &RunningProvider{
		Name:     config.Name,
		ID:       config.ID,
		Version:  config.Version,
		Plugin:   plug,
		Schema:   schema,
		Requires: config.Requires,
		Root:     config.Root,

		FindingSources: config.FindingSources,
	}
	connected := &ConnectedProvider{Instance: running}

	callbacks := &providerCallbacks{runtime: r, provider: running}
	conn, err := plug.Connect(&plugin.ConnectReq{
		Asset: &inventory.Asset{
			Connections: []*inventory.Config{{Type: config.Name}},
		},
		Features:       features,
		FindingStreams: true,
	}, callbacks)
	if err != nil {
		return errors.New("failed to connect in-process provider '" + config.Name + "': " + err.Error())
	}

	connected.Connection = conn
	r.AddConnectedProvider(connected)
	return nil
}

// UseOnlyConnectedProviders keeps this runtime to the providers it has now. A
// resource or field of any other provider is an error, where the runtime would
// otherwise start that provider and connect it to its asset. Call it before the
// runtime is used by a query. It is meant for a runtime without an asset, on
// which another provider has nothing to connect to.
func (r *Runtime) UseOnlyConnectedProviders() {
	r.onlyConnected = true
}

// newProviderAllowed returns an error if a query may not start the provider
// that answers what it asks for.
func (r *Runtime) newProviderAllowed(what string, providerID string) error {
	if !r.onlyConnected {
		return nil
	}
	return errors.New("cannot use " + what + ": it needs the provider '" + path.Base(providerID) + "', which is not connected and is not started here")
}

// ConnectedProviderIDs returns the IDs of all connected providers
func (r *Runtime) ConnectedProviderIDs() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	ids := make([]string, 0, len(r.providers))
	for id := range r.providers {
		ids = append(ids, id)
	}
	return ids
}

// keepContextConfig carries the context config of the asset a provider was
// asked to connect onto the asset it answered with (cnspec ADR-0006). Most
// providers answer with the asset they were given, which keeps it already; one
// that builds a new asset would otherwise drop the config its discoverer read
// at the scanned root. A config the provider set itself wins.
func keepContextConfig(requested *inventory.Asset, res *plugin.ConnectRes) {
	if requested.GetContextConfig() == nil || res == nil || res.Asset == nil || res.Asset.ContextConfig != nil {
		return
	}
	res.Asset.ContextConfig = requested.ContextConfig.CloneVT()
}

// keepAssetClaims carries the claims of the asset a provider was asked to
// connect onto the asset it answered with. Most
// providers answer with the asset they were given, which keeps them already;
// one that builds a new asset would otherwise drop the claims its discoverer
// recorded. Claims the provider set itself win.
func keepAssetClaims(requested *inventory.Asset, res *plugin.ConnectRes) {
	if len(requested.GetClaims()) == 0 || res == nil || res.Asset == nil || len(res.Asset.Claims) != 0 {
		return
	}
	for _, c := range requested.Claims {
		if c == nil {
			continue
		}
		res.Asset.Claims = append(res.Asset.Claims, c.CloneVT())
	}
}

func (r *Runtime) setProviderConnection(c *plugin.ConnectRes, err error) {
	r.mu.Lock()
	r.Provider.Connection = c
	r.Provider.ConnectionError = err
	// A new connection may carry new credentials; what the old one failed
	// on says nothing about it.
	r.Provider.assetFailure.Store(nil)
	r.mu.Unlock()
}

// crossProviderAsset returns a clone of the main provider's asset with
// ParentConnectionId cleared. Parent-child resource cache sharing only
// applies within the same provider; passing the original parent ID to an
// unrelated provider triggers a spurious "parent connection not found"
// warning because that provider never had the parent's runtime.
func (r *Runtime) crossProviderAsset() *inventory.Asset {
	asset := r.Provider.Connection.Asset.CloneVT()
	if len(asset.Connections) > 0 {
		asset.Connections[0].ParentConnectionId = 0
	}
	return asset
}

// providerConnector is a coordinator that starts a provider and connects it to
// a runtime in one step, so that no other runtime's RemoveRuntime sees the
// provider as unused in between (see coordinator.addProviderTo).
type providerConnector interface {
	addProviderTo(r *Runtime, id string) (*ConnectedProvider, error)
}

func (r *Runtime) addProvider(id string) (*ConnectedProvider, error) {
	if pc, ok := r.coordinator.(providerConnector); ok {
		return pc.addProviderTo(r, id)
	}

	// TODO: we need to detect only the shared running providers
	running, err := r.coordinator.GetRunningProvider(id, r.AutoUpdate)
	if err != nil {
		return nil, err
	}

	res := &ConnectedProvider{Instance: running}
	r.AddConnectedProvider(res)

	return res, nil
}

// addRecordedProvider is addProvider for a provider that is being mock-connected
// from a recording.
//
// It reuses a running instance this runtime already carries instead of asking
// the coordinator to start one. A runtime created for another asset inherits its
// parent's providers (NewRuntimeFrom), so the instance is usually right there -
// and it is the only one available when the providers were registered directly
// on a runtime rather than through the coordinator, which is what an in-process
// host does.
//
// The ConnectedProvider is always fresh: the inherited one holds the *parent's*
// connection, and those structs are shared by pointer, so mock-connecting into
// it would replace the connection the parent is still using.
func (r *Runtime) addRecordedProvider(id string) (*ConnectedProvider, error) {
	r.mu.Lock()
	existing := r.providers[id]
	r.mu.Unlock()

	if existing == nil || existing.Instance == nil {
		return r.addProvider(id)
	}

	res := &ConnectedProvider{Instance: existing.Instance}
	r.AddConnectedProvider(res)
	return res, nil
}

// DetectProvider will try to detect and start the right provider for this
// runtime. Generally recommended when you receive an asset to be scanned,
// but haven't initialized any provider. It will also try to install providers
// if necessary (and enabled)
func (r *Runtime) DetectProvider(asset *inventory.Asset) error {
	provider, err := r.providerForAsset(asset)
	if err != nil {
		return err
	}
	return r.UseProvider(provider.ID)
}

func (r *Runtime) providerForAsset(asset *inventory.Asset) (*Provider, error) {
	if asset == nil {
		return nil, errors.New("please provide an asset to detect the provider")
	}
	if len(asset.Connections) == 0 {
		return nil, ErrNoConnections
	}

	var errs multierr.Errors
	for i := range asset.Connections {
		conn := asset.Connections[i]
		if conn.Type == "" {
			errs.Add(errors.New("no connection `type` provided in inventory"))
			continue
		}

		provider, err := EnsureProvider(ProviderLookup{ConnType: conn.Type}, r.AutoUpdate.Enabled, r.coordinator.Providers())
		if err != nil {
			errs.Add(err)
			continue
		}

		return provider, nil
	}

	return nil, multierr.Wrap(errs.Deduplicate(), "cannot find provider for this asset")
}

func (r *Runtime) EnsureProvidersConnected() error {
	if r.Provider == nil {
		return errors.New("cannot reconnect, no provider set")
	}

	if r.Provider.Connection == nil {
		return errors.New("cannot reconnect, no connection set")
	}

	err := r.Provider.Instance.Reconnect()
	if err != nil {
		return err
	}

	for _, p := range r.providers {
		if err := p.Instance.Reconnect(); err != nil {
			return err
		}
	}

	return nil
}

// Connect to an asset using the main provider
func (r *Runtime) Connect(req *plugin.ConnectReq) error {
	if r.Provider == nil {
		return errors.New("cannot connect, please select a provider first")
	}

	if req.Asset == nil {
		return errors.New("cannot connect, no asset info provided")
	}

	asset := req.Asset
	if len(asset.Connections) == 0 {
		return errors.New("cannot connect to asset, no connection info provided")
	}

	// If there is no connection ID set, we need to assign one from the coordinator
	if asset.Connections[0].Id == 0 {
		asset.Connections[0].Id = Coordinator.NextConnectionId()
	}

	r.features = req.Features
	// A builtin provider runs in this process, where no SDK gRPC server reads
	// the features for it (ADR 046 §9).
	plugin.ReadFeatures(req.Features)
	// This host implements the finding stream calls on every callback it hands
	// out, whether or not a sink is installed yet: OpenFindings answers for the
	// sink at the time it is called (ADR-202612141344). The request is kept for
	// a reconnect, which therefore advertises streams too.
	req.FindingStreams = true
	callbacks := providerCallbacks{
		runtime:  r,
		provider: r.Provider.Instance,
	}

	// TODO: we probably want to check here if the provider is dead and restart it
	// if r.Provider.Instance.isCloseOrShutdown() {

	// }

	conn, err := r.Provider.Instance.Plugin.Connect(req, &callbacks)
	if err != nil {
		_, err = r.handlePluginError(err, r.Provider, "", "")
	}
	keepContextConfig(req.GetAsset(), conn)
	keepAssetClaims(req.GetAsset(), conn)
	r.setProviderConnection(conn, err)
	if err != nil {
		return err
	}

	// TODO: This is a stopgap that detects if the connect call returned an asset
	// that is different from the provider we used for connecting. We will keep
	// supporting this approach throughout v9 but plan to change it in the future,
	// so that the connect call sticks to connecting only and instead introduce
	// a separate discover call to handle this behavior.
	//
	// This stopgap makes sure that if the connection indicates a different provider,
	// it is the intention of the provider author to switch the asset to said provider.
	//
	// Additionally, we do not loop this connect+recheck approach indefinitely.
	// We only run it once and only accept one asset switch. This will be
	// changed once we have an explicit discover call in plugins.
	postProvider, err := r.providerForAsset(r.Provider.Connection.Asset)
	if err != nil {
		return err
	}
	if postProvider.ID != r.Provider.Instance.ID {
		req.Asset = r.crossProviderAsset()
		err = r.UseProvider(postProvider.ID)
		if err != nil {
			return err
		}

		// A callback names the provider it was handed to, which is whose
		// declared finding sources it checks; the switched-to provider gets
		// its own.
		switched := providerCallbacks{runtime: r, provider: r.Provider.Instance}
		conn, err := r.Provider.Instance.Plugin.Connect(req, &switched)
		if err != nil {
			_, err = r.handlePluginError(err, r.Provider, "", "")
		}
		r.setProviderConnection(conn, err)
		if err != nil {
			return err
		}
	}

	if !r.Provider.Connection.Asset.Connections[0].DelayDiscovery {
		r.Recording().EnsureAsset(r.Provider.Connection.Asset, r.Provider.Instance.ID, r.Provider.Connection.Id, asset.Connections[0])
	}
	// r.schema.prioritizeIDs(BuiltinCoreID, r.Provider.Instance.ID)
	return nil
}

func (r *Runtime) AssetUpdated(asset *inventory.Asset) {
	// Discovery hands each asset out as an independent clone of the connection asset
	// (see discovery.CreateAssetWithRuntime), so metadata a caller adds to that clone
	// after connecting is invisible to the providers: every provider connect derives
	// its asset from r.Provider.Connection.Asset (crossProviderAsset), and the core
	// provider snapshots that into the `asset` resource once, at Connect. Copy the two
	// fields the `asset` resource exposes back onto the connection asset so a later
	// provider start observes them.
	//
	// This is what makes upstream-synced annotations reach MQL. cnspec merges the
	// annotations returned by SynchronizeAssets onto the scanned asset and calls this
	// method; without the copy, asset.annotations keeps only the locally supplied set
	// and any policy or risk factor keyed on a server-side annotation never matches.
	syncAssetMetadata(r.Provider, asset)

	rec := r.Recording()
	rec.EnsureAsset(
		asset,
		r.Provider.Instance.ID,
		r.Provider.Connection.Id,
		asset.Connections[0])
}

// syncAssetMetadata copies the mutable metadata of an updated asset onto the
// provider's connection asset. Only labels and annotations are copied: they are the
// fields CreateAssetResourceArgs reads that a caller may legitimately change after
// connecting, whereas platform data and connections describe how the connection was
// established and must not be rewritten underneath it.
//
// This works by getting ahead of the provider start rather than by refreshing an
// already-built resource, which is deliberate: the generated CreateResource discards a
// newly built resource when one is already cached under the same id
// (`if x, ok := runtime.Resources.Get(id); ok { return x, nil }`), so re-creating
// `asset` returns the stale instance. Providers are started lazily on first use of one
// of their resources and the connection is then cached, and no MQL runs before the
// caller that updates the asset, so the copy lands before the snapshot is taken. If
// that ever stops holding, the fix is to make resource creation replace a cached
// instance, not to call CreateResource again here.
func syncAssetMetadata(provider *ConnectedProvider, asset *inventory.Asset) {
	if provider == nil || provider.Connection == nil || asset == nil {
		return
	}
	connAsset := provider.Connection.Asset
	if connAsset == nil || connAsset == asset {
		return
	}
	if asset.Labels != nil {
		connAsset.Labels = asset.Labels
	}
	if asset.Annotations != nil {
		connAsset.Annotations = asset.Annotations
	}
}

func (r *Runtime) CreateResource(name string, args map[string]*llx.Primitive) (llx.Resource, error) {
	return r.createResource(context.Background(), name, args)
}

func (r *Runtime) createResource(ctx context.Context, name string, args map[string]*llx.Primitive) (llx.Resource, error) {
	provider, info, err := r.lookupResourceProvider(name)
	if err != nil {
		return nil, err
	}
	if info == nil {
		return nil, errors.New("cannot create '" + name + "', no resource info found")
	}
	name = info.Id

	// Resources without providers are bridging resources only. They are static in nature.
	if provider == nil {
		return &llx.MockResource{Name: name}, nil
	}

	if provider.Connection == nil {
		return nil, errors.New("no connection to provider")
	}

	if crashErr := provider.Instance.crashError(); crashErr != nil {
		return nil, crashErr
	}
	if failed := provider.failedAsset(); failed != nil {
		return nil, failed
	}

	req := &plugin.DataReq{
		Connection: provider.Connection.Id,
		Resource:   name,
		Args:       args,
	}
	res, err := plugin.GetDataContext(ctx, provider.Instance.Plugin, req)
	if err != nil {
		_, err = r.handlePluginError(err, provider, name, "")
		return nil, err
	}

	// Every create notes which resource its arguments produced, also when the
	// resource is recorded already: another call may have created it first,
	// with other arguments or none.
	_, known := r.Recording().GetResource(llx.AssetRecordingLookup{ConnectionId: provider.Connection.Id}, name, string(res.Data.Value))
	r.Recording().AddData(llx.AddDataReq{
		ConnectionID:      provider.Connection.Id,
		Resource:          name,
		ResourceID:        string(res.Data.Value),
		RequestResourceId: req.ResourceId,
		Data:              nil,
		Field:             "",
		Create:            true,
		CreateArgs:        args,
		CreateOnly:        known,
	})

	typ := types.Type(res.Data.Type)
	return &llx.MockResource{Name: typ.ResourceName(), ID: string(res.Data.Value)}, nil
}

func PrimitiveArgsToResultArgs(args map[string]*llx.Primitive) map[string]*llx.Result {
	res := make(map[string]*llx.Result, len(args))
	for k, v := range args {
		res[k] = &llx.Result{Data: v}
	}
	return res
}

func (r *Runtime) CloneResource(src llx.Resource, id string, fields []string, args map[string]*llx.Primitive) (llx.Resource, error) {
	return r.cloneResource(context.Background(), src, id, fields, args)
}

func (r *Runtime) cloneResource(ctx context.Context, src llx.Resource, id string, fields []string, args map[string]*llx.Primitive) (llx.Resource, error) {
	name := src.MqlName()
	srcID := src.MqlID()

	provider, _, err := r.lookupResourceProvider(name)
	if err != nil {
		return nil, err
	}
	if provider == nil || provider.Connection == nil {
		return nil, errors.New("cannot clone '" + name + "', no connection to provider")
	}

	if crashErr := provider.Instance.crashError(); crashErr != nil {
		return nil, crashErr
	}

	for i := range fields {
		field := fields[i]
		data, err := plugin.GetDataContext(ctx, provider.Instance.Plugin, &plugin.DataReq{
			Connection: provider.Connection.Id,
			Resource:   name,
			ResourceId: srcID,
			Field:      field,
		})
		if err != nil {
			_, err = r.handlePluginError(err, provider, name, field)
			return nil, err
		}
		args[field] = data.Data
	}

	args["__id"] = llx.StringPrimitive(id)

	_, err = plugin.StoreDataContext(ctx, provider.Instance.Plugin, &plugin.StoreReq{
		Connection: provider.Connection.Id,
		Resources: []*plugin.ResourceData{{
			Name:   name,
			Id:     id,
			Fields: PrimitiveArgsToResultArgs(args),
		}},
	})
	if err != nil {
		_, err = r.handlePluginError(err, provider, name, "")
		return nil, err
	}
	// The store replaced whatever the provider held under this id, so fields
	// cached for it describe a resource that is gone.
	r.fields.dropResource(provider.Connection.Id, name, id)

	return &llx.MockResource{Name: name, ID: id}, nil
}

func (r *Runtime) Unregister(watcherUID string) error {
	// TODO: we don't unregister just yet...
	return nil
}

// WatchAndUpdate a resource field and call the function if it changes with its current value
func (r *Runtime) WatchAndUpdate(resource llx.Resource, field string, watcherUID string, callback func(res any, err error)) error {
	return r.watchAndUpdateCallback(context.Background(), resource, field, watcherUID, callback)
}

func (r *Runtime) watchAndUpdateCallback(ctx context.Context, resource llx.Resource, field string, watcherUID string, callback func(res any, err error)) error {
	raw, related, err := r.fieldContext(ctx, resource.MqlName(), resource.MqlID(), field, watcherUID)
	if related != "" {
		// The provider asked for the relationships other assets store that
		// point at this resource, which only the runtime can see.
		callback(r.relatedSources(ctx, resource, related), nil)
		return nil
	}
	if raw != nil {
		fieldErr := raw.Error
		if fieldErr == nil && len(raw.CoverageGaps) != 0 {
			// The callback has no slot for gaps, so a partial field travels
			// the way a provider returns it (ADR 046 §8); the executor
			// unpacks it.
			gaps := make([]error, len(raw.CoverageGaps))
			for i := range raw.CoverageGaps {
				gaps[i] = raw.CoverageGaps[i]
			}
			fieldErr = llx.Partial(gaps...)
		}
		value := raw.Value
		if raw.Error == nil {
			// A resource a relationship of this asset points at lives on
			// another asset, and its fields are answered there.
			value = r.bindRelatedResources(ctx, resource.MqlName(), resource.MqlID(), value)
		}
		callback(value, fieldErr)
	}
	return err
}

func (r *Runtime) watchAndUpdate(resource string, resourceID string, field string, watcherUID string) (*llx.RawData, error) {
	return r.watchAndUpdateContext(context.Background(), resource, resourceID, field, watcherUID)
}

// watchAndUpdateContext reads a field. A field its provider answers with the
// relationships other assets store (plugin.RelatedSources) is null here: only
// watchAndUpdateCallback, which answers the query, can bind those resources to
// their assets.
func (r *Runtime) watchAndUpdateContext(ctx context.Context, resource string, resourceID string, field string, watcherUID string) (*llx.RawData, error) {
	raw, related, err := r.fieldContext(ctx, resource, resourceID, field, watcherUID)
	if related != "" {
		return &llx.RawData{Type: types.Nil}, nil
	}
	return raw, err
}

// fieldContext reads a field. When the provider answers that the field is the
// list of resources of a type, on other assets, whose stored relationship
// points at this resource, it returns that type instead of data, and neither
// records nor caches the answer: in a recording it would read as resources of
// this asset.
func (r *Runtime) fieldContext(ctx context.Context, resource string, resourceID string, field string, watcherUID string) (*llx.RawData, string, error) {
	provider, info, fieldInfo, err := r.lookupFieldProvider(resource, field)
	if err != nil {
		return nil, "", err
	}
	if fieldInfo == nil {
		return nil, "", errors.New("cannot get field '" + field + "' for resource '" + resource + "'")
	}

	if crashErr := provider.Instance.crashError(); crashErr != nil {
		return nil, "", crashErr
	}
	// A provider is registered on the runtime before its Connect returns, so
	// a lookup can hand back one that has neither a connection nor an error.
	if provider.Connection == nil {
		return nil, "", errors.New("cannot get field '" + field + "' for resource '" + resource + "', no connection to provider '" + provider.Instance.Name + "'")
	}

	// Answered before the reference resource below is stored with the field's
	// provider: a cached field needs no provider call at all.
	if cached, ok := r.fields.get(provider.Connection.Id, resource, resourceID, field); ok {
		return cached, "", nil
	}

	if info.Provider != fieldInfo.Provider {
		// technically we don't need to look up the resource provider, since
		// it had to have been called beforehand to get here
		//
		// The field is answered by a provider that extends a resource another
		// provider owns, so this is the first time the extending provider sees
		// the instance. It is handed the instance's __id: the generated create
		// function sets it from this field, and without it the instance's
		// __id is empty. Every instance of the resource then shares the cache
		// key "<resource>\x00" in the extending provider, so the second one
		// resolves to the first, and a field implementation has no way to tell
		// which instance it is answering for.
		_, err := plugin.StoreDataContext(ctx, provider.Instance.Plugin, &plugin.StoreReq{
			Connection: provider.Connection.Id,
			Resources: []*plugin.ResourceData{{
				Name: resource,
				Id:   resourceID,
				Fields: map[string]*llx.Result{
					"__id": {Data: llx.StringPrimitive(resourceID)},
				},
			}},
		})
		if err != nil {
			_, handledErr := r.handlePluginError(err, provider, resource, field)
			return nil, "", multierr.Wrap(handledErr, "failed to create reference resource "+resource+" in provider "+provider.Instance.Name)
		}
	}

	if cached, ok := r.Recording().GetData(llx.AssetRecordingLookup{ConnectionId: provider.Connection.Id}, resource, resourceID, field); ok {
		return cached, "", nil
	}

	req := &plugin.DataReq{
		Connection: provider.Connection.Id,
		Resource:   resource,
		ResourceId: resourceID,
		Field:      field,
	}

	if failed := provider.failedAsset(); failed != nil {
		// The field fails the way the provider already said every call on
		// this asset fails, without asking it again. It is recorded like any
		// other answer, so the results are the same either way.
		raw := &llx.RawData{Error: failed}
		r.Recording().AddData(llx.AddDataReq{
			ConnectionID:      provider.Connection.Id,
			Resource:          resource,
			ResourceID:        resourceID,
			RequestResourceId: req.ResourceId,
			Data:              raw,
			Field:             field,
		})
		return raw, "", nil
	}

	data, err := plugin.GetDataContext(ctx, provider.Instance.Plugin, req)
	// Only an answer from the provider is kept. A failed call (a crash, a
	// timeout, a cancelled query) says nothing about the field, so the next
	// query asks again.
	answered := err == nil
	if err != nil {
		// Recoverable errors can continue with the execution,
		// they only store errors in the place of actual data.
		// Every other error is thrown up the chain.
		handled, err := r.handlePluginError(err, provider, resource, field)
		if !handled {
			return nil, "", err
		}
		data = &plugin.DataRes{
			Error:       err.Error(),
			ErrorDetail: llx.ErrorDetailOf(err),
		}
	}

	if data.Error == "" && data.RelatedSources != "" {
		typ := types.Type(fieldInfo.Type)
		if typ != types.Array(types.Resource(data.RelatedSources)) {
			return &llx.RawData{Error: errors.New("field '" + field + "' of '" + resource + "' is typed " + typ.Label() +
				", but its provider answers it with the " + data.RelatedSources + " resources that point at it")}, "", nil
		}
		return nil, data.RelatedSources, nil
	}

	var raw *llx.RawData
	if data.Error != "" {
		// Rebuild the provider's classification rather than an anonymous
		// error (ADR 046): this is the site where a kind would otherwise be
		// flattened into a string for the rest of its life.
		raw = &llx.RawData{Error: llx.ErrorFromDetail(data.Error, data.ErrorDetail)}
		if classified, ok := errors.AsType[*llx.Error](raw.Error); ok {
			log.Debug().
				Str("provider", provider.Instance.Name).
				Str("resource", resource).
				Str("id", resourceID).
				Str("field", field).
				Err(raw.Error).
				EmbedObject(classified).
				Msg("provider field failed")
			if provider.noteAssetFailure(classified) {
				log.Debug().
					Str("provider", provider.Instance.Name).
					Err(classified).
					EmbedObject(classified).
					Msg("asset-scoped failure, answering the remaining calls on this connection with it")
			}
		}
	} else {
		if data.Data == nil {
			// The provider answered with neither data nor an error. This
			// happens when the requested field's TValue was never set on the
			// resource (e.g. a resource created from partial init args, or an
			// accessor returning nil without marking the field null) —
			// TValue.ToDataRes encodes an unset field as an empty DataRes.
			// Log-only: the conversion below still receives the nil primitive
			// and coerces it to null exactly as before; this line just adds
			// the provider/resource/field attribution that the anonymous
			// "primitive with no type information" error lacks.
			log.Error().
				Str("provider", provider.Instance.Name).
				Str("resource", resource).
				Str("id", resourceID).
				Str("field", field).
				Msg("provider returned no data and no error for a field; the field was never set on the resource (provider bug)")
		}
		// The parts the provider could not read ride beside the value, not in
		// the error slot, which would mark the whole field failed (ADR 046 §8).
		raw = data.Data.RawData().WithCoverageGaps(llx.CoverageGapsFromProto(data.CoverageGaps))
		for _, gap := range raw.CoverageGaps {
			log.Debug().
				Str("provider", provider.Instance.Name).
				Str("resource", resource).
				Str("id", resourceID).
				Str("field", field).
				Err(gap).
				EmbedObject(gap).
				Msg("provider field is incomplete")
		}
	}

	addDataReq := llx.AddDataReq{
		ConnectionID:      provider.Connection.Id,
		Resource:          resource,
		ResourceID:        resourceID,
		RequestResourceId: req.ResourceId,
		Data:              raw,
		Field:             field,
	}
	r.Recording().AddData(addDataReq)
	if answered {
		r.fields.set(provider.Connection.Id, resource, resourceID, field, raw)
	}
	return raw, "", nil
}

func (r *Runtime) handlePluginError(err error, provider *ConnectedProvider, resource string, field string) (bool, error) {
	// Build a context suffix so reported errors include which resource/field
	// was being accessed when the failure occurred.
	var ctx string
	if resource != "" {
		ctx = " (resource=" + resource
		if field != "" {
			ctx += ", field=" + field
		}
		ctx += ")"
	}

	// A provider already known dead answers every further RPC with some shape
	// of "the connection is gone" - codes.Canceled ("grpc: the client
	// connection is closing"), codes.Unavailable, or even a bare transport
	// error, depending on exactly when the caller raced the teardown. Once we
	// have a diagnostic for this provider, fold every later failure into it
	// instead of reclassifying and re-recording a critical error per field.
	if crashErr := provider.Instance.crashError(); crashErr != nil {
		return false, crashErr
	}

	st, ok := status.FromError(err)
	if !ok {
		// An error without a gRPC status is NOT reliably a transport
		// failure. status.FromError only returns ok=true when the error
		// implements (or wraps) grpc's status interface, which every error a
		// live gRPC call produces does - grpc-go converts dial/stream/
		// transport failures into status errors (typically Unavailable)
		// before handing them back to the caller. So in practice this
		// branch is reached for errors that never went through gRPC at all:
		// the builtin/core provider and plugin mocks call straight into Go
		// resource code and return its errors verbatim, e.g. "cannot find
		// user with name 'notthere'" from a bad `user(name: ...)` lookup.
		// Treating every such error as "the provider crashed" mislabels an
		// ordinary, per-call application error - and would be
		// far worse if it also called recordCrash: one bad lookup would
		// mark the whole provider permanently closed and hand its stored
		// diagnostic to every unrelated field for the rest of the run.
		//
		// So only the errors that are genuinely transport-level are treated
		// as a crash here: a *net.OpError (dial/read/write network
		// failures - what "dial tcp ...: connect: connection refused"
		// actually is), the connection-refused/reset/broken-pipe syscall
		// errnos, a stream ending in EOF/ErrUnexpectedEOF, or net.ErrClosed
		// ("use of closed network connection"). Anything else is returned
		// unchanged, unrecorded - exactly as if handlePluginError had not
		// been in the call chain at all.
		//
		// That classification alone is still not enough: a *net.OpError or
		// io.EOF is exactly as ordinary for a provider that makes its own
		// network/file calls as part of answering a query - a builtin
		// `port`/`http.get` check against a closed port returns a real
		// *net.OpError with ECONNREFUSED, and a file read past EOF returns
		// io.EOF, neither of which says anything about whether the plugin
		// serving the RPC is still alive. That distinction only means
		// something for an out-of-process provider, where GetData/StoreData/
		// Connect themselves ARE the RPC to the plugin, so a transport error
		// on that call is about the plugin's own connection. For a builtin/
		// in-process provider there is no RPC underneath the call at all -
		// GetData is a direct Go call into resource code - so the same error
		// shapes are just whatever the resource implementation happened to
		// return. Gate on provider.Instance.proc: it is nil for builtin
		// providers and any provider constructed without a subprocess
		// (see its doc comment, and awaitExit's identical nil check), and
		// set to the real process tracker only by the subprocess-launching
		// path in coordinator.go - the same signal the rest of this file
		// already trusts to know whether there is a plugin process to be
		// dead in the first place.
		if provider.Instance.proc != nil && isTransportFailure(err) {
			// This means the same thing a codes.Unavailable does: the
			// provider process is not there to answer the RPC. There is no
			// reconnect/restart path (see the TODO below) that could make a
			// second attempt succeed, so there is nothing to gain by not
			// marking it crashed - and every remaining field would
			// otherwise redial the same dead port, get the same error, and
			// (absent dedup) add its own critical error, risking the
			// 100-entry cap for one crash. recordCrash stores the
			// diagnostic once and every later call - of any error shape -
			// returns that same stored error, same as the
			// Unavailable/Canceled branch below.
			crashErr, first := provider.Instance.recordCrash(func() error {
				base := "the '" + provider.Instance.Name + "' provider crashed" + ctx + ": " + err.Error()
				return errors.New(base + buildCrashDiagnostics(provider.Instance))
			})
			if first {
				r.addCriticalError(crashErr)
			}
			return false, crashErr
		}
		return false, err
	}

	switch st.Code() {
	case codes.Internal:
		// A recovered panic in the provider sends an Internal error prefixed
		// with "panic in provider ". Only apply panic-specific handling when
		// this prefix is present; other Internal errors fall through.
		if strings.HasPrefix(st.Message(), "panic in provider ") {
			log.Error().Str("provider", provider.Instance.Name).Msg(st.Message())
			panicErr := errors.New("the '" + provider.Instance.Name + "' provider panicked" + ctx + ": " + st.Message())
			r.addCriticalError(panicErr)
			return true, panicErr
		}

	case codes.Unavailable, codes.Canceled:
		// Unavailable is the plugin crashing or the gRPC connection dropping;
		// Canceled ("grpc: the client connection is closing") is go-plugin
		// tearing the client down right after. Both mean this provider is
		// gone. recordCrash stores the diagnostic once (on whichever call
		// observes the crash first) and every later call - regardless of
		// which of the two codes it happens to see - returns that same
		// stored error instead of building and recording its own.
		// TODO: try to restart the plugin and reset its connections
		crashErr, first := provider.Instance.recordCrash(func() error {
			base := "the '" + provider.Instance.Name + "' provider crashed" + ctx + ": " + err.Error()
			return errors.New(base + buildCrashDiagnostics(provider.Instance))
		})
		if first {
			r.addCriticalError(crashErr)
		}
		return false, crashErr
	}
	return false, err
}

// isTransportFailure reports whether err is a genuine network/transport
// failure rather than an ordinary application error that merely lacks a
// gRPC status. Kept deliberately narrow (type/sentinel checks only, no
// substring matching on err.Error()) so a resource-level error that happens
// to mention "connection" in its message is never misclassified.
func isTransportFailure(err error) bool {
	if _, ok := errors.AsType[*net.OpError](err); ok {
		// Covers "dial tcp ...", "read tcp ...", "write tcp ..." failures -
		// the shape a real dial/connection failure takes.
		return true
	}
	return errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, net.ErrClosed)
}

// buildCrashDiagnostics returns a multi-line suffix to append to a crash error
// with whatever extra context we have about the dead/dying provider:
// version, uptime, whether the subprocess actually exited (and if so, its
// exit code or killing signal plus peak RSS), whether the shutdown was
// triggered by a heartbeat probe, and the most recent stderr (panic/fatal
// trace if one was captured).
//
// Returns "" when there's nothing useful to report, so the message stays
// compact for cases where the optional context is unavailable (mostly tests
// and builtin providers).
func buildCrashDiagnostics(p *RunningProvider) string {
	if p == nil {
		return ""
	}

	var meta []string
	if v := strings.TrimSpace(p.Version); v != "" {
		meta = append(meta, "version="+v)
	}
	if up := p.uptime(); up > 0 {
		meta = append(meta, "uptime="+up.Round(time.Millisecond).String())
	}
	if exited, ps := p.awaitExit(2 * time.Second); exited {
		meta = append(meta, "subprocess=exited")
		// Exit disposition separates the silent-death causes: a SIGKILL with
		// empty stderr and no trigger= flag is near-certainly the OOM
		// killer, a regular exit code points at the plugin terminating
		// itself. Peak RSS (bytes) corroborates the OOM classification
		// without host access.
		meta = append(meta, "exit="+formatExitStatus(ps))
		if rss := maxRSSBytes(ps); rss > 0 {
			meta = append(meta, "max_rss="+strconv.FormatInt(rss, 10))
		}
	} else if p.startedAt.IsZero() {
		// builtin/in-process — no subprocess to report on
	} else {
		meta = append(meta, "subprocess=running")
	}
	if p.hadHeartbeatFailure() {
		meta = append(meta, "trigger=heartbeat-timeout")
	} else if p.wasKilledLocally() {
		// We sent the kill signal ourselves (shutdown race) — without this
		// flag, our own SIGKILL would wear the OOM killer's fingerprint.
		meta = append(meta, "trigger=local-kill")
	}

	var sb strings.Builder
	if len(meta) > 0 {
		sb.WriteString("\n[")
		sb.WriteString(strings.Join(meta, " "))
		sb.WriteString("]")
	}

	// Prefer a panic/fatal tail when one was captured — it points at the line
	// of provider code that died. Fall back to a tail of recent stderr for
	// OS-level kills (OOM, SIGKILL) that exit before writing anything
	// panic-shaped: the lines just before death can still hint at the
	// resource being processed when it happened.
	if tail := p.crashTail(); len(tail) > 0 {
		// Cap to keep error messages bounded — a panic with hundreds of
		// blocked goroutines could otherwise produce a multi-MB string and
		// bloat Sentry events. Take from the start: Go runtime fatals print
		// the panicking goroutine first, so the most actionable frames are
		// at the beginning. The other goroutines' stacks rarely add value
		// beyond the panicking one's.
		const maxTail = 80
		truncated := false
		if len(tail) > maxTail {
			tail = tail[:maxTail]
			truncated = true
		}
		sb.WriteString("\nplugin stderr (panic/fatal trace):\n")
		sb.WriteString(strings.Join(tail, "\n"))
		if truncated {
			sb.WriteString("\n... (trace truncated)")
		}
	} else if snap := p.stderrSnapshot(); len(snap) > 0 {
		const maxFallback = 30
		if len(snap) > maxFallback {
			snap = snap[len(snap)-maxFallback:]
		}
		sb.WriteString("\nplugin stderr (last ")
		sb.WriteString(strconv.Itoa(len(snap)))
		sb.WriteString(" lines):\n")
		sb.WriteString(strings.Join(snap, "\n"))
	}

	return sb.String()
}

type providerCallbacks struct {
	recording *recording.Asset
	runtime   *Runtime
	// provider is the provider this callback was handed to on connect. A
	// finding stream it opens is checked against that provider's declared
	// finding sources. Nil for callbacks not tied to one provider, which then
	// cannot open finding streams.
	provider *RunningProvider
}

// peerCallbacks is the callback a peer provider is connected with: one started
// to answer a resource or field another provider owns.
//
// It is the same callback the main provider gets from Runtime.Connect. A peer
// is a provider like any other: when it calls GetSharedData or
// CreateSharedResource, the call travels back over this callback into this
// runtime. Connecting a peer with no callback leaves the plugin's callback
// server without an implementation, and its first such call dereferences nil
// in the host process.
func (r *Runtime) peerCallbacks(peer *RunningProvider) *providerCallbacks {
	return &providerCallbacks{runtime: r, provider: peer}
}

// runtimeFromCallback recovers the runtime a builtin provider service is
// connecting on behalf of.
//
// The builtin services (mock, sbom) are single instances shared by every
// runtime in the process, so they cannot keep the runtime in a field: whoever
// connected last would overwrite it, and a concurrent connect would then read
// another runtime's providers and recording. The callback the connect is handed
// already belongs to exactly one runtime, which makes it the right place to
// take it from.
//
// A nil or foreign callback means the caller has no in-process runtime to offer,
// which these services cannot work without - so it is an error rather than a
// dereference.
func runtimeFromCallback(callback plugin.ProviderCallback) (*Runtime, error) {
	cb, ok := callback.(*providerCallbacks)
	if !ok || cb == nil || cb.runtime == nil {
		return nil, errors.New("cannot connect: this provider needs an in-process runtime, and the connect call supplied none")
	}
	return cb.runtime, nil
}

func (p *providerCallbacks) GetRecording(req *plugin.DataReq) (*plugin.ResourceData, error) {
	fields, ok := p.recordedFields(req)
	if !ok {
		return nil, nil
	}

	res := plugin.ResourceData{
		Name:   req.Resource,
		Id:     req.ResourceId,
		Fields: make(map[string]*llx.Result, len(fields)),
	}
	for k, v := range fields {
		res.Fields[k] = v.Result()
	}

	return &res, nil
}

// recordedFields reads a recorded resource for a callback.
//
// Callbacks built for one asset carry that asset's recording directly. The ones
// Runtime.Connect builds do not - they are made for a live connection, which
// has no recording to carry - so they resolve through the runtime's own
// recording, keyed by the connection the request came in on. That is the path a
// recorded asset connected for cross-asset resolution takes (ADR 031), and
// dereferencing the nil is what it used to do instead.
func (p *providerCallbacks) recordedFields(req *plugin.DataReq) (map[string]*llx.RawData, bool) {
	if p.recording != nil {
		resource, ok := p.recording.GetResource(req.Resource, req.ResourceId)
		if !ok {
			return nil, false
		}
		return resource.Fields, true
	}
	if p.runtime == nil || p.runtime.Recording() == nil {
		return nil, false
	}
	return p.runtime.Recording().GetResource(
		llx.AssetRecordingLookup{ConnectionId: req.Connection}, req.Resource, req.ResourceId)
}

func (p *providerCallbacks) GetData(req *plugin.DataReq) (*plugin.DataRes, error) {
	if req.Field == "" {
		res, err := p.runtime.CreateResource(req.Resource, req.Args)
		if err != nil {
			return nil, err
		}

		return &plugin.DataRes{
			Data: &llx.Primitive{
				Type:  string(types.Resource(res.MqlName())),
				Value: []byte(res.MqlID()),
			},
		}, nil
	}

	raw, err := p.runtime.watchAndUpdate(req.Resource, req.ResourceId, req.Field, "")
	if raw == nil {
		return nil, err
	}
	res := raw.Result()
	return &plugin.DataRes{
		Data:         res.Data,
		Error:        res.Error,
		ErrorDetail:  res.ErrorDetail,
		CoverageGaps: res.CoverageGaps,
	}, err
}

func (p *providerCallbacks) Collect(req *plugin.DataRes) error {
	panic("NOT YET IMPLEMENTED")
	return nil
}

func (r *Runtime) EnableResourcesRecording() error {
	if _, ok := r.recording.(recording.Null); !ok {
		return nil
	}

	recording, err := recording.NewWithFile("", recording.RecordingOptions{
		DoRecord:        true,
		PrettyPrintJSON: false,
		DoNotSave:       true,
	})
	if err != nil {
		return err
	}

	return r.SetRecording(recording)
}

// EnsureResourcesRecording makes this runtime record resource data for
// asset, regardless of when it is called relative to the runtime's
// connection. It mounts an in-memory recording if none is mounted (the same
// Null-only swap as EnableResourcesRecording, so a recording the caller
// mounted — e.g. via --record — is never clobbered) and registers asset
// with the mounted recording.
//
// The registration is what makes late enabling work, and it encodes three
// invariants of the recording machinery that callers should not have to
// know: assets are normally registered at CONNECT time (a recording mounted
// afterwards knows no connections), AddData silently drops rows for
// connections the recording does not know, and readers look assets up by
// the identity on the registered asset — so asset should be the one
// carrying the identity readers will use (e.g. the platform-assigned MRN),
// with the connection config whose Id writes are keyed under. An asset with
// no connections mounts the recording and skips registration: the runtime
// has not connected yet, and connect-time registration will cover it.
func (r *Runtime) EnsureResourcesRecording(asset *inventory.Asset) error {
	if err := r.EnableResourcesRecording(); err != nil {
		return err
	}
	if asset == nil || len(asset.Connections) == 0 {
		return nil
	}

	providerID := ""
	var connectionID uint32
	if r.Provider != nil && r.Provider.Instance != nil {
		providerID = r.Provider.Instance.ID
	}
	if r.Provider != nil && r.Provider.Connection != nil {
		connectionID = r.Provider.Connection.Id
	}

	// Register under the config of the runtime's ACTIVE connection when the
	// asset carries several: the recording indexes writes by conf.Id, and
	// AddData silently drops rows for connection ids it does not know — so
	// registering a non-active connection's config would reproduce exactly
	// the silent-drop failure this method exists to prevent. Fall back to
	// the first connection when none matches (or the runtime has not
	// connected yet, where connect-time registration covers the rest).
	conf := asset.Connections[0]
	if connectionID > 0 {
		for _, c := range asset.Connections {
			if c != nil && c.Id == connectionID {
				conf = c
				break
			}
		}
	}
	if conf != nil {
		// A nil connection config cannot be registered (EnsureAsset derefs
		// it); in that case the recording stays mounted and connect-time
		// registration covers the asset once a real connection exists.
		r.recording.EnsureAsset(asset, providerID, connectionID, conf)
	}
	return nil
}

func (r *Runtime) SetRecording(recording llx.Recording) error {
	r.recording = recording
	if r.Provider == nil || r.Provider.Instance == nil {
		log.Warn().Msg("set recording while no provider is set on runtime")
	}
	// The builtin mock and sbom services used to be handed this runtime here,
	// to be read back when they connect. They take it from the connect
	// callback instead: one service instance is shared by every runtime, so a
	// field on it is whichever runtime set a recording most recently, not the
	// one connecting. See runtimeFromCallback.
	return nil
}

// SetMockRecording is only used for test utilities. Please do not use it!
//
// Deprecated: This function may not be necessary anymore, consider removing.
func (r *Runtime) SetMockRecording(anyRecording llx.Recording, providerID string, mockConnection bool) error {
	r.recording = anyRecording

	multiRecording, ok := anyRecording.(recording.MultiAsset)
	if !ok {
		return nil
	}

	assetRecordings := multiRecording.GetAssetRecordings()
	if len(assetRecordings) == 0 {
		return nil
	}
	assetRecording := assetRecordings[0]
	asset := assetRecording.Asset

	provider, ok := r.providers[providerID]
	if !ok {
		return errors.New("cannot set recording, provider '" + providerID + "' not found")
	}

	if mockConnection {
		// Dom: we may need to retain the original asset ID, not sure yet...
		asset.Id = "mock-asset"
		asset.Connections = []*inventory.Config{{
			Id:   Coordinator.NextConnectionId(),
			Type: "mock",
		}}

		callbacks := providerCallbacks{
			recording: assetRecording,
			runtime:   r,
			provider:  provider.Instance,
		}

		provider.Connection, provider.ConnectionError = provider.Instance.Plugin.Connect(&plugin.ConnectReq{
			Asset:        asset,
			Upstream:     r.UpstreamConfig,
			HasRecording: true,
		}, &callbacks)
		if provider.ConnectionError != nil {
			return multierr.Wrap(provider.ConnectionError, "failed to set mock connection for recording")
		}
	}

	if provider.Connection == nil {
		// Dom: we may need to cancel the entire setup here, may need to be reconsidered...
		log.Warn().Msg("recording cannot determine asset, no connection was set up!")
	} else {
		multiRecording.SetAssetRecording(provider.Connection.Id, assetRecording)
	}

	return nil
}

func (r *Runtime) lookupResourceProvider(resource string) (*ConnectedProvider, *resources.ResourceInfo, error) {
	info, err := r.lookupResource(resource)
	if err != nil {
		return nil, nil, err
	}

	if info.Provider == "" {
		// This case happens when the resource is only bridging a resource chain,
		// i.e. it is extending in nature (which we only test for the warning).
		if !info.IsExtension {
			log.Warn().Msg("found a resource without a provider: '" + resource + "'")
		}
		return nil, info, nil
	}

	if provider := r.providers[info.Provider]; provider != nil {
		return provider, info, provider.ConnectionError
	}

	staticProvider, ok := r.Provider.Instance.Plugin.(plugin.StaticProvider)
	if ok {
		log.Debug().
			Str("provider", staticProvider.StaticName()).
			Msg("using static provider for resource field lookup")
		// this ensures we do not create other providers for resources that would normally handle them
		// e.g. asking for 'aws' would normally be handled by the 'aws' provider,
		// but if the main provider is a static provider, we assume it can handle all resources it provides
		return r.Provider, info, r.Provider.ConnectionError
	}

	if err := r.newProviderAllowed("resource '"+resource+"'", info.Provider); err != nil {
		return nil, nil, err
	}

	providerConn := r.Provider.Instance.ID
	crossProviderList := []string{
		"go.mondoo.com/mql/providers/core",
		"go.mondoo.com/mql/providers/network",
		"go.mondoo.com/mql/providers/os",
		"go.mondoo.com/mql/providers/ms365",
		"go.mondoo.com/mql/providers/azure",
		"go.mondoo.com/mql/providers/networkdiscovery",
		"go.mondoo.com/mql/providers/ai",
		"go.mondoo.com/mql/providers/ipinfo",
		"go.mondoo.com/mql/providers/yara",
		// DEPRECATED, remove in v15.0 vv
		// As of v14 every shipped provider uses the version-less
		// "go.mondoo.com/mql/providers/<name>" form above, so nothing built from
		// this tree matches the two blocks below any more. They are NOT dead: a
		// provider is installed and versioned independently of the engine, so a
		// v14+ engine routinely runs against provider binaries released before
		// the ID change, which still report their old IDs from their own
		// <name>.json. Deleting these entries breaks cross-provider calls for
		// those users, silently -- the failure surfaces only as "incorrect
		// provider for asset" at the gate below.
		//
		// ADR 042 retires this whitelist wholesale in v15, replacing it with
		// consumer-declared dependencies. Until then, keep every entry.
		"go.mondoo.com/cnquery/providers/core",
		"go.mondoo.com/cnquery/providers/network",
		"go.mondoo.com/cnquery/providers/os",
		"go.mondoo.com/cnquery/providers/ms365",
		"go.mondoo.com/cnquery/providers/azure",
		"go.mondoo.com/cnquery/providers/networkdiscovery",
		"go.mondoo.com/cnquery/providers/ai",
		"go.mondoo.com/cnquery/providers/ipinfo",
		"go.mondoo.com/cnquery/providers/yara",
		// Providers traditionally had a version indication in their ID. With v10
		// this is no longer necessary (but still supported due to a bug,
		// see https://github.com/mondoohq/mql/pull/3053). This block covers the
		// last providers to carry one; same v15 removal as the block above.
		"go.mondoo.com/cnquery/v9/providers/core",
		"go.mondoo.com/cnquery/v9/providers/network",
		"go.mondoo.com/cnquery/v9/providers/os",
		"go.mondoo.com/cnquery/v9/providers/ms365",
		"go.mondoo.com/cnquery/v9/providers/azure",
		// ^^
	}

	// ADR 042 step 3: the gate accepts a declared dependency OR the legacy
	// whitelist, and logs when only the legacy path matched. Every remaining
	// legacy-only hit is a missing declaration; when that log goes quiet for a
	// release, the whitelist can be deleted (step 5, v15).
	minVersion, declared := r.declaresPeer(r.Provider.Instance, info.Provider)
	legacy := stringx.Contains(crossProviderList, info.Provider)

	if !declared && !legacy {
		log.Debug().Str("infoProvider", info.Provider).Str("connectionProvider", providerConn).Msg("mismatch between expected and received provider, ignoring provider")
		return nil, nil, errors.New("incorrect provider for asset, not adding " + info.Provider)
	}
	if !declared && legacy {
		log.Warn().
			Str("caller", providerConn).
			Str("peer", info.Provider).
			Msg("undeclared cross-provider call, allowed by the legacy whitelist; add it to Requires in the caller's config.go (ADR 042)")
	}

	res, err := r.addProvider(info.Provider)
	if err != nil {
		return nil, nil, multierr.Wrap(err, "failed to start provider '"+info.Provider+"'")
	}

	if err := checkPeerVersion(res.Instance, minVersion); err != nil {
		// res is already registered on the runtime and is never connected, so
		// the next lookup gets this error from it instead of a provider
		// without a connection.
		res.ConnectionError = err
		return nil, nil, err
	}

	res.Connection, res.ConnectionError = res.Instance.Plugin.Connect(&plugin.ConnectReq{
		Features:       r.features,
		Upstream:       r.UpstreamConfig,
		Asset:          r.crossProviderAsset(),
		FindingStreams: true,
	}, r.peerCallbacks(res.Instance))
	if res.ConnectionError != nil {
		return nil, nil, res.ConnectionError
	}

	return res, info, nil
}

func (r *Runtime) lookupResource(resource string) (*resources.ResourceInfo, error) {
	info := r.coordinator.Schema().Lookup(resource)
	if info == nil {
		// Typed for the same reason a missing field is: this is what version
		// skew looks like when a whole resource is new, and the executor has to
		// be able to tell it apart from a genuine failure.
		return nil, &llx.ErrResourceNotFound{Resource: resource}
	}

	// prioritize ids
	resourcesPerProvider := map[string]*resources.ResourceInfo{
		info.Provider: info,
	}
	for _, other := range info.Others {
		resourcesPerProvider[other.Provider] = other
	}

	priority := []string{BuiltinCoreID, r.Provider.Instance.ID}
	for _, id := range slices.Backward(priority) {

		if s := resourcesPerProvider[id]; s != nil {
			info = s
		}
	}
	return info, nil
}

func (r *Runtime) lookupFieldProvider(resource string, field string) (*ConnectedProvider, *resources.ResourceInfo, *resources.Field, error) {
	// First grab the resource from the correct provider
	resourceInfo, err := r.lookupResource(resource)
	if err != nil {
		return nil, nil, nil, err
	}

	// Then find the field we are looking for
	fieldInfo, ok := resourceInfo.Fields[field]
	if !ok {
		// Typed, because the executor has to tell this apart from other
		// failures: a field the reader has never heard of is the signature of
		// version skew, and only skew may be degraded rather than propagated.
		return nil, nil, nil, &llx.ErrFieldNotFound{Resource: resource, Field: field}
	}

	fieldsPerProvider := map[string]*resources.Field{
		fieldInfo.Provider: fieldInfo,
	}

	// Make a flat list of all definitions of this field in all providers
	for _, rI := range resourceInfo.Others {
		if f, ok := rI.Fields[field]; ok {
			fieldsPerProvider[f.Provider] = f

			for _, otherF := range f.Others {
				fieldsPerProvider[otherF.Provider] = otherF
			}
		}
	}

	for _, otherF := range fieldInfo.Others {
		fieldsPerProvider[otherF.Provider] = otherF
	}

	// prioritize ids
	priority := []string{BuiltinCoreID, r.Provider.Instance.ID}
	priorityMatched := false
	for _, id := range slices.Backward(priority) {

		if s := fieldsPerProvider[id]; s != nil {
			fieldInfo = s
			priorityMatched = true
		}
	}

	// Fallback: prefer a provider already running on this runtime over
	// spawning a new one whose connection type may not match the asset.
	//
	// When multiple providers define the same top-level resource (e.g. both
	// `os` and `vsphere` declare a `vulnmgmt` resource), the primary of the
	// aggregate is the first one in a fixed order (core, os, then by name;
	// see extensibleSchema.unsafeRefresh), which is not always the
	// one that fits this asset. If the wrong one
	// gets picked here, Connect() below will be invoked on this runtime's
	// asset with the wrong provider, which typically rejects with
	// ErrUnsupportedProvider and surfaces to users as "unsupported platform"
	// even when the asset is fully supported by the sibling provider.
	//
	// A provider that's already in r.providers has been initialized for this
	// runtime (either as the primary or via a connector's MockConnect — e.g.
	// the sbom provider initializes the os provider this way), so it is
	// known-compatible with the asset. Prefer it over an as-yet-unstarted
	// provider when neither priority entry matched.
	//
	// Only runs when the priority loop didn't pick anything — if core or the
	// active connector was an explicit match, that selection is intentional
	// and must not be overridden.
	if !priorityMatched && r.providers[fieldInfo.Provider] == nil {
		// Sort for determinism only; alphabetical order carries no semantic
		// preference between sibling providers. The selection still has to
		// satisfy "already running on this runtime", so the tie-breaker only
		// matters when two compatible siblings are both initialized — rare in
		// practice. Schema aggregation should ideally make this case
		// impossible, but until then a stable order beats map iteration.
		providerIDs := make([]string, 0, len(fieldsPerProvider))
		for id := range fieldsPerProvider {
			providerIDs = append(providerIDs, id)
		}
		sort.Strings(providerIDs)
		for _, id := range providerIDs {
			if r.providers[id] != nil {
				fieldInfo = fieldsPerProvider[id]
				break
			}
		}
	}

	staticProvider, ok := r.Provider.Instance.Plugin.(plugin.StaticProvider)
	if ok {
		log.Debug().
			Str("provider", staticProvider.StaticName()).
			Msg("using static provider for resource field")
		// this ensures we do not create other providers for resources that would normally handle them
		// e.g. asking for 'aws' would normally be handled by the 'aws' provider,
		// but if the main provider is a static provider, we assume it can handle all resources it provides
		return r.Provider, resourceInfo, fieldInfo, r.Provider.ConnectionError
	}

	if provider := r.providers[fieldInfo.Provider]; provider != nil {
		return provider, resourceInfo, fieldInfo, provider.ConnectionError
	}

	if err := r.newProviderAllowed("field '"+resource+"."+field+"'", fieldInfo.Provider); err != nil {
		return nil, nil, nil, err
	}

	// ADR 042 step 3: the same predicate as the resource path, but **log-only**
	// here. This path allows everything today -- it is how GetSharedData and
	// every query-driven field access reach a foreign provider -- so enforcing
	// it now would break callers that the resource-path gate never saw. The log
	// measures the population first; v15 turns it into the same check.
	if _, declared := r.declaresPeer(r.Provider.Instance, fieldInfo.Provider); !declared {
		log.Warn().
			Str("caller", r.Provider.Instance.ID).
			Str("peer", fieldInfo.Provider).
			Str("resource", resource).
			Str("field", field).
			Msg("undeclared cross-provider field access, allowed for now; add it to Requires in the caller's config.go (ADR 042)")
	}

	res, err := r.addProvider(fieldInfo.Provider)
	if err != nil {
		return nil, nil, nil, multierr.Wrap(err, "failed to start provider '"+fieldInfo.Provider+"'")
	}

	res.Connection, res.ConnectionError = res.Instance.Plugin.Connect(&plugin.ConnectReq{
		Features:       r.features,
		Upstream:       r.UpstreamConfig,
		Asset:          r.crossProviderAsset(),
		FindingStreams: true,
	}, r.peerCallbacks(res.Instance))
	if res.ConnectionError != nil {
		return nil, nil, nil, res.ConnectionError
	}

	return res, resourceInfo, fieldInfo, nil
}

func (r *Runtime) Schema() resources.ResourcesSchema {
	return r.coordinator.Schema()
}

// AssetRoot implements llx.AssetRootSource: the root of the connected asset's
// tree (ADR 031).
//
// The connection's answer wins. A provider's static declaration has to cover
// every platform it serves, so for `os` it is the `os.any` union; the connection
// knows which family it actually reached and says so in ConnectRes. Preferring
// it is what makes `_` on a Linux host mean `os.linux`, so the query is bounded
// by what that platform has rather than by the union of every platform. The
// concrete root is a member of the declared union, so this is a refinement of
// the declaration and not a disagreement with it.
//
// Falls back to the static declaration when the connection says nothing, which
// is every provider that has not implemented this yet, and to "" when there is
// no root at all - where `_` keeps failing.
//
// Only the main provider is consulted. A runtime can have several providers
// attached - a cross-provider call adds one - but they are all answering about
// the same asset, and the asset is rooted where its own connection put it.
func (r *Runtime) AssetRoot() string {
	if r.Provider == nil {
		return ""
	}
	if root := r.Provider.Connection.GetRoot(); root != "" {
		return root
	}
	return r.DeclaredAssetRoot()
}

// DeclaredAssetRoot implements llx.AssetRootSource: the root the provider
// declares statically, which for a multi-platform provider is the union of its
// roots.
func (r *Runtime) DeclaredAssetRoot() string {
	if r.Provider == nil || r.Provider.Instance == nil {
		return ""
	}
	return r.Provider.Instance.Root
}

// TranslationsFor implements llx.TranslationSource, so a compile that has a
// runtime has the downgrade catalog too (ADR 040 part 6).
//
// This is what makes the mechanism reachable without any caller assembling it:
// mql is the only compiler there is, so whatever compiles content - here or in
// anything built on this - reaches the catalog through the runtime it already
// has. The lookup is lazy and cached, so a compile that emits no fallbacks
// starts no providers.
func (r *Runtime) TranslationsFor(provider string) []*llx.TranslationStep {
	r.translationsOnce.Do(func() {
		r.translations = NewTranslationSource(r)
	})
	return r.translations.TranslationsFor(provider)
}

// UnavailableTranslationProviders names providers whose catalog could not be
// read during this runtime's compiles, for the one aggregate warning.
func (r *Runtime) UnavailableTranslationProviders() UnavailableProviders {
	if r.translations == nil {
		return nil
	}
	if src, ok := r.translations.(*translationSource); ok {
		return src.Unavailable()
	}
	return nil
}

func (r *Runtime) asset() *inventory.Asset {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.Provider == nil || r.Provider.Connection == nil {
		return nil
	}
	return r.Provider.Connection.Asset
}

// declaresPeer reports whether the calling provider declares a dependency on
// the target provider, and the floor it declared (ADR 042 step 3).
//
// The declaration of record is `Requires` in the caller's own config.go,
// carried into its manifest. Matching is by ID first and name second.
//
// The name fallback is not laziness about identity. Every provider built from
// this tree uses the version-less `go.mondoo.com/mql/providers/<name>` ID, but
// providers are installed and versioned independently of the engine, so a v14
// caller routinely runs against a peer binary released before that change,
// which reports `go.mondoo.com/cnquery[/v9]/providers/<name>` from its own
// <name>.json. A declaration naming the normalized ID would not match it.
//
// Getting that wrong would not merely reject a call -- the legacy whitelist
// would still allow it -- it would log a correctly-declared call as
// "legacy-only". That log is the retirement signal for the whitelist itself
// (ADR 042 step 5: delete it after a release with zero legacy-only hits), so
// false positives from mixed installs would keep the condition from ever being
// met. The fallback retires with the whitelist, not before.
func (r *Runtime) declaresPeer(caller *RunningProvider, targetProviderID string) (string, bool) {
	if caller == nil {
		return "", false
	}
	if caller.ID == targetProviderID {
		return "", true
	}

	targetName := path.Base(targetProviderID)
	for _, dep := range caller.Requires {
		if dep.ID == targetProviderID || (dep.Name != "" && dep.Name == targetName) {
			return dep.MinVersion, true
		}
	}
	return "", false
}

// checkPeerVersion reports whether a started peer satisfies the floor the
// caller declared.
//
// This is the runtime half of the split in ADR 042: the build checks that a
// referenced resource *exists* in the peer's schema, because mid-PR the peer's
// config.go still carries the pre-release version and a build-time comparison
// would fail with the resource sitting right there. The version is checked
// here, against the peer that is actually installed -- the only place the two
// can genuinely disagree.
//
// A mismatch fails the call rather than warning, which is safe because the
// declared floor and the support boundary are the same number: floors start at
// lrcore.SupportedBaseline (13.0.0), and v14 deprecates everything below
// v13.0.0, so a refused peer is one that is already out of support. A floor
// above the baseline only ever comes from referencing a field that peer version
// genuinely does not have, where proceeding would produce a null that reads as
// a passing check.
func checkPeerVersion(peer *RunningProvider, minVersion string) error {
	if minVersion == "" || peer == nil || peer.Version == "" {
		return nil
	}
	diff, err := (semver.Parser{}).Compare(peer.Version, minVersion)
	if err != nil {
		// An unparseable version on either side is not evidence of a mismatch;
		// reporting one would break a call over a formatting problem.
		return nil
	}
	if diff < 0 {
		return errors.New("provider " + peer.Name + " " + peer.Version +
			" is older than the required " + minVersion)
	}
	return nil
}
