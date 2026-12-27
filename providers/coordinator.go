// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"fmt"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/cockroachdb/errors"
	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/go-plugin"
	"github.com/muesli/termenv"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/logger"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	pp "go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/recording"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/providers-sdk/v1/upstream/health"
	coreconf "go.mondoo.com/mql/providers/core/config"
)

//go:generate mockgen -source=./coordinator.go -destination=./mock_coordinator.go -package=providers
//go:generate mockgen -source=../providers-sdk/v1/plugin/interface.go -destination=./mock_plugin_interface.go -package=providers
//go:generate mockgen -source=../providers-sdk/v1/resources/schema.go -destination=./mock_schema.go -package=providers

type ProvidersCoordinator interface {
	NextConnectionId() uint32
	NewRuntime() *Runtime
	NewRuntimeFrom(parent *Runtime) *Runtime
	RuntimeFor(asset *inventory.Asset, parent *Runtime) (*Runtime, error)
	RemoveRuntime(runtime *Runtime)
	GetRunningProvider(id string, update UpdateProvidersConfig) (*RunningProvider, error)
	SetProviders(providers Providers)
	Providers() Providers
	DeactivateProviderDiscovery()
	LoadSchema(name string) (resources.ResourcesSchema, error)
	Schema() resources.ResourcesSchema
	Shutdown()
}

var BuiltinCoreID = coreconf.Config.ID

var Coordinator ProvidersCoordinator

func newCoordinator() *coordinator {
	c := &coordinator{
		runningByID: map[string]*RunningProvider{},
		runtimes:    map[string]*Runtime{},
		schema:      newExtensibleSchema(),
	}
	c.schema.coordinator = c
	return c
}

type coordinator struct {
	lastConnectionID uint32
	connectionsLock  sync.Mutex

	// providersMu guards providers. It is a leaf lock: it is taken while
	// holding mutex (unsafeStartProvider) and while holding schema.sync
	// (extensibleSchema.unsafeLoadAll -> LoadSchema), so it must never be
	// held while acquiring either of those.
	//
	// providers is only ever replaced wholesale, never mutated in place.
	// That is enforced rather than assumed: SetProviders stores a clone and
	// Providers returns one, so no caller holds an alias of the published
	// map. It has to be, because callers do mutate what they are handed —
	// EnsureProvider adds the builtin connection providers, and
	// installDependencies adds freshly installed dependencies — while
	// LoadSchema reads the published map under providersMu without
	// coordinator.mutex to keep the lock order below acyclic. Concurrent
	// map read and write is a fatal runtime error, not a recoverable one.
	providersMu sync.RWMutex
	providers   Providers
	runningByID map[string]*RunningProvider

	unprocessedRuntimes []*Runtime
	runtimes            map[string]*Runtime
	runtimeCnt          int
	// retainedRuntimes are closed runtimes that are still called back
	// through, for the children connected through them (retainClosedRuntime).
	retainedRuntimes []retainedRuntime
	// mutex guards runningByID and the runtime bookkeeping. Lock order is
	// mutex -> schema.sync -> providersMu: unsafeStartProvider holds mutex
	// while it calls schema.Add (so a provider is never visible before its
	// schema is registered), and schema lookups hold schema.sync while they
	// call LoadSchema, which therefore must not take mutex. Doing so wedged
	// scans in an ABBA deadlock; see TestCoordinatorSchemaLockOrder.
	mutex  sync.Mutex
	schema extensibleSchema

	// reportedStartFailures remembers which providers already had a start
	// failure reported to the Mondoo Platform, so a broken provider that is
	// retried on every asset of an inventory reports once per process, not
	// once per asset. Guarded by mutex; initialized lazily so bare
	// &coordinator{} literals (tests) stay valid.
	reportedStartFailures map[string]struct{}
}

type builtinProvider struct {
	Runtime *RunningProvider
	Config  *pp.Provider
}

type UpdateProvidersConfig struct {
	// if true, will try to update providers when new versions are available
	Enabled bool
	// seconds until we try to refresh the providers version again
	RefreshInterval int
}

type ProviderVersions struct {
	Providers []ProviderVersion `json:"providers"`
}

type ProviderVersion struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

func (c *coordinator) NextConnectionId() uint32 {
	c.connectionsLock.Lock()
	defer c.connectionsLock.Unlock()
	c.lastConnectionID++
	return c.lastConnectionID
}

func (c *coordinator) NewRuntime() *Runtime {
	return c.newRuntime()
}

func (c *coordinator) newRuntime() *Runtime {
	res := &Runtime{
		coordinator:     c,
		providers:       map[string]*ConnectedProvider{},
		recording:       recording.Null{},
		fields:          newFieldCache(),
		shutdownTimeout: defaultShutdownTimeout,
		AutoUpdate: UpdateProvidersConfig{
			Enabled: true,
		},
	}

	c.mutex.Lock()
	c.unprocessedRuntimes = append(c.unprocessedRuntimes, res)
	c.runtimeCnt++
	cnt := c.runtimeCnt
	c.mutex.Unlock()
	log.Debug().Msg("Started a new runtime (" + strconv.Itoa(cnt) + " total)")

	return res
}

func (c *coordinator) NewRuntimeFrom(parent *Runtime) *Runtime {
	res := c.NewRuntime()
	res.UpstreamConfig = parent.UpstreamConfig
	res.AutoUpdate = parent.AutoUpdate
	res.recording = parent.Recording()
	maps.Copy(res.providers, parent.providers)
	return res
}

// RuntimeFor an asset will return a new or existing runtime for a given asset.
// If a runtime for this asset already exists, it will re-use it. If the runtime
// is new, it will create it and detect the provider.
// The asset and parent must be defined.
func (c *coordinator) RuntimeFor(asset *inventory.Asset, parent *Runtime) (*Runtime, error) {
	c.mutex.Lock()
	c.unsafeRefreshRuntimes()
	res := c.unsafeGetAssetRuntime(asset)
	c.mutex.Unlock()
	if res != nil {
		return res, nil
	}

	res = c.NewRuntimeFrom(parent)
	return res, res.DetectProvider(asset)
}

// Only call this with a mutex lock around it!
func (c *coordinator) unsafeRefreshRuntimes() {
	var remaining []*Runtime
	for i := range c.unprocessedRuntimes {
		rt := c.unprocessedRuntimes[i]
		if rt.isClosed.Load() {
			continue
		}
		if asset := rt.asset(); asset == nil || !c.unsafeSetAssetRuntime(asset, rt) {
			remaining = append(remaining, rt)
		}
	}
	c.unprocessedRuntimes = remaining
}

func (c *coordinator) unsafeGetAssetRuntime(asset *inventory.Asset) *Runtime {
	if asset.Mrn != "" {
		if rt := c.runtimes[asset.Mrn]; rt != nil {
			return rt
		}
	}
	for _, id := range asset.PlatformIds {
		if rt := c.runtimes[id]; rt != nil {
			return rt
		}
	}
	return nil
}

// unsafeSetAssetRuntime registers a runtime under its asset's MRN and
// platform ids. An id another open runtime is registered under stays that
// runtime's: a second runtime for the same asset does not take the first
// one's place. It reports whether the runtime is registered under any id; one
// that is not stays among the unprocessed runtimes, where the providers it
// uses still count as used.
func (c *coordinator) unsafeSetAssetRuntime(asset *inventory.Asset, runtime *Runtime) bool {
	found := false
	set := func(key string) {
		if other := c.runtimes[key]; other != nil && other != runtime && !other.isClosed.Load() {
			return
		}
		c.runtimes[key] = runtime
		found = true
	}
	if asset.Mrn != "" {
		set(asset.Mrn)
	}
	for _, id := range asset.PlatformIds {
		set(id)
	}
	return found
}

// RemoveRuntime will remove a runtime from the coordinator. This can potentially
// shutdown a running provider if it's not referenced by another runtime.
func (c *coordinator) RemoveRuntime(runtime *Runtime) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.unsafeRefreshRuntimes()

	// Only what is registered as this runtime is removed: another runtime
	// for the same asset keeps its place.
	if asset := runtime.asset(); asset != nil {
		unset := func(key string) {
			if c.runtimes[key] == runtime {
				delete(c.runtimes, key)
			}
		}
		if asset.Mrn != "" {
			unset(asset.Mrn)
		}
		for _, id := range asset.PlatformIds {
			unset(id)
		}
	}

	c.unsafeRefreshRetainedRuntimes()

	// Shut down providers that are no longer referenced by any runtime.
	// Build a set of provider IDs still in use.
	usedProviders := map[string]bool{}
	for _, rt := range c.runtimes {
		for _, id := range rt.ConnectedProviderIDs() {
			usedProviders[id] = true
		}
	}
	for _, rt := range c.unprocessedRuntimes {
		for _, id := range rt.ConnectedProviderIDs() {
			usedProviders[id] = true
		}
	}
	for _, retained := range c.retainedRuntimes {
		for _, id := range retained.runtime.ConnectedProviderIDs() {
			usedProviders[id] = true
		}
	}

	for _, p := range c.runningByID {
		if p.isCloseOrShutdown() {
			log.Warn().Str("provider", p.Name).Msg("removing closed provider")
			delete(c.runningByID, p.ID)
			continue
		}
		if !usedProviders[p.ID] {
			log.Debug().Msg("shutting down idle provider " + p.Name)
			if err := c.stop(p); err != nil {
				log.Warn().Err(err).Str("provider", p.Name).Msg("failed to shut down provider")
			}
		}
	}

	// If all providers have been killed, reset the connection IDs back to 0
	if len(c.runningByID) == 0 {
		c.connectionsLock.Lock()
		defer c.connectionsLock.Unlock()
		c.lastConnectionID = 0
	}
}

// retainedRuntime is a closed runtime that is still called back through.
type retainedRuntime struct {
	runtime *Runtime
	// closedWith are the providers the runtime had when it was first called
	// back through after it was closed. Closing it disconnected them already.
	closedWith map[*ConnectedProvider]struct{}
}

// retainClosedRuntime keeps counting the providers of a closed runtime as used
// while its connection is kept for the children connected through it, so
// RemoveRuntime does not shut down a provider the runtime started for them.
//
// A provider keeps a parent connection after its runtime is closed as long as
// children connected through it are open (RestartableProvider.Disconnect),
// and the children share the resources the parent connection created. Those
// resources call other providers through the parent's runtime: a Kubernetes
// Ingress asset reads the certificates of its TLS Secret through the
// namespace runtime that discovered the Ingress. cnspec closes that runtime
// once the children are connected, while they are still being scanned.
func (c *coordinator) retainClosedRuntime(r *Runtime) {
	if !r.retainedByChildren() {
		return
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	for _, retained := range c.retainedRuntimes {
		if retained.runtime == r {
			return
		}
	}
	c.retainedRuntimes = append(c.retainedRuntimes, retainedRuntime{
		runtime:    r,
		closedWith: r.connectedProviders(),
	})
}

// unsafeRefreshRetainedRuntimes drops the retained runtimes whose connection is
// not kept anymore, and with them the providers they connected after they
// were closed. Only call this with a mutex lock around it!
func (c *coordinator) unsafeRefreshRetainedRuntimes() {
	var remaining []retainedRuntime
	for _, retained := range c.retainedRuntimes {
		if retained.runtime.retainedByChildren() {
			remaining = append(remaining, retained)
			continue
		}
		retained.runtime.releaseProvidersExcept(retained.closedWith)
	}
	c.retainedRuntimes = remaining
}

func (c *coordinator) GetRunningProvider(id string, update UpdateProvidersConfig) (*RunningProvider, error) {
	return c.getRunningProvider(id, update, nil)
}

// addProviderTo starts the provider, or reuses its running instance, and
// connects it to the runtime before the coordinator lock is released.
//
// Done in two steps, GetRunningProvider and then AddConnectedProvider, a
// RemoveRuntime of another runtime could run in between. It shuts down every
// provider that no runtime has connected, so it would kill the provider this
// runtime had just started, and the scan would fail with a provider crash
// (`uptime=1ms trigger=local-kill`).
//
// Lock order: RemoveRuntime already takes the runtime's lock while holding the
// coordinator's, and the runtime's lock never wraps a coordinator call.
func (c *coordinator) addProviderTo(r *Runtime, id string) (*ConnectedProvider, error) {
	var res *ConnectedProvider
	_, err := c.getRunningProvider(id, r.AutoUpdate, func(running *RunningProvider) {
		res = &ConnectedProvider{Instance: running}
		r.AddConnectedProvider(res)
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

// testHookProviderPicked, when set by a test, runs right after
// getRunningProvider has picked the provider instance, still under the
// coordinator lock.
var testHookProviderPicked func()

// getRunningProvider returns the running instance of a provider, starting it
// if needed. When connect is set, it is called with the instance while the
// coordinator lock is still held.
func (c *coordinator) getRunningProvider(id string, update UpdateProvidersConfig, connect func(*RunningProvider)) (*RunningProvider, error) {
	c.mutex.Lock()
	running := c.runningByID[id]
	var err error
	if running == nil {
		running, err = c.unsafeStartProvider(id, update)
	}
	if err == nil {
		if testHookProviderPicked != nil {
			testHookProviderPicked()
		}
		if connect != nil {
			connect(running)
		}
	}

	// Decide under the lock whether this is the provider's first start
	// failure; the report itself (a synchronous HTTP call) runs after the
	// unlock so it never stalls other providers' starts.
	firstFailure := false
	if err != nil {
		if c.reportedStartFailures == nil {
			c.reportedStartFailures = map[string]struct{}{}
		}
		if _, reported := c.reportedStartFailures[id]; !reported {
			c.reportedStartFailures[id] = struct{}{}
			firstFailure = true
		}
	}
	c.mutex.Unlock()

	if err != nil {
		if firstFailure {
			c.reportProviderStartFailure(id, err)
		}
		return nil, err
	}
	return running, nil
}

// sendProviderStartFailureFn is a seam over health.ReportError so tests can
// observe what gets reported without a configured service account or a live
// network call. health.ReportError swallows its own errors and returns
// nothing, and it no-ops when no service account is configured.
var sendProviderStartFailureFn = func(errMsg string, tags map[string]string) {
	health.ReportError("mql", mql.Version, mql.Build, errMsg, health.WithTags(tags))
}

// reportProviderStartFailure reports a provider that never came up to the
// Mondoo Platform, tagged so the platform classifies it as a dedicated
// provider_start.failed record instead of a generic error report
// (server#22011). Without this, a provider whose go-plugin subprocess fails
// the initial handshake — killed binary, wrong architecture, missing
// libraries — is invisible fleet-wide. Called once per provider per process
// (see reportedStartFailures) and without coordinator locks held.
func (c *coordinator) reportProviderStartFailure(id string, err error) {
	name := id
	version := ""
	providerPath := ""
	if provider, ok := c.lookupProvider(id); ok {
		if provider.Name != "" {
			name = provider.Name
		}
		version = provider.Version
		providerPath = provider.Path
	}
	tags := map[string]string{
		health.TagReportKind: health.ReportKindProviderStartFailure,
		health.TagProvider:   name,
		health.TagOS:         runtime.GOOS,
		health.TagArch:       runtime.GOARCH,
	}
	if version != "" {
		tags[health.TagProviderVersion] = version
	}
	if kind := classifyProviderStartFailure(err.Error()); kind != "" {
		tags[health.TagFailureKind] = kind
	}
	home, _ := os.UserHomeDir()
	msg := scrubStartFailureReport("failed to start provider '"+name+"': "+err.Error(), providerPath, home)
	sendProviderStartFailureFn(msg, tags)
}

// ownerGroupNameRe matches the bracketed user/group names in go-plugin's
// "Additional notes about plugin" block ("Owner: 501 [jsmith] (current: 501
// [jsmith])"), keeping the numeric ids.
var ownerGroupNameRe = regexp.MustCompile(`\b((?:Owner|Group|current): -?[0-9]+) \[[^\]]*\]`)

// scrubStartFailureReport redacts host-identifying detail from a start
// failure report before it is sent upstream: the provider's install path
// (which on a user install sits under the home directory and names the
// user — in the fork/exec error and in go-plugin's "Path:" note), the home
// directory anywhere else in the message (e.g. in dynamic linker stderr
// lines), and the local user/group names go-plugin prints. The numeric
// ids and everything diagnostic stay. The local log line is NOT scrubbed —
// the operator debugging their own host wants the real paths.
func scrubStartFailureReport(msg, providerPath, home string) string {
	// The provider path first: it usually sits under home, and replacing
	// home first would break the match.
	if providerPath != "" {
		msg = strings.ReplaceAll(msg, providerPath, "<providers>/"+filepath.Base(providerPath))
	}
	if home != "" {
		msg = strings.ReplaceAll(msg, home, "~")
	}
	return ownerGroupNameRe.ReplaceAllString(msg, "$1")
}

// enrichStartFailure attaches what was observed of a failed subprocess start
// — exit disposition and a stderr tail — to the error itself, so both the
// local log line and the platform report carry it. The dynamic linker's
// "cannot open shared object file" lines land in stderr, which is the whole
// diagnosis for the missing-libraries cause. Wraps with %w so the original
// chain (e.g. os.ErrNotExist under a fork/exec failure) stays reachable for
// errors.Is/As; returns the error unchanged when nothing was observed.
func enrichStartFailure(err error, ps *os.ProcessState, stderr []string) error {
	diag := startFailureDiagnostics(ps, stderr)
	if diag == "" {
		return err
	}
	return fmt.Errorf("%w%s", err, diag)
}

// startFailureDiagnostics renders what was observed of a plugin subprocess
// that failed to start: its exit disposition when it ran at all, and a
// bounded tail of its stderr. Returns "" when nothing was observed, so a
// binary that never started adds no noise.
func startFailureDiagnostics(ps *os.ProcessState, stderr []string) string {
	var sb strings.Builder
	if ps != nil {
		sb.WriteString("\n[exit=")
		sb.WriteString(formatExitStatus(ps))
		if rss := maxRSSBytes(ps); rss > 0 {
			sb.WriteString(" max_rss=")
			sb.WriteString(strconv.FormatInt(rss, 10))
		}
		sb.WriteString("]")
	}
	if len(stderr) > 0 {
		// Keep the LAST lines: with a line budget, what the process printed
		// just before it died says more than its startup banner.
		const maxTail = 20
		truncated := false
		if len(stderr) > maxTail {
			stderr = stderr[len(stderr)-maxTail:]
			truncated = true
		}
		sb.WriteString("\nplugin stderr:")
		if truncated {
			sb.WriteString("\n... (truncated)")
		}
		for _, line := range stderr {
			sb.WriteString("\n")
			sb.WriteString(line)
		}
	}
	return sb.String()
}

// classifyProviderStartFailure maps a start failure's error text to a coarse
// failure kind for the platform's provider_start.failed record. It matches
// the Unix os/exec error shapes (gated on "fork/exec" so a file error from,
// say, reading a resources json is not mistaken for a binary problem) and
// go-plugin's handshake messages. Anything it does not recognize stays
// unclassified ("") — the full message travels with the report either way,
// and a wrong kind is worse than none.
func classifyProviderStartFailure(msg string) string {
	if strings.Contains(msg, "fork/exec") {
		switch {
		case strings.Contains(msg, "exec format error"):
			return "exec_format"
		case strings.Contains(msg, "permission denied"):
			return "permission"
		case strings.Contains(msg, "no such file or directory"):
			return "missing_binary"
		}
		return "exec"
	}
	switch {
	case strings.Contains(msg, "Unrecognized remote plugin message"):
		return "handshake"
	case strings.Contains(msg, "timeout while waiting for plugin to start"):
		return "timeout"
	case strings.Contains(msg, "installed schema-only"):
		return "incomplete_install"
	case strings.Contains(msg, "cannot find provider"):
		return "not_installed"
	}
	return ""
}

// lookupProvider reads a single entry from the published snapshot. Callers on
// the provider-start path use this rather than Providers, which has to clone
// the whole map to hand it out safely.
func (c *coordinator) lookupProvider(id string) (*Provider, bool) {
	c.providersMu.RLock()
	defer c.providersMu.RUnlock()
	provider, ok := c.providers[id]
	return provider, ok
}

// unsafeResolveProvider finds an installed provider by id, re-listing once if
// the published snapshot doesn't have it. A snapshot goes stale on the
// install-on-demand path: EnsureProvider installs the provider an asset needs
// and adds it to the map it was handed, which is the caller's own copy, so the
// coordinator never sees that write. Install resets CachedProviders, so
// re-listing re-scans disk and picks it up. When the id is simply unknown the
// re-list is cheap — ListActive rebuilds its map from CachedProviders without
// touching disk.
//
// It is called with coordinator.mutex held and takes only providersMu, which
// is the documented order: mutex -> schema.sync -> providersMu.
func (c *coordinator) unsafeResolveProvider(id string) (*Provider, error) {
	if provider, ok := c.lookupProvider(id); ok {
		return provider, nil
	}

	refreshed, err := ListActive()
	if err != nil {
		return nil, err
	}
	c.SetProviders(refreshed)

	provider, ok := refreshed[id]
	if !ok {
		return nil, errors.New("cannot find provider " + id)
	}
	return provider, nil
}

// unsafeStartProvider will start a provider and add it to the list of running providers. Must be called
// with a mutex lock around it.
func (c *coordinator) unsafeStartProvider(id string, update UpdateProvidersConfig) (*RunningProvider, error) {
	if x, ok := builtinProviders[id]; ok {
		// We don't warn for core providers, which are the only providers
		// built into the binary (for now).
		if id != BuiltinCoreID && id != mockProvider.ID && id != sbomProvider.ID &&
			id != recordingProviderInstance.ID && id != iacProvider.ID {
			log.Warn().Msg("using builtin provider for " + x.Config.Name)
		}
		if id == mockProvider.ID {
			mp := x.Runtime.Plugin.(*mockProviderService)
			mp.Init(x.Runtime)
		}
		if id == sbomProvider.ID {
			mp := x.Runtime.Plugin.(*sbomProviderService)
			mp.Init(x.Runtime)
		}

		// The provenance stamp (ADR 040 part 1) is applied once at init, see
		// stampBuiltinSchemas: the schema object is shared with the
		// aggregate, which reads it under schema.sync while we hold mutex.
		c.schema.Add(id, x.Runtime.Schema)
		return x.Runtime, nil
	}

	provider, err := c.unsafeResolveProvider(id)
	if err != nil {
		return nil, err
	}

	if update.Enabled {
		// We do not stop on failed updates. Up until some other errors happens,
		// things are still functional. We want to consider failure, possibly
		// with a config entry in the future.
		updated, err := TryProviderUpdate(provider, update)
		if err != nil {
			log.Error().
				Err(err).
				Str("provider", provider.Name).
				Msg("failed to update provider")
		} else {
			provider = updated
		}
	}

	// Without a binary the exec below can only fail with an obscure
	// fork/exec error, so catch schema-only installations here. With
	// auto-update enabled, TryProviderUpdate above already completed such an
	// installation, so this only fires when auto-update is off or the
	// completing download failed (logged right above).
	if !provider.HasBinary {
		if update.Enabled {
			return nil, errors.New("provider '" + provider.Name + "' is installed schema-only and completing its installation failed")
		}
		return nil, errors.New("provider '" + provider.Name + "' is installed schema-only and has no binary to run; install it fully or enable auto-update")
	}

	// LoadResources is idempotent and safe under concurrent calls; it
	// also synchronizes the Schema read below via Provider.schemaMu.
	if err := provider.LoadResources(); err != nil {
		return nil, errors.Wrap(err, "failed to load provider "+id+" resources info")
	}

	// crashLog tees the plugin subprocess's stderr to logger.LogOutputWriter
	// (so terminal output is unchanged) while keeping the most recent lines
	// in a ring buffer. handlePluginError reads from it on crash to surface
	// the actual panic/fatal trace in the error sent to Sentry — without it,
	// the only thing that reaches error tracking is the gRPC "Unavailable: EOF"
	// rendering of the dropped connection. The buffer is shared across plugin
	// restarts triggered by RestartableProvider.Reconnect().
	crashLog := newCrashLogBuffer(logger.LogOutputWriter, defaultCrashLogLines)

	// procTracker follows the current plugin subprocess (across restarts) so
	// crash diagnostics can report how it died: exit code vs. signal
	// (SIGKILL with empty stderr ≈ OOM killer) and peak RSS.
	procTracker := &processTracker{}

	// On Windows the plugin transport is loopback TCP and the client picks the
	// port range; see plugin_ports.go for why go-plugin's own default is not
	// acceptable and how the range is resolved. Other platforms ignore it.
	ports, err := resolvePluginPortRange()
	if err != nil {
		return nil, errors.Wrap(err, "failed to start provider "+id)
	}

	// lastCmd remembers the subprocess of the most recent connect attempt so
	// the initial-start failure path below can report how it ended. Written
	// again by reconnect attempts later, but only read here, before the
	// supervised provider exists.
	var lastCmd *exec.Cmd

	connectFunc := func() (pp.ProviderPlugin, *plugin.Client, error) {
		pluginCmd := exec.Command(provider.binPath(), []string{"run_as_plugin", "--log-level", zerolog.GlobalLevel().String()}...)
		lastCmd = pluginCmd

		addColorConfig(pluginCmd)
		addProxyConfig(pluginCmd)

		pluginLogger := &hclogger{Logger: log.Logger}
		pluginLogger.SetLevel(hclog.Warn)
		client := plugin.NewClient(&plugin.ClientConfig{
			HandshakeConfig: pp.Handshake,
			Plugins:         pp.PluginMap,
			Cmd:             pluginCmd,
			AllowedProtocols: []plugin.Protocol{
				plugin.ProtocolNetRPC, plugin.ProtocolGRPC,
			},
			Logger:   pluginLogger,
			Stderr:   newProviderOutputWriter(crashLog, provider, pluginCmd),
			MinPort:  ports.Min,
			MaxPort:  ports.Max,
			AutoMTLS: providerTransportUsesMTLS(),
		})

		// Connect via RPC
		rpcClient, err := client.Client()
		if err != nil {
			client.Kill()
			return nil, nil, errors.Wrap(err, "failed to initialize plugin client")
		}

		// Request the plugin
		pluginName := "provider"
		raw, err := rpcClient.Dispense(pluginName)
		if err != nil {
			client.Kill()
			return nil, nil, errors.Wrap(err, "failed to call "+pluginName+" plugin")
		}

		// Track only after the handshake succeeds: a failed reconnect
		// attempt must not re-point the tracker away from the previous
		// (crashed) subprocess, whose exit disposition is what crash
		// diagnostics still need to report.
		procTracker.track(client, pluginCmd)

		// connectFunc runs for the first start and for every restart, so a
		// provider started or restarted while diagnostics are on joins them.
		startDiagnosticsOnNewProcess(raw.(pp.ProviderPlugin), provider.Name)

		return raw.(pp.ProviderPlugin), client, nil
	}

	plug, client, err := connectFunc()
	if err != nil {
		var ps *os.ProcessState
		if lastCmd != nil {
			ps = lastCmd.ProcessState
		}
		return nil, enrichStartFailure(err, ps, crashLog.Snapshot())
	}

	c.schema.Add(provider.ID, provider.Schema)

	res, err := SupervisedRunningProvider(provider.Name, provider.ID, plug, client, provider.Schema, connectFunc)
	if err != nil {
		return nil, err
	}
	res.Version = provider.Version
	res.Requires = provider.Requires
	res.Root = provider.Root
	res.crashLog = crashLog
	res.proc = procTracker
	c.runningByID[res.ID] = res

	return res, nil
}

// SetProviders publishes a snapshot of providers. It clones because callers
// keep and mutate the map they pass (ListActive hands its map to
// installDependencies), and the published one is read by LoadSchema under
// providersMu alone.
func (c *coordinator) SetProviders(providers Providers) {
	c.providersMu.Lock()
	c.providers = maps.Clone(providers)
	c.providersMu.Unlock()
}

// Providers returns a snapshot of the installed providers. It is a clone:
// callers mutate what they get (see EnsureProvider), and the published map
// is read concurrently by LoadSchema. Writes to the returned map are local
// to the caller — a provider installed that way is picked up by the next
// ListActive, which re-scans after Install resets the cache.
func (c *coordinator) Providers() Providers {
	c.providersMu.RLock()
	defer c.providersMu.RUnlock()
	return maps.Clone(c.providers)
}

// stop will stop a provider and remove it from the list of running providers. Must be called
// with a mutex lock around it.
func (c *coordinator) stop(provider *RunningProvider) error {
	found := c.runningByID[provider.ID]
	if found != nil {
		delete(c.runningByID, provider.ID)
	}
	return provider.Shutdown()
}

func (c *coordinator) Shutdown() {
	c.mutex.Lock()
	defer c.mutex.Unlock()

	for _, provider := range c.runningByID {
		if err := provider.Shutdown(); err != nil {
			log.Warn().Err(err).Str("provider", provider.Name).Msg("failed to shut down provider")
		}
		provider.KillClient()
	}
	c.runningByID = map[string]*RunningProvider{}
	c.runtimes = map[string]*Runtime{}
	c.runtimeCnt = 0
	c.unprocessedRuntimes = []*Runtime{}
	c.schema.Close()
}

func (c *coordinator) DeactivateProviderDiscovery() {
	// Setting these to the max int means they are never behind the
	// LastProviderInstall generation, so the schema never reloads from disk.
	c.schema.sync.Lock()
	c.schema.lastRefreshed = math.MaxInt64
	c.schema.checkedInstall = math.MaxInt64
	c.schema.sync.Unlock()
}

func (c *coordinator) Schema() resources.ResourcesSchema {
	return &c.schema
}

// LoadSchema for a given provider. Providers also cache their Schemas, so
// calling this with the same provider multiple times will use the loaded
// cached schema after the first call.
//
// It is called by extensibleSchema with schema.sync held, so it must not
// take c.mutex (unsafeStartProvider holds c.mutex while it waits for
// schema.sync in schema.Add — the two would deadlock). Nothing here needs
// it: builtinProviders is immutable, providers has its own lock, and
// LoadResources synchronizes itself.
func (c *coordinator) LoadSchema(name string) (resources.ResourcesSchema, error) {
	if x, ok := builtinProviders[name]; ok {
		return x.Runtime.Schema, nil
	}

	provider, ok := c.lookupProvider(name)
	if !ok {
		return nil, errors.New("cannot find provider '" + name + "'")
	}

	// LoadResources is idempotent and safe under concurrent calls; it
	// also synchronizes the Schema read below via Provider.schemaMu.
	if err := provider.LoadResources(); err != nil {
		return nil, errors.Wrap(err, "failed to load provider '"+name+"' resources info")
	}

	return provider.Schema, nil
}

func addColorConfig(cmd *exec.Cmd) {
	switch termenv.EnvColorProfile() {
	case termenv.ANSI256, termenv.ANSI, termenv.TrueColor:
		cmd.Env = append(cmd.Env, "CLICOLOR_FORCE=1")
	default:
		// it will default to no-color, since it's run as a plugin
		// so there is nothing to do here
	}
}
