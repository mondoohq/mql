// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	iacconf "go.mondoo.com/mql/providers/iac/config"
	iacconn "go.mondoo.com/mql/providers/iac/connection"
	iacresources "go.mondoo.com/mql/providers/iac/resources"
	"go.mondoo.com/mql/providers/iac/walk"
)

var iacProvider = Provider{Provider: &iacconf.Config}

// iacProviderService is the `iac` meta-target (ADR 045): it walks a tree, asks
// the providers whose opt-ins matched whether they want each candidate, and
// hands back what they accepted.
//
// It lives in package providers rather than under providers/iac because the
// probe is made of runtimeFromCallback, Runtime.coordinator and
// providerCallbacks, none of which are exported. sbom sits here for the same
// reason.
//
// plugin.Service is embedded the way core's service embeds it, which supplies
// GetData, StoreData, Disconnect, Heartbeat, Shutdown, Translations and
// ResolveAsset. ResolveAsset in particular is what answers a
// `iac.detection.asset` read, with no code here.
type iacProviderService struct {
	*plugin.Service
}

func (s *iacProviderService) ParseCLI(req *plugin.ParseCLIReq) (*plugin.ParseCLIRes, error) {
	if len(req.Args) != 1 {
		return nil, errors.New("the iac provider needs a path to a directory or file")
	}

	conf := &inventory.Config{
		Type:     iacconn.ConnectionType,
		Path:     req.Args[0],
		Options:  map[string]string{},
		Discover: parseIacDiscover(req.Flags),
	}

	// Presence of the flag is what replaces the defaults; its contents are the
	// new set, and an empty set is a valid one. A list flag given "" arrives as
	// one empty entry rather than as no entries at all, and a caller building
	// the request by hand may pass no entries at all: both mean an empty
	// ignore set, which is how you reach a vendored tree on purpose. The CLI
	// only puts the flag here when the user passed it (setConnector checks
	// Changed), so an unset flag never reaches this branch.
	if flag, ok := req.Flags["iac-ignore"]; ok && flag != nil {
		ignore := []string{}
		for i := range flag.Array {
			if v := string(flag.Array[i].Value); v != "" {
				ignore = append(ignore, v)
			}
		}
		conf.Options[iacconn.OptionIgnore] = strings.Join(ignore, ",")
	}

	return &plugin.ParseCLIRes{Asset: &inventory.Asset{
		Connections: []*inventory.Config{conf},
	}}, nil
}

func parseIacDiscover(flags map[string]*llx.Primitive) *inventory.Discovery {
	discovery := &inventory.Discovery{Targets: []string{DiscoveryAuto}}
	if values := flags["discover"].GetArray(); len(values) > 0 {
		discovery.Targets = []string{}
		for _, v := range values {
			discovery.Targets = append(discovery.Targets, string(v.GetValue()))
		}
	}
	return discovery
}

func (s *iacProviderService) Connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	if req == nil || req.Asset == nil || len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection data provided")
	}

	// This service instance is shared by every runtime in the process, so the
	// runtime to work against comes from the callback of this connect and never
	// from the service. See runtimeFromCallback.
	parent, err := runtimeFromCallback(callback)
	if err != nil {
		return nil, err
	}

	asset := req.Asset
	conf := asset.Connections[0]

	absPath, err := filepath.Abs(iacTargetPath(conf))
	if err != nil {
		return nil, err
	}
	stat, err := os.Stat(absPath)
	if err != nil {
		return nil, err
	}

	// A file as the target is walked as a tree holding only that file. A
	// PerFile opt-in is handed the file; a directory opt-in is handed the
	// folder the file sits in and reads that whole folder, the way the
	// provider reads any directory it is given. The opt-ins do not say which
	// of their providers would also take a single file, so the walk cannot
	// narrow that on its own.
	treeRoot := absPath
	if !stat.IsDir() {
		treeRoot = filepath.Dir(absPath)
	}

	source := iacconn.Source{Kind: iacconn.KindFile, Origin: absPath}
	iacDetectAsset(asset, conf, absPath)

	// The mondoo.yml at the tree root governs the project and everything the
	// walk finds in it (cnspec ADR-0006). A config the caller already attached,
	// from a repository it cloned for instance, is kept.
	if asset.ContextConfig == nil {
		asset.ContextConfig = plugin.ReadContextConfig(treeRoot, &inventory.ConfigOrigin{Provider: "iac"}, ".")
	}

	conn, err := s.iacConnect(req, callback, source)
	if err != nil {
		return nil, err
	}

	optIns, err := s.selectOptIns(parent, conf)
	if err != nil {
		return nil, err
	}

	result, err := s.walkTree(parent, req, treeRoot, absPath, stat.IsDir(), optIns, iacIgnore(conf), asset)
	if err != nil {
		return nil, err
	}
	conn.SetDetections(result.Detections)

	// Create the detection resources now rather than when a query first reads
	// `iac.detections`: plugin.Service.ResolveAsset answers from the resource
	// cache and never creates, so an anchor would otherwise only resolve if
	// something happened to have read the list first.
	runtime, err := s.GetRuntime(conn.ID())
	if err != nil {
		return nil, err
	}
	if err := iacresources.CreateDetectionResources(runtime, result.Detections); err != nil {
		return nil, err
	}

	return &plugin.ConnectRes{
		Id:        conn.ID(),
		Name:      conn.Name(),
		Asset:     asset,
		Inventory: inventory.New(inventory.WithAssets(result.Assets...)),
		Root:      iacconf.Config.Root,
	}, nil
}

// iacTargetPath reads the target from wherever the caller put it. The CLI sets
// Path; an inventory file may use either.
func iacTargetPath(conf *inventory.Config) string {
	if conf.Path != "" {
		return conf.Path
	}
	return conf.Options["path"]
}

func iacIgnore(conf *inventory.Config) []string {
	raw, ok := conf.Options[iacconn.OptionIgnore]
	if !ok {
		return iacconn.DefaultIgnore
	}
	if raw == "" {
		return nil
	}
	return strings.Split(raw, ",")
}

// iacDetectAsset gives the project its identity. iac decides its own, the way
// every provider does. A path inside a git checkout is identified by the
// repository it belongs to and its path there, so the same repository checked
// out on two CI runners stays one asset. Any other local tree is the hash of
// its absolute path, the scheme kustomize and docker-file already use.
func iacDetectAsset(asset *inventory.Asset, conf *inventory.Config, absPath string) {
	platformID := iacconn.PlatformID(absPath)
	name := iacconn.AssetName(absPath)
	if gc, found := plugin.ReadGitCheckout(absPath); found {
		if gc.HasRepository() {
			platformID = gc.PlatformID(iacconn.ConnectionType)
			name = iacconn.GitAssetName(gc)
		}
		gc.SetLabels(asset)
	}

	asset.Id = platformID
	asset.PlatformIds = []string{platformID}
	// A caller who passed --asset-name has already named this asset, and
	// detection must not take that back.
	if asset.Name == "" {
		asset.Name = name
	}
	conf.PlatformId = platformID

	asset.Platform = &inventory.Platform{
		TechnologyUrlSegments: []string{"iac", "project", iacconn.KindFile},
	}
	iacconn.PlatformByName("iac").Apply(asset.Platform)
}

func (s *iacProviderService) iacConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback, source iacconn.Source) (*iacconn.IacConnection, error) {
	asset := req.Asset
	runtime, err := s.AddRuntime(asset.Connections[0], func(connId uint32) (*plugin.Runtime, error) {
		conn := iacconn.NewIacConnection(connId, asset, source)

		var up *upstream.UpstreamClient
		if req.Upstream != nil && !req.Upstream.Incognito {
			var err error
			up, err = req.Upstream.InitClient(context.Background())
			if err != nil {
				return nil, err
			}
		}

		asset.Connections[0].Id = conn.ID()
		return plugin.NewRuntime(
			conn,
			callback,
			req.HasRecording,
			iacresources.CreateResource,
			iacresources.NewResource,
			iacresources.GetData,
			iacresources.SetData,
			up), nil
	})
	if err != nil {
		return nil, err
	}
	return runtime.Connection.(*iacconn.IacConnection), nil
}

// selectOptIns resolves this connection's --discover value to the opt-ins the
// walk probes with.
//
// The CLI already did this before cobra ran, so on that path everything is
// installed by now and this is cheap. It is repeated because an inventory file
// and the scan API reach Connect without passing through the CLI at all, and
// they are owed the same answer.
func (s *iacProviderService) selectOptIns(parent *Runtime, conf *inventory.Config) ([]plugin.TargetOptIn, error) {
	existing := parent.coordinator.Providers()
	known := len(existing)
	universe := TargetUniverse(iacconn.ConnectionType, existing, DefaultProviders)

	ensure := func(discovery TargetDiscovery) error {
		lookup := ProviderLookup{Target: iacconn.ConnectionType, Discovery: discovery.OptIn.Discovery}
		_, err := EnsureProvider(lookup, parent.AutoUpdate.Enabled, existing)
		return err
	}
	optIns, err := selectIacOptIns(universe, conf.GetDiscover(), ensure)

	// EnsureProvider adds what it installed to existing, which is this call's
	// own copy. Publishing it keeps the probes from installing it again.
	if len(existing) != known {
		parent.coordinator.SetProviders(existing)
	}
	return optIns, err
}

// selectIacOptIns applies --discover to the universe and keeps the opt-ins
// whose provider ensure can reach, asking once per provider.
//
// The asymmetry matches the CLI's preflight (ADR 045). A discovery named
// explicitly that cannot be reached fails the scan: a clean report missing the
// thing that was asked for is worse than an error. Under the default set, an
// unreachable provider (not installed with auto-update off, or offline) is
// dropped with one warning, rather than surfacing as a failed detection on
// every file its opt-in matched.
func selectIacOptIns(universe map[string][]TargetDiscovery, discover *inventory.Discovery, ensure func(TargetDiscovery) error) ([]plugin.TargetOptIn, error) {
	var requested []string
	requestedSet := false
	if discover != nil {
		requested = discover.Targets
		requestedSet = true
	}

	selected, unknown := ResolveTargetDiscoveries(universe, requested, requestedSet)
	if len(unknown) > 0 {
		valid := slices.Concat([]string{DiscoveryAll, DiscoveryAuto}, TargetDiscoveryNames(universe))
		return nil, errors.New("unknown discovery target(s) " + strings.Join(unknown, ", ") +
			"; valid values are: " + strings.Join(valid, ", "))
	}

	explicit := slices.ContainsFunc(requested, func(name string) bool {
		return name != "" && name != DiscoveryAuto
	})

	reachable := map[string]bool{}
	var missing []string
	optIns := make([]plugin.TargetOptIn, 0, len(selected))
	for _, discovery := range selected {
		id := discovery.Provider.ID
		ok, asked := reachable[id]
		if !asked {
			err := ensure(discovery)
			if err != nil {
				log.Debug().Err(err).Str("provider", discovery.Provider.Name).Msg("iac: provider not reachable")
			}
			ok = err == nil
			reachable[id] = ok
		}
		if !ok {
			entry := discovery.OptIn.Discovery + " (" + discovery.Provider.Name + ")"
			if !slices.Contains(missing, entry) {
				missing = append(missing, entry)
			}
			continue
		}
		optIns = append(optIns, discovery.OptIn)
	}

	if len(missing) == 0 {
		return optIns, nil
	}
	if explicit {
		return nil, errors.New("cannot reach iac discoveries: " + strings.Join(missing, ", "))
	}
	log.Warn().Msg("iac: these discoveries were dropped because their provider is not installed and could not be installed: " +
		strings.Join(missing, ", "))
	return optIns, nil
}

func (s *iacProviderService) walkTree(parent *Runtime, req *plugin.ConnectReq, treeRoot, absPath string, isDir bool, optIns []plugin.TargetOptIn, ignore []string, root *inventory.Asset) (*walk.Result, error) {
	if len(optIns) == 0 {
		return &walk.Result{}, nil
	}

	tree := walk.Tree{FS: os.DirFS(treeRoot), Root: treeRoot}
	if !isDir {
		// A single file target: only that file is matched against the opt-ins,
		// so no other file in its folder starts a candidate. A directory opt-in
		// it matches is still handed the folder, and reads all of it.
		tree.FS = singleFileFS{dir: os.DirFS(treeRoot), name: filepath.Base(absPath)}
	}

	prober := newIacProber(parent, req.Features)
	defer prober.Close()

	selection := walk.Selection{
		OptIns: optIns,
		All:    iacDiscoverHasAll(req.Asset.Connections[0]),
	}
	return walk.Walk(tree, selection, walk.Options{Ignore: ignore, ContextConfig: root.GetContextConfig()}, root, prober)
}

func iacDiscoverHasAll(conf *inventory.Config) bool {
	return slices.Contains(conf.GetDiscover().GetTargets(), DiscoveryAll)
}

// MockConnect replays a recorded iac scan.
//
// It builds the connection without walking anything: with a recording in hand
// the generated accessors answer `source` and `detections` from it, so walking
// the tree again would be both wrong (the tree may not be here) and pointless.
// The child assets of a recorded scan are reached through the ADR 030 edge each
// one carries, not by probing.
func (s *iacProviderService) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	if req == nil || req.Asset == nil || len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection data provided")
	}

	asset := req.Asset
	source := iacconn.Source{Kind: iacconn.KindFile, Origin: iacTargetPath(asset.Connections[0])}

	conn, err := s.iacConnect(req, callback, source)
	if err != nil {
		return nil, err
	}

	return &plugin.ConnectRes{
		Id:    conn.ID(),
		Name:  conn.Name(),
		Asset: asset,
		Root:  iacconf.Config.Root,
	}, nil
}
