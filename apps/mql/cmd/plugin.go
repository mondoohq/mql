// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package cmd

import (
	"context"
	stderrors "errors"
	"fmt"
	"os"

	"github.com/cockroachdb/errors"
	goplugin "github.com/hashicorp/go-plugin"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/cli/config"
	"go.mondoo.com/mql/cli/printer"
	"go.mondoo.com/mql/cli/reporter"
	"go.mondoo.com/mql/cli/shell"
	"go.mondoo.com/mql/discovery"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/logger"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/mqlc/parser"
	"go.mondoo.com/mql/providers"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/recording"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/shared"
	run "go.mondoo.com/mql/shared/proto"
	"go.mondoo.com/mql/utils/iox"
	"google.golang.org/protobuf/proto"
)

// pluginCmd represents the version command
var pluginCmd = &cobra.Command{
	Use:    "run_as_plugin",
	Hidden: true,
	Short:  "Run as a plugin",
	Run: func(cmd *cobra.Command, args []string) {
		goplugin.Serve(&goplugin.ServeConfig{
			HandshakeConfig: shared.Handshake,
			Plugins: map[string]goplugin.Plugin{
				"counter": &shared.MqlPlugin{Impl: &mqlPlugin{}},
			},

			// A non-nil value here enables gRPC serving for this plugin...
			GRPCServer: goplugin.DefaultGRPCServer,
		})
	},
}

func init() {
	rootCmd.AddCommand(pluginCmd)
}

type mqlPlugin struct{}

func (c *mqlPlugin) RunQuery(conf *run.RunQueryConfig, runtime *providers.Runtime, out iox.OutputHelper) (rerr error) {
	if conf.Command == "" && conf.Input == "" {
		return errors.New("No command provided, nothing to do.")
	}

	opts, optsErr := config.Read()
	if optsErr != nil {
		log.Fatal().Err(optsErr).Msg("could not load configuration")
	}
	conf.Features = opts.GetFeatures()

	config.DisplayUsedConfig()

	if conf.DoParse {
		ast, err := parser.Parse(conf.Command)
		if err != nil {
			return errors.Wrap(err, "failed to parse command")
		}
		_ = out.WriteString(logger.PrettyJSON(ast))
		return nil
	}

	if conf.DoAst {
		compilerConf := mqlc.NewConfigFrom(runtime, conf.Features)
		compilerConf.Strict = conf.Strict
		b, err := mqlc.Compile(conf.Command, nil, compilerConf)
		if err != nil {
			return errors.Wrap(err, "failed to compile command")
		}

		_ = out.WriteString(logger.PrettyJSON((b)) + "\n" + printer.DefaultPrinter.CodeBundle(b))
		return nil
	}

	if conf.DoInfo {
		ast, err := parser.Parse(mqlc.Dedent(conf.Command))
		if ast == nil {
			return errors.Wrap(err, "failed to parse command")
		}

		compilerConf := mqlc.NewConfigFrom(runtime, conf.Features)
		compilerConf.Strict = conf.Strict
		compilerConf.EnableStats()
		conf := compilerConf
		_, err = mqlc.CompileAST(ast, nil, conf)
		if err != nil {
			return errors.Wrap(err, "failed to compile command")
		}

		_ = out.WriteString(printer.DefaultPrinter.CompilerStats(conf.Stats))
		return nil
	}

	var upstreamConfig *upstream.UpstreamConfig
	serviceAccount := opts.GetServiceCredential()
	if serviceAccount != nil {
		upstreamConfig = &upstream.UpstreamConfig{
			SpaceMrn:    opts.GetParentMrn(),
			ApiEndpoint: opts.UpstreamApiEndpoint(),
			ApiProxy:    opts.APIProxy,
			Incognito:   conf.Incognito,
			Creds:       serviceAccount,
		}
	}

	ctx := context.Background()

	// Enable staged discovery so providers can split discovery into phases
	for _, asset := range conf.Inventory.Spec.Assets {
		for _, conn := range asset.Connections {
			if conn.Options == nil {
				conn.Options = map[string]string{}
			}
			conn.Options[plugin.OptionStagedDiscovery] = ""
		}
	}

	explorer, err := discovery.NewAssetExplorer(ctx, discovery.AssetExplorerConfig{
		Inventory: conf.Inventory,
		Upstream:  upstreamConfig,
		Recording: runtime.Recording(),
	})
	if err != nil {
		return err
	}
	defer explorer.Shutdown()

	allAssets, err := assetsToQuery(explorer, conf.PlatformId)
	if err != nil {
		return err
	}

	summary := runSummary{}
	// If any query result failed and the flag `exit-1-on-failure` is provided, we
	// exit the program with the exit code `1`. We defer this check since we want
	// it to be the last thing to be evaluated. An error exits with 1 as well, once
	// the caller has printed it.
	defer func() {
		if rerr == nil && conf.GetExit_1OnFailure() && summary.anyFailed() {
			os.Exit(1)
		}
	}()

	results := jsonArray{out: out}
	if conf.Format == "json" {
		results.open()
		defer results.close()
	}

	// The runtimes stay open until every asset is done.
	var closers []func()
	defer func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}()

	queryAsset := func(tracked *discovery.TrackedAsset) error {
		if len(tracked.Asset.Connections) > 0 && tracked.Asset.Connections[0].DelayDiscovery {
			discoveredAsset, err := discovery.HandleDelayedDiscovery(ctx, tracked.Asset, tracked.Runtime)
			if err != nil {
				return &assetConnectError{err}
			}
			tracked.Asset = discoveredAsset
		}

		// when we close the shell, we need to close the backend and store the recording
		onCloseHandler := func() {
			// FIXME: store recording
			// m.StoreRecording(viper.GetString("record-file"))
		}

		shellOptions := []shell.Option{}
		shellOptions = append(shellOptions, shell.WithOnClose(onCloseHandler))
		shellOptions = append(shellOptions, shell.WithFeatures(conf.Features))
		shellOptions = append(shellOptions, shell.WithStrict(conf.Strict))
		shellOptions = append(shellOptions, shell.WithOutput(out))
		// `run` is meant for non-interactive/scripted use, so we don't cap the
		// output like the interactive shell does. Users piping or processing the
		// full result set should get everything.
		shellOptions = append(shellOptions, shell.WithMaxLines(0))

		if upstreamConfig != nil {
			shellOptions = append(shellOptions, shell.WithUpstreamConfig(upstreamConfig))
		}

		sh := shell.NewShell(tracked.Runtime, shellOptions...)
		closers = append(closers, func() {
			// prevent the recording from being closed multiple times
			err := tracked.Runtime.SetRecording(recording.Null{})
			if err != nil {
				log.Error().Err(err).Msg("failed to set the recording layer to null")
			}
			sh.Close()
		})

		var err error
		var code *llx.CodeBundle
		var assetResults map[string]*llx.RawResult
		if conf.Input != "" {
			var raw []byte
			raw, err = os.ReadFile(conf.Input)
			if err != nil {
				return &runAbortError{errors.Wrap(err, "failed to read code bundle from file")}
			}
			var b llx.CodeBundle
			if err = proto.Unmarshal(raw, &b); err != nil {
				return &runAbortError{errors.Wrap(err, "failed to unmarshal code bundle")}
			}
			code = &b
			assetResults, err = sh.RunOnceBundle(code)
		} else {
			code, assetResults, err = sh.RunOnce(conf.Command)
		}
		if err != nil {
			if code == nil && !stderrors.Is(err, mqlc.ErrRootMismatch) && !mql.Features(conf.Features).IsActive(mql.RootedNamespace) {
				// The query does not compile, which no other asset changes. With
				// rooted namespaces it can: names resolve from the asset's root.
				return &runAbortError{errors.Wrap(err, "failed to run")}
			}
			return err
		}

		if anyResultFailed(assetResults) {
			summary.resultFailed = true
		}

		if conf.Format == "llx" && conf.Output != "" {
			out, err := code.MarshalVT()
			if err != nil {
				return &runAbortError{errors.Wrap(err, "failed to marshal code bundle")}
			}
			err = os.WriteFile(conf.Output, out, 0o644)
			if err != nil {
				return &runAbortError{errors.Wrap(err, "failed to save code bundle")}
			}
			// The code bundle is the same for every asset.
			return errRunDone
		}

		if conf.Format != "json" {
			sh.PrintResults(code, assetResults)
		} else {
			results.next()
			_ = reporter.CodeBundleToJSON(code, assetResults, out)
		}
		return nil
	}

	return summary.run(allAssets, queryAsset)
}

// jsonArray writes the elements of one JSON array as they become available.
type jsonArray struct {
	out      iox.OutputHelper
	elements int
}

func (a *jsonArray) open() { _ = a.out.WriteString("[") }

// next is called before each element.
func (a *jsonArray) next() {
	if a.elements > 0 {
		_ = a.out.WriteString(",")
	}
	a.elements++
}

func (a *jsonArray) close() { _ = a.out.WriteString("]") }

// errRunDone ends a run early without an error.
var errRunDone = stderrors.New("run is done")

// runAbortError is a failure that every other asset would have too.
type runAbortError struct{ error }

// assetConnectError is a failure to connect to one asset.
type assetConnectError struct{ error }

// runSummary counts how a query went over all assets.
type runSummary struct {
	total int
	// skipped are assets the query does not apply to. Counted rather than
	// ignored: a run where every asset was skipped produced no answers, and
	// saying nothing would let that read as a clean pass.
	skipped int
	queried int
	// unconnected are assets whose delayed discovery failed.
	unconnected []*discovery.AssetWithError
	// failed are assets on which the execution of the query failed.
	failed []*discovery.AssetWithError
	// resultFailed is set when a result is false or an error.
	resultFailed bool
}

func (s *runSummary) anyFailed() bool {
	return s.resultFailed || len(s.unconnected) > 0 || len(s.failed) > 0
}

// run calls query for each asset. The failure of one asset is logged and does
// not end the run; what it means for the run is decided once all are done.
func (s *runSummary) run(assets []*discovery.TrackedAsset, query func(*discovery.TrackedAsset) error) error {
	s.total = len(assets)
	for _, tracked := range assets {
		err := query(tracked)
		asset := tracked.Asset

		var abort *runAbortError
		var unconnected *assetConnectError
		switch {
		case err == nil:
			s.queried++
		case err == errRunDone:
			return nil
		case stderrors.As(err, &abort):
			return abort.error
		case stderrors.As(err, &unconnected):
			log.Error().Err(unconnected.error).Str("asset", asset.GetName()).Msg("failed to handle delayed discovery for asset")
			s.unconnected = append(s.unconnected, &discovery.AssetWithError{Asset: asset, Err: unconnected.error})
		case stderrors.Is(err, mqlc.ErrRootMismatch):
			// A query that does not fit this asset's root is a statement about
			// which assets it targets, not a failure (ADR 031). Over a mixed
			// set - a k8s manifest yields a cluster, a namespace and a
			// deployment, each rooted differently - aborting on the first
			// mismatch would throw away every asset the query does apply to.
			// Skip it, and say so, so a skipped asset is never mistaken for one
			// that passed.
			s.skipped++
			log.Info().Str("asset", asset.GetName()).Err(err).
				Msg("skipping asset: this query does not apply to it")
		default:
			if s.total > 1 {
				log.Error().Err(err).Str("asset", asset.GetName()).Msg("failed to run the query on asset")
			}
			s.failed = append(s.failed, &discovery.AssetWithError{Asset: asset, Err: err})
		}
	}
	return s.err()
}

// err is the error of a run that ended.
func (s *runSummary) err() error {
	if n := len(s.failed); n > 0 {
		if s.total == 1 {
			return errors.Wrap(s.failed[0].Err, "failed to run")
		}
		return errors.Wrapf(s.failed[0].Err, "failed to run on %d of %d assets, first failure on %s", n, s.total, assetErrorName(s.failed[0]))
	}
	if err := noUsableAssetsError(s.queried, s.unconnected); err != nil {
		return err
	}
	if s.skipped == s.total && s.skipped > 0 {
		return errors.Errorf("this query does not apply to any of the %d assets found", s.skipped)
	}
	if s.skipped > 0 {
		log.Info().Int("skipped", s.skipped).Int("total", s.total).
			Msg("some assets were skipped because the query does not apply to them")
	}
	return nil
}

// anyResultFailed reports whether a result is false or could not be read.
func anyResultFailed(results map[string]*llx.RawResult) bool {
	for _, result := range results {
		if result == nil || result.Data == nil {
			continue
		}
		if result.Data.Error != nil {
			return true
		}
		if truthy, ok := result.Data.IsTruthy(); ok && !truthy {
			return true
		}
	}
	return false
}

func assetErrorName(e *discovery.AssetWithError) string {
	if name := e.Asset.GetName(); name != "" {
		return name
	}
	return "<unnamed asset>"
}

// noUsableAssetsError reports the error to surface when not a single asset
// could be queried. Both asset runtime creation and asset connection log their
// failure and carry on, so that one unreachable asset does not abort a scan of
// many. The cost is that a run where *every* asset failed still reaches the
// query loop, finds nothing to iterate, and returns success. Anything
// scripting mql then cannot distinguish "all assets passed" from "no asset was
// ever scanned", so collapse that case into an error.
func noUsableAssetsError(connected int, assetErrors []*discovery.AssetWithError) error {
	if connected > 0 || len(assetErrors) == 0 {
		return nil
	}

	first := assetErrors[0]
	name := assetErrorName(first)
	if len(assetErrors) == 1 {
		return errors.Wrapf(first.Err, "could not connect to asset %s", name)
	}
	return errors.Wrapf(first.Err, "could not connect to any of the %d assets, first failure on %s", len(assetErrors), name)
}

// assetExplorer is what a run needs from discovery.AssetExplorer to find its
// assets.
type assetExplorer interface {
	Discovered() []*discovery.TrackedAsset
	Connected() []*discovery.TrackedAsset
	Connect(*discovery.TrackedAsset) (*discovery.TrackedAsset, error)
	Errors() []*discovery.AssetWithError
}

// assetsToQuery connects and returns the assets that a run queries: all of
// them, or only the one with the given platform ID.
func assetsToQuery(explorer assetExplorer, platformID string) ([]*discovery.TrackedAsset, error) {
	if platformID != "" {
		// When the first level of discovery has the asset, no other asset is
		// connected.
		for _, candidate := range gatherCandidates(explorer, platformID) {
			asset, err := explorer.Connect(candidate)
			if errors.Is(err, discovery.ErrDuplicateAsset) || errors.Is(err, discovery.ErrNoMatch) {
				continue
			}
			if err != nil {
				return nil, errors.Wrapf(err, "could not connect to asset %s", candidate.Asset.GetName())
			}
			return []*discovery.TrackedAsset{asset}, nil
		}
	}

	// Recursively connect all discovered assets depth-first
	connectAll(explorer, explorer.Discovered())
	connected := explorer.Connected()
	if err := noUsableAssetsError(len(connected), explorer.Errors()); err != nil {
		return nil, err
	}
	if platformID == "" {
		return connected, nil
	}

	for _, asset := range connected {
		if matchesPlatformID(asset, platformID) {
			return []*discovery.TrackedAsset{asset}, nil
		}
	}
	msg := fmt.Sprintf("could not find an asset with the platform ID %q among %d connected assets", platformID, len(connected))
	if n := len(explorer.Errors()); n > 0 {
		msg += fmt.Sprintf(" (%d could not be connected)", n)
	}
	return nil, errors.New(msg)
}

// connectAll recursively connects all discovered assets depth-first,
// returning a flat list of connected assets.
func connectAll(explorer assetExplorer, assets []*discovery.TrackedAsset) []*discovery.TrackedAsset {
	var result []*discovery.TrackedAsset
	for _, asset := range assets {
		connected, err := explorer.Connect(asset)
		if err != nil {
			if !errors.Is(err, discovery.ErrDuplicateAsset) && !errors.Is(err, discovery.ErrNoMatch) {
				log.Error().Err(err).Str("asset", asset.Asset.Name).Msg("failed to connect to asset")
			}
			continue
		}
		result = append(result, connected)
		if len(connected.Children) > 0 {
			result = append(result, connectAll(explorer, connected.Children)...)
		}
	}
	return result
}
