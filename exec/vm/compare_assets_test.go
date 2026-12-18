// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build debugtest

package vm_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/discovery"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/recording"
)

// TestCompareOnAssets is the compatibility harness: every check, filter and
// query of the policies given runs on both executors against real systems,
// and every difference in a result, a datapoint or the verdict a scan would
// draw fails the test. It also says how long each executor took for a second
// run of everything, once the runtime has the data.
//
//	MQL_COMPARE            policy files or directories of *.mql.yaml, as a
//	                       path list
//	MQL_COMPARE_ASSET      what to compare on: local (the default), or
//	                       <connection type>:<host>, like
//	                       docker-container:<id> or ssh:user@host
//	MQL_COMPARE_INVENTORY  an inventory file instead: every asset in it, with
//	                       its credentials, for systems that need more than
//	                       a host
//	MQL_COMPARE_RECORDING  a recording to replay instead of connecting live:
//	                       every asset in it, through the providers it was
//	                       recorded with, without reaching the system
//	MQL_COMPARE_RECORD     a file to record what a live run reads, so that
//	                       others can replay it with MQL_COMPARE_RECORDING
//	MQL_COMPARE_DISCOVER   what to discover under each asset, as for a scan:
//	                       all, auto, or a comma list like
//	                       namespaces,deployments,pods; the assets found are
//	                       compared too
//	MQL_COMPARE_LIMIT      how many assets to compare at most (100)
//
// It needs the providers of the systems installed, as a scan does. Filters
// are not applied: every query runs on every asset, and a query that does not
// compile for the asset's schema is counted and left out.
//
//	MQL_COMPARE=../../../cnspec/content/mondoo-linux-security.mql.yaml \
//	MQL_COMPARE_ASSET=docker-container:<id> \
//	    go test -tags debugtest ./exec/vm -run TestCompareOnAssets -v
func TestCompareOnAssets(t *testing.T) {
	where := os.Getenv("MQL_COMPARE")
	if where == "" {
		t.Fatal("set MQL_COMPARE to policy files or directories of *.mql.yaml")
	}
	seen := map[string]bool{}
	var queries []surveyQuery
	for _, q := range surveyCollect(t, filepath.SplitList(where)) {
		if q.kind != "prop" && !seen[q.mql] {
			seen[q.mql] = true
			queries = append(queries, q)
		}
	}
	require.NotEmpty(t, queries, "no queries in %s", where)

	var rec llx.Recording
	inv := &inventory.Inventory{Spec: &inventory.InventorySpec{}}
	switch {
	case os.Getenv("MQL_COMPARE_RECORDING") != "":
		var err error
		rec, err = recording.NewWithFile(os.Getenv("MQL_COMPARE_RECORDING"), recording.RecordingOptions{})
		require.NoError(t, err)
		// Each asset connects through the mock provider, which replays it
		// with the providers it was recorded with: nothing is reached live.
		for _, asset := range rec.GetAssets() {
			replayed := asset.CloneVT()
			replayed.Connections = []*inventory.Config{{Type: "mock"}}
			// With an MRN the mock provider would fetch the asset from the
			// platform; without one it finds it in the recording by its
			// platform ids.
			replayed.Mrn = ""
			inv.Spec.Assets = append(inv.Spec.Assets, replayed)
		}
		require.NotEmpty(t, inv.Spec.Assets, "the recording has no assets")
	case os.Getenv("MQL_COMPARE_INVENTORY") != "":
		var err error
		inv, err = inventory.InventoryFromFile(os.Getenv("MQL_COMPARE_INVENTORY"))
		require.NoError(t, err)
	default:
		asset := &inventory.Asset{Name: "local", Connections: []*inventory.Config{{Type: "local"}}}
		if kind, host, ok := strings.Cut(os.Getenv("MQL_COMPARE_ASSET"), ":"); ok {
			asset = &inventory.Asset{Name: kind + ":" + host, Connections: []*inventory.Config{{Type: kind, Host: host}}}
		}
		inv.Spec.Assets = []*inventory.Asset{asset}
	}
	if targets := os.Getenv("MQL_COMPARE_DISCOVER"); targets != "" {
		for _, asset := range inv.Spec.Assets {
			for _, conn := range asset.Connections {
				conn.Discover = &inventory.Discovery{Targets: strings.Split(targets, ",")}
			}
		}
	}
	if path := os.Getenv("MQL_COMPARE_RECORD"); path != "" {
		require.Nil(t, rec, "MQL_COMPARE_RECORD records a live run; it cannot record a replay")
		var err error
		rec, err = recording.NewWithFile(path, recording.RecordingOptions{DoRecord: true, PrettyPrintJSON: true})
		require.NoError(t, err)
		defer func() { require.NoError(t, rec.Save()) }()
	}
	limit := 100
	if n, err := strconv.Atoi(os.Getenv("MQL_COMPARE_LIMIT")); err == nil && n > 0 {
		limit = n
	}

	if rec == nil {
		rec = recording.Null{}
	}
	explorer, err := discovery.NewAssetExplorer(context.Background(), discovery.AssetExplorerConfig{Inventory: inv, Recording: rec})
	require.NoError(t, err)
	defer explorer.Shutdown()
	for _, failed := range explorer.Errors() {
		t.Errorf("connecting to %s: %v", failed.Asset.GetName(), failed.Err)
	}

	var report strings.Builder
	differences, compared := 0, 0
	// Children connect through their parent, so a parent stays connected
	// until everything under it is compared.
	var walk func(node *discovery.TrackedAsset)
	walk = func(node *discovery.TrackedAsset) {
		if compared == limit {
			return
		}
		compared++
		out, n := surveyDifferential(node.Runtime, queries)
		name := node.Asset.GetName()
		if name == "" && len(node.Asset.GetPlatformIds()) != 0 {
			name = node.Asset.PlatformIds[0]
		}
		fmt.Fprintf(&report, "\n%s\n%s", name, out)
		differences += n
		for _, child := range node.Children {
			if compared == limit {
				break
			}
			connected, err := explorer.Connect(child)
			if err != nil {
				fmt.Fprintf(&report, "\n%s\n  not connected: %v\n", child.Asset.GetName(), err)
				continue
			}
			walk(connected)
		}
		_ = explorer.CloseAsset(node)
	}
	for _, root := range explorer.Connected() {
		walk(root)
	}
	fmt.Fprintf(&report, "\n%d assets compared\n", compared)
	t.Log(report.String())
	if differences != 0 {
		t.Errorf("%d queries on which the executors differ", differences)
	}
}
