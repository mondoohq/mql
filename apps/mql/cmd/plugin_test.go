// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package cmd

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/discovery"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/utils/iox"
)

func assetErr(name, msg string) *discovery.AssetWithError {
	return &discovery.AssetWithError{
		Asset: &inventory.Asset{Name: name},
		Err:   errors.New(msg),
	}
}

func TestNoUsableAssetsError(t *testing.T) {
	tests := []struct {
		name        string
		connected   int
		assetErrors []*discovery.AssetWithError
		expectErr   bool
		contains    []string
	}{
		{
			// the reported case: the only asset failed, the query loop had
			// nothing to iterate, and the command exited 0
			name:        "single asset failed",
			connected:   0,
			assetErrors: []*discovery.AssetWithError{assetErr("prod-db", "no authentication method defined")},
			expectErr:   true,
			contains:    []string{"could not connect to asset prod-db", "no authentication method defined"},
		},
		{
			name:      "every asset failed",
			connected: 0,
			assetErrors: []*discovery.AssetWithError{
				assetErr("web-1", "connection refused"),
				assetErr("web-2", "connection refused"),
			},
			expectErr: true,
			contains:  []string{"any of the 2 assets", "first failure on web-1", "connection refused"},
		},
		{
			// a root asset that fails before it is named still has to produce a
			// readable message rather than a dangling "asset "
			name:        "failed asset has no name",
			connected:   0,
			assetErrors: []*discovery.AssetWithError{assetErr("", "unable to create runtime")},
			expectErr:   true,
			contains:    []string{"<unnamed asset>", "unable to create runtime"},
		},
		{
			// partial failure stays non-fatal: assets that connected were
			// queried, and --exit-1-on-failure governs query result failures
			name:        "some assets connected despite failures",
			connected:   2,
			assetErrors: []*discovery.AssetWithError{assetErr("web-3", "connection refused")},
			expectErr:   false,
		},
		{
			name:      "everything connected",
			connected: 3,
			expectErr: false,
		},
		{
			// no assets and no errors is not a failure, e.g. a discovery filter
			// that legitimately matched nothing
			name:      "nothing to do",
			connected: 0,
			expectErr: false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := noUsableAssetsError(test.connected, test.assetErrors)
			if !test.expectErr {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			for _, want := range test.contains {
				assert.Contains(t, err.Error(), want)
			}
		})
	}
}

// fakeExplorer stands in for discovery.AssetExplorer: connecting an asset adds
// its children, and optionally the platform IDs it only gets on connect.
type fakeExplorer struct {
	assets    []*discovery.TrackedAsset
	children  map[string][]*discovery.TrackedAsset
	lateIDs   map[string][]string
	fail      map[string]error
	connected []string
	errs      []*discovery.AssetWithError
}

func (f *fakeExplorer) byState(state discovery.AssetState) (res []*discovery.TrackedAsset) {
	for _, a := range f.assets {
		if a.State == state {
			res = append(res, a)
		}
	}
	return res
}

func (f *fakeExplorer) Discovered() []*discovery.TrackedAsset {
	return f.byState(discovery.AssetDiscovered)
}

func (f *fakeExplorer) Connected() []*discovery.TrackedAsset {
	return f.byState(discovery.AssetConnected)
}

func (f *fakeExplorer) Errors() []*discovery.AssetWithError { return f.errs }

func (f *fakeExplorer) Connect(a *discovery.TrackedAsset) (*discovery.TrackedAsset, error) {
	if a.State == discovery.AssetConnected {
		return a, nil
	}
	name := a.Asset.Name
	if err := f.fail[name]; err != nil {
		if !errors.Is(err, discovery.ErrDuplicateAsset) {
			f.errs = append(f.errs, &discovery.AssetWithError{Asset: a.Asset, Err: err})
		}
		return nil, err
	}
	f.connected = append(f.connected, name)
	a.State = discovery.AssetConnected
	a.Asset.PlatformIds = append(a.Asset.PlatformIds, f.lateIDs[name]...)
	a.Children = f.children[name]
	f.assets = append(f.assets, a.Children...)
	return a, nil
}

// Synthetic: an account with two clusters, one of which has a workload; no
// target showed this.
func TestAssetsToQuery(t *testing.T) {
	refused := errors.New("connection refused")
	tests := []struct {
		name       string
		platformID string
		fail       map[string]error
		expected   []string
		// connected are the assets that were connected for it
		connected []string
		contains  []string
	}{
		{
			name:      "no platform ID",
			expected:  []string{"account", "cluster-1", "cluster-2", "workload"},
			connected: []string{"cluster-1", "workload", "cluster-2"},
		},
		{name: "root asset", platformID: "//id/account", expected: []string{"account"}},
		{
			name: "discovered asset, no other asset is connected", platformID: "//id/cluster-2",
			expected: []string{"cluster-2"}, connected: []string{"cluster-2"},
		},
		{
			name: "nested asset", platformID: "//id/workload",
			expected: []string{"workload"}, connected: []string{"cluster-1", "workload", "cluster-2"},
		},
		{
			name: "platform ID known after connecting", platformID: "//id/late",
			expected: []string{"cluster-2"}, connected: []string{"cluster-1", "workload", "cluster-2"},
		},
		{
			name: "no match", platformID: "//id/cluster",
			connected: []string{"cluster-1", "workload", "cluster-2"},
			contains:  []string{`could not find an asset with the platform ID "//id/cluster" among 4 connected assets`},
		},
		{
			name: "no match, an asset is missing", platformID: "//id/other", fail: map[string]error{"cluster-1": refused},
			connected: []string{"cluster-2"},
			contains:  []string{`"//id/other" among 2 connected assets`, "1 could not be connected"},
		},
		{
			name: "the selected asset does not connect", platformID: "//id/cluster-1", fail: map[string]error{"cluster-1": refused},
			contains: []string{"could not connect to asset cluster-1", "connection refused"},
		},
		{
			name: "the selected asset is a duplicate", platformID: "//id/cluster-1", fail: map[string]error{"cluster-1": discovery.ErrDuplicateAsset},
			connected: []string{"cluster-2"},
			contains:  []string{`"//id/cluster-1" among 2 connected assets`},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tracked := func(name string, state discovery.AssetState) *discovery.TrackedAsset {
				return &discovery.TrackedAsset{
					Asset: &inventory.Asset{Name: name, PlatformIds: []string{"//id/" + name}},
					State: state,
				}
			}
			explorer := &fakeExplorer{
				assets: []*discovery.TrackedAsset{
					tracked("account", discovery.AssetConnected),
					tracked("cluster-1", discovery.AssetDiscovered),
					tracked("cluster-2", discovery.AssetDiscovered),
				},
				children: map[string][]*discovery.TrackedAsset{"cluster-1": {tracked("workload", discovery.AssetDiscovered)}},
				lateIDs:  map[string][]string{"cluster-2": {"//id/late"}},
				fail:     test.fail,
			}

			assets, err := assetsToQuery(explorer, test.platformID)

			var names []string
			for _, a := range assets {
				names = append(names, a.Asset.Name)
			}
			assert.Equal(t, test.expected, names)
			assert.Equal(t, test.connected, explorer.connected)
			if len(test.contains) == 0 {
				assert.NoError(t, err)
			}
			for _, want := range test.contains {
				assert.ErrorContains(t, err, want)
			}
		})
	}
}

// Synthetic: what each asset of a run can return, in every order that
// matters; no target showed this.
func TestRunSummary(t *testing.T) {
	timeout := errors.New("query timed out")
	unconnected := &assetConnectError{errors.New("cannot read layer")}
	abort := &runAbortError{errors.New("cannot compile")}
	tests := []struct {
		name      string
		outcomes  []error
		output    string
		contains  []string
		anyFailed bool
	}{
		{name: "all queried", outcomes: []error{nil, nil}, output: `["a","b"]`},
		{name: "last asset skipped", outcomes: []error{nil, mqlc.ErrRootMismatch}, output: `["a"]`},
		{name: "first asset skipped", outcomes: []error{mqlc.ErrRootMismatch, nil}, output: `["b"]`},
		{
			name: "every asset skipped", outcomes: []error{mqlc.ErrRootMismatch, mqlc.ErrRootMismatch}, output: `[]`,
			contains: []string{"does not apply to any of the 2 assets"},
		},
		{
			name: "one execution fails", outcomes: []error{timeout, nil, nil}, output: `["b","c"]`,
			contains: []string{"failed to run on 1 of 3 assets", "first failure on a", "query timed out"}, anyFailed: true,
		},
		{
			name: "the only execution fails", outcomes: []error{timeout}, output: `[]`,
			contains: []string{"failed to run: query timed out"}, anyFailed: true,
		},
		{name: "one delayed discovery fails", outcomes: []error{unconnected, nil}, output: `["b"]`, anyFailed: true},
		{
			name: "every delayed discovery fails", outcomes: []error{unconnected, unconnected}, output: `[]`,
			contains: []string{"any of the 2 assets", "cannot read layer"}, anyFailed: true,
		},
		{
			name: "no asset is queried", outcomes: []error{unconnected, mqlc.ErrRootMismatch}, output: `[]`,
			contains: []string{"could not connect to asset a", "cannot read layer"}, anyFailed: true,
		},
		{name: "a failure of every asset ends the run", outcomes: []error{abort, nil}, output: `[]`, contains: []string{"cannot compile"}},
		{name: "done after the first asset", outcomes: []error{errRunDone, nil}, output: `[]`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var assets []*discovery.TrackedAsset
			outcomes := map[string]error{}
			for i, outcome := range test.outcomes {
				name := string(rune('a' + i))
				assets = append(assets, &discovery.TrackedAsset{Asset: &inventory.Asset{Name: name}})
				outcomes[name] = outcome
			}
			var out bytes.Buffer
			array := jsonArray{out: &iox.IOWriter{Writer: &out}}
			summary := runSummary{}
			array.open()
			err := summary.run(assets, func(tracked *discovery.TrackedAsset) error {
				if err := outcomes[tracked.Asset.Name]; err != nil {
					return err
				}
				array.next()
				return array.out.WriteString(`"` + tracked.Asset.Name + `"`)
			})
			array.close()

			assert.Equal(t, test.output, out.String())
			assert.True(t, json.Valid(out.Bytes()))
			assert.Equal(t, test.anyFailed, summary.anyFailed())
			if len(test.contains) == 0 {
				assert.NoError(t, err)
			}
			for _, want := range test.contains {
				assert.ErrorContains(t, err, want)
			}
		})
	}
}

// Synthetic: single results; no target showed this.
func TestAnyResultFailed(t *testing.T) {
	result := func(data *llx.RawData) map[string]*llx.RawResult {
		return map[string]*llx.RawResult{"true": {Data: llx.BoolTrue}, "x": {Data: data}}
	}
	assert.False(t, anyResultFailed(result(llx.StringData("a"))))
	assert.False(t, anyResultFailed(result(nil)))
	assert.True(t, anyResultFailed(result(llx.BoolFalse)))
	assert.True(t, anyResultFailed(result(&llx.RawData{Error: errors.New("cannot parse the file")})))
}
